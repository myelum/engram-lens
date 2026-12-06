//! Linux subprocess supervisor: capture bounded output and stop the group before reaping.

use crate::capture::{BackendOutput, Limits};
use std::{io, process::Command, time::Instant};

/// Supervise a fixed, opt-in Cargo invocation rather than executing arbitrary shell text.
pub(crate) fn run(
    cmd: &mut Command,
    limits: Limits,
    deadline: Instant,
) -> io::Result<BackendOutput> {
    #[cfg(target_os = "linux")]
    return linux::run(cmd, limits, deadline);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cmd, limits, deadline);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "run-check is only supported on Linux",
        ))
    }
}

/// Keep a bounded prefix for ordinary backends using the shared process-group supervisor.
#[cfg(target_os = "linux")]
pub(crate) fn run_prefix(
    cmd: &mut Command,
    limits: Limits,
    deadline: Instant,
) -> io::Result<BackendOutput> {
    linux::run_prefix(cmd, limits, deadline)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::capture::{Capture, End};
    use rustix::{
        event::{PollFd, PollFlags, Timespec, poll},
        fs::{OFlags, fcntl_getfl, fcntl_setfl},
        io::Errno,
        process::{
            Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, kill_process_group, pidfd_open, waitid,
        },
    };
    use signal_hook::{
        SigId,
        consts::{SIGCHLD, SIGINT, SIGTERM},
        flag,
        low_level::{pipe as sig_pipe, unregister},
    };
    use std::{
        collections::VecDeque,
        io::Read,
        os::{
            fd::{AsFd, BorrowedFd, OwnedFd},
            unix::{net::UnixStream, process::CommandExt},
        },
        process::{Child, ExitStatus, Stdio},
        sync::{
            Arc, OnceLock,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    const READ_BUF_LEN: usize = 65_536;
    const DRAIN_TIMEOUT: Duration = Duration::from_millis(50);

    /// When `true` (outside active supervision), `SIGINT`/`SIGTERM` emulate their default action
    /// so unregistering supervisor hooks never leaves termination signals ignored during output
    /// emission or between multi-step HTTP stages.
    static USE_DEFAULT_SIGNAL: AtomicBool = AtomicBool::new(true);
    static DEFAULT_SIGNALS_INSTALLED: OnceLock<Result<(), i32>> = OnceLock::new();

    fn ensure_default_termination_hooks() -> io::Result<()> {
        let init = DEFAULT_SIGNALS_INSTALLED.get_or_init(|| {
            for signal in [SIGINT, SIGTERM] {
                if let Err(error) = flag::register_conditional_default(signal, &USE_DEFAULT_SIGNAL)
                {
                    return Err(error.raw_os_error().unwrap_or(libc::EINVAL));
                }
            }
            Ok(())
        });
        match *init {
            Ok(()) => Ok(()),
            Err(errno) => Err(io::Error::from_raw_os_error(errno)),
        }
    }

    pub(super) fn run(
        cmd: &mut Command,
        limits: Limits,
        deadline: Instant,
    ) -> io::Result<BackendOutput> {
        supervise(cmd, limits, deadline, Keep::Tail)
    }

    /// Keep a bounded prefix and stop the backend process group on timeout or interrupt.
    pub(super) fn run_prefix(
        cmd: &mut Command,
        limits: Limits,
        deadline: Instant,
    ) -> io::Result<BackendOutput> {
        supervise(cmd, limits, deadline, Keep::Prefix)
    }

    fn supervise(
        cmd: &mut Command,
        limits: Limits,
        deadline: Instant,
        keep: Keep,
    ) -> io::Result<BackendOutput> {
        let mut signals = Signals::register()?;
        let mut child = cmd
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let pid = Pid::from_child(&child);
        let pidfd = pidfd_open(pid, PidfdFlags::NONBLOCK).ok();
        let captured = (|| {
            let mut streams = Streams::new(child.stdout.take(), child.stderr.take(), limits, keep)?;
            let stopped = watch(pid, pidfd.as_ref(), &mut streams, deadline, &mut signals)?;
            Ok::<_, io::Error>((streams, stopped))
        })();
        let needs_kill = !matches!(captured, Ok((_, Stop::Exited)));
        let status = stop_and_reap(&mut child, pid, needs_kill);
        // Restore default SIGINT/SIGTERM termination immediately once the child is reaped.
        drop(signals);
        let (mut streams, stopped) = captured?;
        let status = status?;
        drain_after_exit(&mut streams, Instant::now() + DRAIN_TIMEOUT)?;
        let (stdout, stderr) = streams.finish();
        Ok(BackendOutput {
            stdout,
            stderr,
            end: match stopped {
                Stop::Exited => End::Exited(status),
                Stop::Deadline => End::TimedOut,
                Stop::Signal(code) => End::Cancelled(code),
            },
        })
    }

    enum Stop {
        Exited,
        Deadline,
        Signal(u8),
    }

    /// Tail keeps the end of Cargo output; Prefix keeps the start of backend output.
    #[derive(Clone, Copy)]
    enum Keep {
        Tail,
        Prefix,
    }

    struct Signals {
        code: Arc<AtomicUsize>,
        wake: UnixStream,
        registrations: Vec<SigId>,
    }

    impl Signals {
        fn register() -> io::Result<Self> {
            ensure_default_termination_hooks()?;
            let (wake, notify) = UnixStream::pair()?;
            wake.set_nonblocking(true)?;
            let mut signals = Self {
                code: Arc::default(),
                wake,
                registrations: Vec::with_capacity(5),
            };
            // Register flag before self-pipe so `code()` is visible as soon as `wake` is readable.
            for (signal, exit_code) in [(SIGINT, 130), (SIGTERM, 143)] {
                signals.registrations.push(flag::register_usize(
                    signal,
                    signals.code.clone(),
                    exit_code,
                )?);
                signals
                    .registrations
                    .push(sig_pipe::register(signal, notify.try_clone()?)?);
            }
            // Catching SIGCHLD clears any inherited SIG_IGN (keeping children waitable)
            // and provides a poll wakeup fallback if pidfd_open is unavailable.
            signals
                .registrations
                .push(sig_pipe::register(SIGCHLD, notify)?);
            USE_DEFAULT_SIGNAL.store(false, Ordering::SeqCst);
            Ok(signals)
        }

        fn code(&self) -> Option<u8> {
            u8::try_from(self.code.load(Ordering::Relaxed))
                .ok()
                .filter(|code| *code != 0)
        }

        fn drain_wake(&mut self) {
            let mut discard = [0u8; 64];
            loop {
                match self.wake.read(&mut discard) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
    }

    impl Drop for Signals {
        fn drop(&mut self) {
            USE_DEFAULT_SIGNAL.store(true, Ordering::SeqCst);
            for &id in &self.registrations {
                unregister(id);
            }
        }
    }

    fn exited(pid: Pid) -> io::Result<bool> {
        loop {
            match waitid(
                WaitId::Pid(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            ) {
                Ok(status) => return Ok(status.is_some()),
                Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    struct Streams<O, E> {
        out: Pipe<O>,
        err: Pipe<E>,
        buf: Vec<u8>,
    }

    impl<O: AsFd + Read, E: AsFd + Read> Streams<O, E> {
        fn new(out: Option<O>, err: Option<E>, limits: Limits, keep: Keep) -> io::Result<Self> {
            Ok(Self {
                out: Pipe::new(out, limits, keep)?,
                err: Pipe::new(err, limits, keep)?,
                buf: vec![0; READ_BUF_LEN],
            })
        }

        fn drain(&mut self, max_chunks: usize) -> io::Result<bool> {
            let out_more = self.out.drain(&mut self.buf, max_chunks)?;
            let err_more = self.err.drain(&mut self.buf, max_chunks)?;
            Ok(out_more | err_more)
        }

        fn poll(&self, extra: &[BorrowedFd<'_>], timeout: Duration) -> io::Result<()> {
            let mut fds = Vec::with_capacity(2 + extra.len());
            if !self.out.closed {
                fds.push(PollFd::new(&self.out.input, PollFlags::IN));
            }
            if !self.err.closed {
                fds.push(PollFd::new(&self.err.input, PollFlags::IN));
            }
            for fd in extra {
                fds.push(PollFd::new(fd, PollFlags::IN));
            }
            let ts = Timespec::try_from(timeout).unwrap_or(Timespec {
                tv_sec: i64::MAX,
                tv_nsec: 0,
            });
            match poll(&mut fds, Some(&ts)) {
                Ok(_) | Err(Errno::INTR) => Ok(()),
                Err(error) => Err(error.into()),
            }
        }

        fn finish(self) -> (Capture, Capture) {
            (self.out.finish(), self.err.finish())
        }
    }

    fn watch<O: Read + AsFd, E: Read + AsFd>(
        pid: Pid,
        pidfd: Option<&OwnedFd>,
        streams: &mut Streams<O, E>,
        deadline: Instant,
        signals: &mut Signals,
    ) -> io::Result<Stop> {
        loop {
            // Drain prior wakeups before inspecting state so any signal arriving
            // afterwards leaves a byte in `signals.wake` and wakes `poll` at once.
            signals.drain_wake();
            let more = streams.drain(4)?;
            if let Some(code) = signals.code() {
                return Ok(Stop::Signal(code));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(Stop::Deadline);
            }
            if exited(pid)? {
                return Ok(Stop::Exited);
            }
            if more {
                continue;
            }
            if let Some(pidfd) = pidfd {
                streams.poll(&[signals.wake.as_fd(), pidfd.as_fd()], remaining)?;
            } else {
                streams.poll(&[signals.wake.as_fd()], remaining)?;
            }
        }
    }

    fn drain_after_exit<O: Read + AsFd, E: Read + AsFd>(
        streams: &mut Streams<O, E>,
        deadline: Instant,
    ) -> io::Result<()> {
        // Always perform at least one unconditional nonblocking drain pass before
        // checking the deadline, so scheduler preemption cannot discard buffered output.
        loop {
            let more = streams.drain(16)?;
            if streams.out.closed && streams.err.closed {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            if more {
                continue;
            }
            streams.poll(&[], remaining)?;
        }
    }

    fn stop_and_reap(child: &mut Child, pid: Pid, needs_kill: bool) -> io::Result<ExitStatus> {
        let group = kill_process_group(pid, Signal::KILL);
        // Always SIGKILL the direct child if it has not exited (or if group kill failed):
        // a backend that moved out of its initial process group would otherwise block wait().
        if needs_kill || !matches!(group, Ok(()) | Err(Errno::SRCH)) {
            let _ = child.kill();
        }
        let status = child.wait()?;
        match group {
            Ok(()) | Err(Errno::SRCH) => Ok(status),
            Err(error) => Err(error.into()),
        }
    }

    struct Pipe<R> {
        input: R,
        kept: Kept,
        closed: bool,
    }

    impl<R: AsFd + Read> Pipe<R> {
        fn new(input: Option<R>, limits: Limits, keep: Keep) -> io::Result<Self> {
            let input = input.ok_or_else(|| io::Error::other("could not capture pipes"))?;
            fcntl_setfl(&input, fcntl_getfl(&input)? | OFlags::NONBLOCK)?;
            Ok(Self {
                input,
                kept: Kept::new(limits, keep),
                closed: false,
            })
        }

        /// Drain up to `max_chunks` nonblocking reads; returns `true` if more data may be ready.
        fn drain(&mut self, buf: &mut [u8], max_chunks: usize) -> io::Result<bool> {
            if self.closed {
                return Ok(false);
            }
            for _ in 0..max_chunks {
                match self.input.read(buf) {
                    Ok(0) => {
                        self.closed = true;
                        return Ok(false);
                    }
                    Ok(len) => self.kept.push(&buf[..len]),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                    Err(error) => return Err(error),
                }
            }
            Ok(true)
        }

        fn finish(self) -> Capture {
            self.kept.finish(self.closed)
        }
    }

    /// Retained bytes for one stream in either keep mode.
    enum Kept {
        Tail(Tail),
        Prefix(Capture),
    }

    impl Kept {
        fn new(limits: Limits, keep: Keep) -> Self {
            match keep {
                Keep::Tail => Self::Tail(Tail::new(limits)),
                Keep::Prefix => Self::Prefix(Capture::new(limits)),
            }
        }

        fn push(&mut self, data: &[u8]) {
            match self {
                Self::Tail(tail) => tail.push(data),
                Self::Prefix(capture) => capture.push(data),
            }
        }

        /// An unclosed pipe means the capture is incomplete; flag it as truncated.
        fn finish(self, closed: bool) -> Capture {
            match self {
                Self::Tail(tail) => {
                    Capture::from_retained(tail.bytes.into(), tail.truncated || !closed)
                }
                Self::Prefix(mut capture) => {
                    capture.truncated |= !closed;
                    capture
                }
            }
        }
    }

    /// Keep a byte and line suffix; an unterminated last line consumes one line of budget.
    struct Tail {
        limits: Limits,
        bytes: VecDeque<u8>,
        newlines: usize,
        truncated: bool,
    }

    impl Tail {
        fn new(limits: Limits) -> Self {
            Self {
                limits,
                bytes: VecDeque::new(),
                newlines: 0,
                truncated: false,
            }
        }

        fn push(&mut self, data: &[u8]) {
            if data.is_empty() {
                return;
            }
            if self.limits.bytes == 0 || self.limits.lines == 0 {
                self.truncated = true;
                return;
            }
            let slice = if data.len() >= self.limits.bytes {
                self.truncated |= !self.bytes.is_empty() || data.len() > self.limits.bytes;
                self.bytes.clear();
                self.newlines = 0;
                &data[data.len() - self.limits.bytes..]
            } else {
                data
            };
            for &byte in slice {
                if self.bytes.len() == self.limits.bytes {
                    self.discard();
                }
                self.bytes.push_back(byte);
                self.newlines += usize::from(byte == b'\n');
                if self.newlines + usize::from(byte != b'\n') > self.limits.lines {
                    while self.discard() != Some(b'\n') && !self.bytes.is_empty() {}
                }
            }
        }

        fn discard(&mut self) -> Option<u8> {
            let byte = self.bytes.pop_front();
            self.newlines -= usize::from(byte == Some(b'\n'));
            self.truncated = true;
            byte
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Write;

        #[test]
        fn tail_caps_bytes_and_retains_an_unterminated_final_line() {
            let mut tail = Tail::new(Limits { bytes: 5, lines: 1 });
            tail.push(b"old\nlo");
            tail.push(b"ng-line");
            assert_eq!(tail.bytes.into_iter().collect::<Vec<_>>(), b"-line");
            assert!(tail.truncated);
        }

        /// Independent reference oracle: longest suffix of `input` within `limits`.
        fn oracle_tail(input: &[u8], limits: Limits) -> (Vec<u8>, bool) {
            if limits.bytes == 0 || limits.lines == 0 {
                return (Vec::new(), !input.is_empty());
            }
            let start_bound = input.len().saturating_sub(limits.bytes);
            let window = &input[start_bound..];
            let mut newlines = 0usize;
            let mut cut = 0usize;
            for (idx, &byte) in window.iter().enumerate().rev() {
                if byte == b'\n' {
                    // A trailing '\n' ends a line without starting a new one after it.
                    if idx + 1 < window.len() {
                        newlines += 1;
                    }
                }
                let lines = newlines + usize::from(window.last().is_some());
                if lines > limits.lines {
                    cut = idx + 1;
                    break;
                }
            }
            let kept = window[cut..].to_vec();
            (kept.clone(), kept.len() < input.len())
        }

        struct Lcg(u64);

        impl Lcg {
            fn next(&mut self) -> u64 {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                self.0
            }

            fn range(&mut self, upper: usize) -> usize {
                ((self.next() >> 32) as usize) % upper
            }
        }

        #[test]
        fn tail_capture_matches_oracle_across_arbitrary_streams_and_chunks() {
            let mut rng = Lcg(0x5EED_BEEF_0002);
            for case in 0..2_000 {
                let len = rng.range(160);
                let mut stream = Vec::with_capacity(len);
                for _ in 0..len {
                    let roll = rng.range(8);
                    let byte = match roll {
                        0..=2 => b'\n',
                        3 => b'\r',
                        4 => 0,
                        _ => b'a' + (rng.range(26) as u8),
                    };
                    stream.push(byte);
                }
                let limits = Limits {
                    bytes: rng.range(64),
                    lines: rng.range(16),
                };
                let (expected_data, expected_truncated) = oracle_tail(&stream, limits);

                // Whole stream in one push.
                let mut whole = Tail::new(limits);
                whole.push(&stream);
                let whole_bytes: Vec<u8> = whole.bytes.into();
                assert_eq!(
                    whole_bytes, expected_data,
                    "case {case} whole data mismatch (limits=({}, {}), input={:?})",
                    limits.bytes, limits.lines, stream
                );
                assert_eq!(
                    whole.truncated, expected_truncated,
                    "case {case} whole truncated mismatch"
                );

                // Randomized chunks (including 0-byte, 1-byte, and >limits.bytes chunks).
                let mut chunked = Tail::new(limits);
                let mut pos = 0;
                while pos < stream.len() {
                    let take = rng.range(80).min(stream.len() - pos);
                    chunked.push(&stream[pos..pos + take]);
                    pos += take;
                }
                chunked.push(b"");
                let chunked_bytes: Vec<u8> = chunked.bytes.into();
                assert_eq!(
                    chunked_bytes, expected_data,
                    "case {case} chunked data mismatch"
                );
                assert_eq!(
                    chunked.truncated, expected_truncated,
                    "case {case} chunked truncated mismatch"
                );
            }
        }

        #[test]
        fn post_exit_drain_recovers_buffered_data_even_when_deadline_already_passed() {
            let (out_r, mut out_w) = UnixStream::pair().unwrap();
            let (err_r, mut err_w) = UnixStream::pair().unwrap();
            out_w.write_all(b"buffered stdout\n").unwrap();
            err_w.write_all(b"buffered stderr\n").unwrap();
            drop(out_w);
            drop(err_w);

            let limits = Limits {
                bytes: 1024,
                lines: 10,
            };
            let mut streams = Streams::new(Some(out_r), Some(err_r), limits, Keep::Prefix).unwrap();
            // Simulate >=50ms preemption by passing an already-expired deadline.
            let expired = Instant::now() - Duration::from_secs(1);
            drain_after_exit(&mut streams, expired).unwrap();
            let (out, err) = streams.finish();
            assert_eq!(out.data, b"buffered stdout\n");
            assert!(!out.truncated);
            assert_eq!(err.data, b"buffered stderr\n");
            assert!(!err.truncated);
        }
    }
}
