//! Linux subprocess supervisor: capture bounded output and stop the group before reaping.

use crate::capture::{BackendOutput, Limits};
use std::{io, process::Command, time::Duration};

/// Supervise a fixed, opt-in Cargo invocation rather than executing arbitrary shell text.
pub(crate) fn run(
    cmd: &mut Command,
    limits: Limits,
    timeout: Duration,
) -> io::Result<BackendOutput> {
    #[cfg(target_os = "linux")]
    return linux::run(cmd, limits, timeout);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cmd, limits, timeout);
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
    timeout: Duration,
) -> io::Result<BackendOutput> {
    linux::run_prefix(cmd, limits, timeout)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::capture::{Capture, End};
    use rustix::{
        fs::{OFlags, fcntl_getfl, fcntl_setfl},
        io::Errno,
        process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid},
    };
    use signal_hook::{
        SigId,
        consts::{SIGINT, SIGTERM},
        flag,
        low_level::unregister,
    };
    use std::{
        collections::VecDeque,
        io::Read,
        os::{fd::AsFd, unix::process::CommandExt},
        process::{Child, ExitStatus, Stdio},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
        time::Instant,
    };

    pub(super) fn run(
        cmd: &mut Command,
        limits: Limits,
        timeout: Duration,
    ) -> io::Result<BackendOutput> {
        supervise(cmd, limits, timeout, Keep::Tail)
    }

    /// Keep a bounded prefix and stop the backend group on timeout or interrupt.
    pub(super) fn run_prefix(
        cmd: &mut Command,
        limits: Limits,
        timeout: Duration,
    ) -> io::Result<BackendOutput> {
        supervise(cmd, limits, timeout, Keep::Prefix)
    }

    fn supervise(
        cmd: &mut Command,
        limits: Limits,
        timeout: Duration,
        keep: Keep,
    ) -> io::Result<BackendOutput> {
        let signals = Interrupt::register()?;
        let deadline = Instant::now() + timeout;
        let mut child = cmd
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let pid = Pid::from_child(&child);
        let captured = (|| {
            let mut out = Pipe::new(child.stdout.take(), limits, keep)?;
            let mut err = Pipe::new(child.stderr.take(), limits, keep)?;
            let stopped = watch(pid, &mut out, &mut err, deadline, &signals)?;
            Ok::<_, io::Error>((out, err, stopped))
        })();
        let status = stop_and_reap(&mut child, pid);
        let (mut out, mut err, stopped) = captured?;
        let status = status?;
        // Bound the final drain even if an external helper escaped the process group.
        let deadline = Instant::now() + Duration::from_millis(50);
        while !(out.closed && err.closed) && Instant::now() < deadline {
            if !(out.pump()? | err.pump()?) {
                thread::sleep(Duration::from_millis(2));
            }
        }
        Ok(BackendOutput {
            stdout: out.finish(),
            stderr: err.finish(),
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

    struct Interrupt {
        code: Arc<AtomicUsize>,
        registrations: Vec<SigId>,
    }

    impl Interrupt {
        fn register() -> io::Result<Self> {
            let mut signals = Self {
                code: Arc::default(),
                registrations: Vec::new(),
            };
            for (signal, code) in [(SIGINT, 130), (SIGTERM, 143)] {
                signals.registrations.push(flag::register_usize(
                    signal,
                    signals.code.clone(),
                    code,
                )?);
            }
            Ok(signals)
        }

        fn code(&self) -> Option<u8> {
            u8::try_from(self.code.load(Ordering::Relaxed))
                .ok()
                .filter(|code| *code != 0)
        }
    }

    impl Drop for Interrupt {
        fn drop(&mut self) {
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

    fn watch(
        pid: Pid,
        out: &mut Pipe<impl Read + AsFd>,
        err: &mut Pipe<impl Read + AsFd>,
        deadline: Instant,
        signals: &Interrupt,
    ) -> io::Result<Stop> {
        loop {
            let progress = out.pump()? | err.pump()?;
            if let Some(code) = signals.code() {
                return Ok(Stop::Signal(code));
            }
            if exited(pid)? {
                return Ok(Stop::Exited);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(Stop::Deadline);
            }
            if !progress {
                thread::sleep(remaining.min(Duration::from_millis(4)));
            }
        }
    }

    fn stop_and_reap(child: &mut Child, pid: Pid) -> io::Result<ExitStatus> {
        // NOWAIT leaves an exited child unreaped and its PID reserved while we signal its group.
        exited(pid)?;
        let group = kill_process_group(pid, Signal::KILL);
        if !matches!(group, Ok(()) | Err(Errno::SRCH)) {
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

        fn pump(&mut self) -> io::Result<bool> {
            if self.closed {
                return Ok(false);
            }
            let mut bytes = [0; 8192];
            match self.input.read(&mut bytes) {
                Ok(0) => {
                    self.closed = true;
                    Ok(false)
                }
                Ok(len) => {
                    self.kept.push(&bytes[..len]);
                    Ok(true)
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    Ok(false)
                }
                Err(error) => Err(error),
            }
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
                    let mut result = Capture::new(tail.limits);
                    result.data = tail.bytes.into();
                    result.truncated = tail.truncated || !closed;
                    result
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
            for &byte in data {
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

        #[test]
        fn tail_caps_bytes_and_retains_an_unterminated_final_line() {
            let mut tail = Tail::new(Limits { bytes: 5, lines: 1 });
            tail.push(b"old\nlo");
            tail.push(b"ng-line");
            assert_eq!(tail.bytes.into_iter().collect::<Vec<_>>(), b"-line");
            assert!(tail.truncated);
        }
    }
}
