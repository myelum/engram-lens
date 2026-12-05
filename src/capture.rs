//! Cap both streams without ending a backend early or replacing its exit status.

use std::{
    io,
    process::{Command, ExitStatus},
    time::Duration,
};

/// Separate limits apply to each output stream.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub bytes: usize,
    pub lines: usize,
}

/// A bounded prefix; extra input is discarded without growing memory.
pub(crate) struct Capture {
    pub data: Vec<u8>,
    pub truncated: bool,
    left: Limits,
}

impl Capture {
    pub fn new(left: Limits) -> Self {
        Self {
            data: Vec::new(),
            truncated: false,
            left,
        }
    }

    /// Keep a byte and line prefix, marking truncation only on excess data.
    pub fn push(&mut self, data: &[u8]) {
        let len = data.len().min(self.left.bytes);
        let mut end = 0;
        while end < len && self.left.lines > 0 {
            self.left.lines -= usize::from(data[end] == b'\n');
            end += 1;
        }
        self.data.extend_from_slice(&data[..end]);
        self.left.bytes -= end;
        self.truncated |= end < data.len();
    }
}

/// Portable fallback for platforms without the Linux process-group runner.
/// Reader threads are detached, so a descendant that keeps an inherited pipe
/// open cannot block the call; the final drain is bounded by a fixed deadline.
#[cfg(not(target_os = "linux"))]
mod fallback {
    use super::{BackendOutput, Capture, End, Limits};
    use std::{
        io::{self, Read},
        process::{Child, Command, Stdio},
        sync::{Arc, Mutex},
        thread,
        time::{Duration, Instant},
    };
    use wait_timeout::ChildExt;

    /// Bound the final drain even if a descendant keeps the pipes open.
    const DRAIN: Duration = Duration::from_millis(50);

    pub(super) fn run(
        cmd: &mut Command,
        limits: Limits,
        timeout: Duration,
    ) -> io::Result<BackendOutput> {
        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let pipes = child.stdout.take().zip(child.stderr.take());
        let Some((stdout, stderr)) = pipes else {
            stop(&mut child);
            return Err(io::Error::other("could not capture backend pipes"));
        };
        let out = Reader::spawn(stdout, limits);
        let err = Reader::spawn(stderr, limits);
        let status = child.wait_timeout(timeout);
        if !matches!(status, Ok(Some(_))) {
            stop(&mut child);
        }
        let deadline = Instant::now() + DRAIN;
        while !(out.done() && err.done()) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        Ok(BackendOutput {
            stdout: out.finish(),
            stderr: err.finish(),
            end: status?.map_or(End::TimedOut, End::Exited),
        })
    }

    struct Reader {
        state: Arc<Mutex<Stream>>,
    }

    struct Stream {
        capture: Option<Capture>,
        done: bool,
    }

    impl Reader {
        fn spawn(input: impl Read + Send + 'static, limits: Limits) -> Self {
            let state = Arc::new(Mutex::new(Stream {
                capture: Some(Capture::new(limits)),
                done: false,
            }));
            let shared = state.clone();
            thread::spawn(move || {
                let mut chunk = [0; 8192];
                loop {
                    // A read error or EOF ends the stream; retained data stays bounded.
                    let len = match input.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(len) => len,
                    };
                    let Ok(mut stream) = shared.lock() else { break };
                    let Some(capture) = stream.capture.as_mut() else {
                        break;
                    };
                    capture.push(&chunk[..len]);
                }
                if let Ok(mut stream) = shared.lock() {
                    stream.done = true;
                }
            });
            Self { state }
        }

        fn done(&self) -> bool {
            self.state.lock().is_ok_and(|stream| stream.done)
        }

        fn finish(&self) -> Capture {
            let mut stream = self.state.lock().unwrap_or_else(|error| error.into_inner());
            match stream.capture.take() {
                Some(mut capture) => {
                    capture.truncated |= !stream.done;
                    capture
                }
                None => Capture::new(Limits { bytes: 0, lines: 0 }),
            }
        }
    }

    fn stop(child: &mut Child) {
        // A concurrent normal exit can make kill fail; wait still reaps the child.
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Distinguish wrapper deadlines and interruptions from genuine backend exit codes.
pub(crate) enum End {
    Exited(ExitStatus),
    TimedOut,
    #[cfg(target_os = "linux")]
    Cancelled(u8),
}

/// The two retained streams and the reason the backend stopped.
pub(crate) struct BackendOutput {
    pub stdout: Capture,
    pub stderr: Capture,
    pub end: End,
}

/// On Linux this reuses the process-group runner in `check`, so the call
/// returns even when a descendant keeps an inherited pipe open; elsewhere a
/// bounded portable fallback applies.
pub(crate) fn run(
    cmd: &mut Command,
    limits: Limits,
    timeout: Duration,
) -> io::Result<BackendOutput> {
    #[cfg(target_os = "linux")]
    return crate::check::run_prefix(cmd, limits, timeout);
    #[cfg(not(target_os = "linux"))]
    fallback::run(cmd, limits, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_limit_tracks_exact_boundaries_across_chunks() {
        for (input, clipped) in [
            (b"123".as_slice(), false),
            (b"1234", false),
            (b"12345", true),
        ] {
            let mut out = Capture::new(Limits { bytes: 4, lines: 2 });
            for chunk in input.chunks(2) {
                out.push(chunk);
            }
            assert_eq!(out.data, input[..input.len().min(4)]);
            assert_eq!(out.truncated, clipped);
        }
    }
}
