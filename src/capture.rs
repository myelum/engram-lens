//! Cap both streams without ending a backend early or replacing its exit status.

use std::{
    io,
    process::{Command, ExitStatus},
    time::Instant,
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
        if data.is_empty() {
            return;
        }
        if self.left.bytes == 0 || self.left.lines == 0 {
            self.truncated = true;
            return;
        }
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

    pub fn remaining(&self) -> Limits {
        self.left
    }

    #[cfg(target_os = "linux")]
    pub fn from_retained(data: Vec<u8>, truncated: bool) -> Self {
        Self {
            data,
            truncated,
            left: Limits { bytes: 0, lines: 0 },
        }
    }
}

/// Detached pipe reader used by the portable non-Linux runner (also unit-tested on Linux).
#[cfg(any(not(target_os = "linux"), test))]
mod reader {
    use super::{Capture, Limits};
    use std::{
        io::{self, Read},
        sync::{Arc, Mutex},
        thread,
    };

    pub(super) struct Reader {
        state: Arc<Mutex<Stream>>,
    }

    struct Stream {
        capture: Option<Capture>,
        done: bool,
        error: Option<io::Error>,
    }

    impl Reader {
        pub(super) fn spawn(mut input: impl Read + Send + 'static, limits: Limits) -> Self {
            let state = Arc::new(Mutex::new(Stream {
                capture: Some(Capture::new(limits)),
                done: false,
                error: None,
            }));
            let shared = state.clone();
            thread::spawn(move || {
                let mut chunk = vec![0; 65_536];
                loop {
                    let len = match input.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(len) => len,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => {
                            if let Ok(mut stream) = shared.lock() {
                                stream.error = Some(error);
                                stream.done = true;
                            }
                            return;
                        }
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

        pub(super) fn done(&self) -> bool {
            self.state.lock().is_ok_and(|stream| stream.done)
        }

        pub(super) fn finish(&self) -> io::Result<Capture> {
            let mut stream = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(error) = stream.error.take() {
                return Err(error);
            }
            Ok(match stream.capture.take() {
                Some(mut capture) => {
                    capture.truncated |= !stream.done;
                    capture
                }
                None => Capture::new(Limits { bytes: 0, lines: 0 }),
            })
        }
    }
}

/// Portable fallback for platforms without the Linux process-group runner.
/// Reader threads are detached, so a descendant that keeps an inherited pipe
/// open cannot block the call; the final drain is bounded by a fixed deadline.
#[cfg(not(target_os = "linux"))]
mod fallback {
    use super::{BackendOutput, End, Limits, reader::Reader};
    use std::{
        io,
        process::{Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    use wait_timeout::ChildExt;

    /// Bound the final drain even if a descendant keeps the pipes open.
    const DRAIN: Duration = Duration::from_millis(50);

    pub(super) fn run(
        cmd: &mut Command,
        limits: Limits,
        deadline: Instant,
    ) -> io::Result<BackendOutput> {
        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let pipes = child.stdout.take().zip(child.stderr.take());
        let Some((stdout, stderr)) = pipes else {
            stop(&mut child);
            return Err(io::Error::other("could not capture backend pipes"));
        };
        let out = Reader::spawn(stdout, limits);
        let err = Reader::spawn(stderr, limits);
        let timeout = deadline.saturating_duration_since(Instant::now());
        let status = if timeout.is_zero() {
            Ok(None)
        } else {
            child.wait_timeout(timeout)
        };
        if !matches!(status, Ok(Some(_))) {
            stop(&mut child);
        }
        let drain_deadline = Instant::now() + DRAIN;
        while !(out.done() && err.done()) && Instant::now() < drain_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        let end = status?.map_or(End::TimedOut, End::Exited);
        Ok(BackendOutput {
            stdout: out.finish()?,
            stderr: err.finish()?,
            end,
        })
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
    deadline: Instant,
) -> io::Result<BackendOutput> {
    #[cfg(target_os = "linux")]
    return crate::check::run_prefix(cmd, limits, deadline);
    #[cfg(not(target_os = "linux"))]
    fallback::run(cmd, limits, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, time::Duration};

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

    /// Independent reference oracle: longest prefix of `input` within `limits`.
    fn oracle_prefix(input: &[u8], limits: Limits) -> (Vec<u8>, bool) {
        if limits.bytes == 0 || limits.lines == 0 {
            return (Vec::new(), !input.is_empty());
        }
        let mut kept = Vec::new();
        let mut newlines = 0usize;
        for &byte in input {
            if kept.len() == limits.bytes || newlines == limits.lines {
                return (kept, true);
            }
            kept.push(byte);
            if byte == b'\n' {
                newlines += 1;
            }
        }
        (kept, false)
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
    fn prefix_capture_matches_oracle_across_arbitrary_streams_and_chunks() {
        let mut rng = Lcg(0x5EED_CAFE_0001);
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
            let (expected_data, expected_truncated) = oracle_prefix(&stream, limits);

            // Feed in one shot.
            let mut whole = Capture::new(limits);
            whole.push(&stream);
            assert_eq!(
                whole.data, expected_data,
                "case {case} whole data mismatch (limits=({}, {}))",
                limits.bytes, limits.lines
            );
            assert_eq!(
                whole.truncated, expected_truncated,
                "case {case} whole truncated mismatch"
            );

            // Feed in randomized chunks (including empty and 1-byte chunks).
            let mut chunked = Capture::new(limits);
            let mut pos = 0;
            while pos < stream.len() {
                let take = rng.range(12).min(stream.len() - pos);
                chunked.push(&stream[pos..pos + take]);
                pos += take;
            }
            chunked.push(b"");
            assert_eq!(
                chunked.data, expected_data,
                "case {case} chunked data mismatch"
            );
            assert_eq!(
                chunked.truncated, expected_truncated,
                "case {case} chunked truncated mismatch"
            );
        }
    }

    struct FailingReader {
        steps: Vec<io::Result<Vec<u8>>>,
    }

    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.steps.is_empty() {
                return Ok(0);
            }
            match self.steps.remove(0) {
                Ok(bytes) => {
                    let n = bytes.len().min(buf.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    Ok(n)
                }
                Err(error) => Err(error),
            }
        }
    }

    #[test]
    fn fallback_reader_propagates_read_errors_instead_of_faking_eof() {
        let reader = reader::Reader::spawn(
            FailingReader {
                steps: vec![
                    Ok(b"partial\n".to_vec()),
                    Err(io::Error::new(io::ErrorKind::Interrupted, "retry")),
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "injected failure",
                    )),
                ],
            },
            Limits {
                bytes: 128,
                lines: 10,
            },
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !reader.done() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        let error = match reader.finish() {
            Ok(_) => panic!("expected read error to propagate"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(error.to_string().contains("injected failure"));
    }

    #[test]
    fn fallback_reader_retries_eintr_and_captures_clean_eof() {
        let reader = reader::Reader::spawn(
            FailingReader {
                steps: vec![
                    Err(io::Error::new(io::ErrorKind::Interrupted, "retry")),
                    Ok(b"ok\n".to_vec()),
                ],
            },
            Limits {
                bytes: 128,
                lines: 10,
            },
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !reader.done() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        let captured = reader.finish().expect("clean EOF after EINTR");
        assert_eq!(captured.data, b"ok\n");
        assert!(!captured.truncated);
    }
}
