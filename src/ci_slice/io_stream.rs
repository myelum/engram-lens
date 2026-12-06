//! Deadline-bounded file/stdin streaming and stdout writing for `ci-slice`.

use super::{check_deadline, scanner::Scanner};
use std::{
    io::{self, Read, Write},
    sync::mpsc,
    thread,
    time::Instant,
};

const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Write `data` to stdout without blocking past `deadline` (exits 124 if stdout stalls).
pub(crate) fn write_stdout_with_deadline(data: Vec<u8>, deadline: Instant) -> io::Result<()> {
    check_deadline(deadline)?;
    let (tx, rx) = mpsc::sync_channel::<io::Result<()>>(1);
    thread::spawn(move || {
        let mut stdout = io::stdout().lock();
        let res = match stdout.write_all(&data).and_then(|()| stdout.flush()) {
            Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error),
            _ => Ok(()),
        };
        let _ = tx.send(res);
    });
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ci-slice timed out writing stdout",
        ));
    }
    match rx.recv_timeout(remaining) {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ci-slice timed out writing stdout",
        )),
    }
}

pub(crate) fn scan_file(
    reader: &mut impl Read,
    scanner: &mut Scanner,
    deadline: Instant,
) -> io::Result<()> {
    let mut buf = vec![0u8; READ_CHUNK_BYTES];
    loop {
        check_deadline(deadline)?;
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if scanner.feed_chunk(&buf[..n], deadline)? {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Read stdin via a bounded background channel so idle/blocked pipes honor `--timeout-ms`.
pub(crate) fn scan_stdin(scanner: &mut Scanner, deadline: Instant) -> io::Result<()> {
    let (tx, rx) = mpsc::sync_channel::<io::Result<Vec<u8>>>(4);
    thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = vec![0u8; READ_CHUNK_BYTES];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(Ok(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = tx.send(Err(e));
                    break;
                }
            }
        }
    });
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ci-slice timed out waiting for stdin",
            ));
        }
        match rx.recv_timeout(remaining) {
            Ok(Ok(chunk)) => {
                if scanner.feed_chunk(&chunk, deadline)? {
                    break;
                }
            }
            Ok(Err(err)) => return Err(err),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ci-slice timed out waiting for stdin",
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}
