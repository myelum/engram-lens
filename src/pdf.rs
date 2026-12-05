//! Local PDF metadata and page-range text via Poppler, with byte-bounded page labels.

use crate::capture::{Capture, Limits};
use clap::{Args, value_parser};
use std::{
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const MAX_PAGES: u32 = 50;

/// By default extract three pages starting at `from`; each request has a page cap.
#[derive(Args)]
pub(crate) struct PdfText {
    path: PathBuf,
    #[arg(long, default_value_t = 1, value_parser = value_parser!(u32).range(1..=1_000_000))]
    from: u32,
    #[arg(long, value_parser = value_parser!(u32).range(1..=1_000_000))]
    to: Option<u32>,
}

/// Inspect only a local regular file, passed on stdin so no path reaches the backend argv.
pub(crate) fn info(path: &Path) -> io::Result<Command> {
    let mut cmd = Command::new("pdfinfo");
    cmd.env("LC_ALL", "C")
        .arg("-")
        .stdin(Stdio::from(crate::read::open_regular(path)?));
    Ok(cmd)
}

impl PdfText {
    /// Choose an inclusive page interval and request explicit UTF-8 output with page breaks.
    pub(crate) fn command(&self) -> io::Result<Command> {
        let last = self.to.unwrap_or((self.from + 2).min(1_000_000));
        if last < self.from || last - self.from >= MAX_PAGES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PDF interval must contain 1–50 pages",
            ));
        }
        let mut cmd = Command::new("pdftotext");
        cmd.env("LC_ALL", "C")
            .args([
                "-f",
                &self.from.to_string(),
                "-l",
                &last.to_string(),
                "-layout",
                "-enc",
                "UTF-8",
            ])
            .args(["-", "-"])
            .stdin(Stdio::from(crate::read::open_regular(&self.path)?));
        Ok(cmd)
    }

    /// Convert Poppler form feeds into labels without bypassing the caller's capture limits.
    pub(crate) fn label(&self, raw: Capture, limits: Limits) -> Capture {
        let mut out = Capture::new(limits);
        let mut parts = raw.data.split(|b| *b == b'\x0c').peekable();
        let mut page = self.from;
        while let Some(bytes) = parts.next() {
            if bytes.is_empty() && parts.peek().is_none() {
                break;
            }
            if out.data.last().is_some_and(|byte| *byte != b'\n') {
                out.push(b"\n");
            }
            out.push(format!("== page {page} ==\n").as_bytes());
            out.push(bytes);
            if out.truncated {
                break;
            }
            page += 1;
        }
        out.truncated |= raw.truncated;
        out
    }
}
