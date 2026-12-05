//! Bounded, single-pass reads across files and inclusive line intervals.

use crate::capture::{Capture, Limits};
use clap::{Args, value_parser};
use std::{
    fs,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, Instant},
};

/// The same set of intervals applies to each file, under one shared output budget.
#[derive(Args)]
pub(crate) struct ReadArgs {
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[arg(long, value_parser = value_parser!(u64).range(1..=1_000_000_000))]
    from: Option<u64>,
    #[arg(long, value_parser = value_parser!(u64).range(1..=1_000_000_000))]
    to: Option<u64>,
    /// Inclusive START:END interval; repeat to select more lines.
    #[arg(long = "range", conflicts_with_all = ["from", "to"])]
    ranges: Vec<Interval>,
}

#[derive(Clone, Copy)]
struct Interval {
    start: u64,
    end: u64,
}

impl FromStr for Interval {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let error = "expected START:END with 1 <= START <= END <= 1000000000";
        let (start, end) = text.split_once(':').ok_or(error)?;
        let start = start.parse().map_err(|_| error)?;
        let end = end.parse().map_err(|_| error)?;
        if start == 0 || start > end || end > 1_000_000_000 {
            return Err(error);
        }
        Ok(Self { start, end })
    }
}

/// Return numbered ranges in file order with no duplicate lines, even for overlapping ranges.
pub(crate) fn run(args: &ReadArgs, limits: Limits, timeout: Duration) -> io::Result<Capture> {
    let mut ranges = args.ranges.clone();
    if ranges.is_empty() {
        let start = args.from.unwrap_or(1);
        let end = args.to.unwrap_or(u64::MAX);
        if start > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--to must be at least --from",
            ));
        }
        ranges.push(Interval { start, end });
    }
    ranges.sort_unstable_by_key(|range| range.start);
    let deadline = Instant::now() + timeout;
    let mut out = Capture::new(limits);
    for path in &args.paths {
        if args.paths.len() > 1 {
            if out.data.last().is_some_and(|byte| *byte != b'\n') {
                out.push(b"\n");
            }
            let label: String = path
                .to_string_lossy()
                .chars()
                .flat_map(char::escape_debug)
                .collect();
            out.push(format!("== {label} ==\n").as_bytes());
        }
        if out.truncated {
            break;
        }
        let file = open_regular(path)?;
        read_ranges(&mut BufReader::new(file), &ranges, deadline, &mut out)?;
        if out.truncated {
            break;
        }
    }
    Ok(out)
}

fn read_ranges(
    input: &mut impl BufRead,
    ranges: &[Interval],
    deadline: Instant,
    out: &mut Capture,
) -> io::Result<()> {
    let mut line = 1;
    let mut at_start = true;
    let mut index = 0;
    while !out.truncated {
        while ranges.get(index).is_some_and(|range| range.end < line) {
            index += 1;
        }
        let Some(range) = ranges.get(index) else {
            break;
        };
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "read timed out"));
        }
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let len = newline.map_or(chunk.len(), |position| position + 1);
        if line >= range.start {
            if at_start {
                out.push(format!("{line}: ").as_bytes());
            }
            out.push(&chunk[..len]);
        }
        at_start = newline.is_some();
        line += u64::from(at_start);
        input.consume(len);
    }
    Ok(())
}

/// Open a regular file and recheck the descriptor before passing it to a reader or backend.
pub(crate) fn open_regular(path: &Path) -> io::Result<fs::File> {
    let error = || io::Error::new(io::ErrorKind::InvalidInput, "input must be a regular file");
    if !path.metadata()?.is_file() {
        return Err(error());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Avoid blocking on a FIFO swapped in after the metadata check.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(error());
    }
    Ok(file)
}
