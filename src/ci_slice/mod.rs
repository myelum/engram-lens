//! Deterministic Stage-0 CI/build/test log slicer (`engram-lens ci-slice`).
//!
//! 100% offline, zero-ML, zero-network: streams input incrementally with bounded memory
//! and deadline enforcement, strips ANSI/progress noise, short-circuits only unambiguous
//! clean logs or complete single-error Cargo JSON diagnostics, and emits a bounded `ir.v1`
//! envelope or plain text window.

mod ansi;
mod cargo_json;
mod detect;
mod envelope;
mod green;
mod hints;
mod json_parse;
mod scanner;
mod sha256;

use crate::{capture::Limits, read::open_regular};
use cargo_json::CargoFinal;
use clap::{Args, ValueEnum};
use envelope::{build_window, render_bounded_json, render_text};
use hints::merge_hints;
use scanner::{Scanner, clip_retained_line};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::Instant,
};

pub(crate) const DEFAULT_SLICE_LINES: usize = 250;
pub(crate) const HARD_MAX_SLICE_LINES: usize = 250;
pub(crate) const DEFAULT_SLICE_BYTES: usize = 24_000;
const READ_CHUNK_BYTES: usize = 64 * 1024;
const MAX_STREAM_BYTES: usize = 128 * 1024 * 1024;

/// Slice a verbose CI, compiler, or test log into a bounded failure window (`ir.v1`).
#[derive(Args)]
pub(crate) struct CiSliceArgs {
    /// Output format: compact `ir.v1` JSON (`ir`), pretty JSON (`json`), or plain text (`text`).
    #[arg(long, value_enum, default_value = "ir")]
    pub format: SliceFormat,
    /// Optional log file path; reads piped stdin when omitted or `-`.
    pub path: Option<PathBuf>,
}

impl CiSliceArgs {
    pub(crate) fn reads_stdin(&self) -> bool {
        self.path.as_deref().is_none_or(|p| p == Path::new("-"))
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum SliceFormat {
    Ir,
    Json,
    Text,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct FailureHints {
    pub error_code: Option<String>,
    pub primary_file: Option<String>,
    pub line_number: Option<u64>,
    pub failing_test: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct RetainedLine {
    pub line_no: usize,
    pub text: String,
    pub priority: u8,
}

impl RetainedLine {
    pub(crate) fn plain(line_no: usize, text: String) -> Self {
        Self {
            line_no,
            text,
            priority: 0,
        }
    }

    pub(crate) fn marker(text: String) -> Self {
        Self::plain(0, text)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Anchor {
    pub kind: &'static str,
    pub line: usize,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Empty,
    Clean,
    Failure,
    Unknown,
}

impl Outcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Clean => "clean",
            Self::Failure => "failure",
            Self::Unknown => "unknown",
        }
    }
}

pub(crate) struct SliceStats {
    pub input_lines: usize,
    pub input_bytes: usize,
    pub kept_lines: usize,
    pub kept_bytes: usize,
    pub dropped_lines: usize,
    pub ansi_stripped: bool,
    pub truncated: bool,
    pub truncation_reasons: Vec<&'static str>,
    pub approx_raw_tokens: usize,
    pub approx_emitted_tokens: usize,
    pub input_sha256: String,
}

impl SliceStats {
    pub(crate) fn add_reason(&mut self, reason: &'static str) {
        self.truncated = true;
        if !self.truncation_reasons.contains(&reason) {
            self.truncation_reasons.push(reason);
        }
    }
}

pub(crate) struct ScanOutput {
    pub input_lines: usize,
    pub input_bytes: usize,
    pub non_ws_lines: usize,
    pub stream_capped: bool,
    pub line_capped: bool,
    pub retained_line_clipped: bool,
    pub ansi_stripped: bool,
    pub malformed_escape: bool,
    pub completed_clean: bool,
    pub unexplained_lines: usize,
    pub input_sha256: String,
    pub cargo_final: CargoFinal,
    pub plain_hints: FailureHints,
    pub anchors: Vec<Anchor>,
    pub retained: (Vec<RetainedLine>, bool),
    pub green_tail: Vec<RetainedLine>,
    pub unknown_tail: Vec<RetainedLine>,
}

pub(crate) struct SliceResult {
    pub stage0_resolved: bool,
    pub outcome: Outcome,
    pub failure: FailureHints,
    pub stats: SliceStats,
    pub anchors: Vec<Anchor>,
    pub window: String,
}

/// Stream the input with deadline enforcement, slice deterministically, and render output.
pub(crate) fn run(args: &CiSliceArgs, limits: Limits, deadline: Instant) -> io::Result<String> {
    let max_lines = limits.lines.clamp(1, HARD_MAX_SLICE_LINES);
    let max_bytes = limits.bytes.max(1);
    let mut scanner = Scanner::new(MAX_STREAM_BYTES);
    match args.path.as_deref() {
        Some(p) if p != Path::new("-") => {
            let mut file = open_regular(p)?;
            scan_file(&mut file, &mut scanner, deadline)?;
        }
        _ => scan_stdin(&mut scanner, deadline)?,
    }
    check_deadline(deadline)?;
    let (mut result, window_lines) = assemble_result(scanner.into_output(), max_lines, max_bytes);
    check_deadline(deadline)?;
    let rendered = match args.format {
        SliceFormat::Ir => render_bounded_json(
            &mut result,
            &window_lines,
            max_lines,
            max_bytes,
            false,
            deadline,
        )?,
        SliceFormat::Json => render_bounded_json(
            &mut result,
            &window_lines,
            max_lines,
            max_bytes,
            true,
            deadline,
        )?,
        SliceFormat::Text => render_text(&result, &window_lines, max_lines, max_bytes),
    };
    check_deadline(deadline)?;
    Ok(rendered)
}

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

fn assemble_result(
    scan: ScanOutput,
    max_lines: usize,
    max_bytes: usize,
) -> (SliceResult, Vec<RetainedLine>) {
    let input_truncated = scan.stream_capped || scan.line_capped;
    let (mut stage0_resolved, outcome, failure, anchors, window_lines, extra_trunc) =
        match scan.cargo_final {
            CargoFinal::ResolvedClean => no_failure(true, Outcome::Clean, Vec::new(), false),
            CargoFinal::ResolvedError {
                failure,
                rendered_lines,
                anchor_line,
                anchor_text,
            } => {
                // P2-1: apply the same 1 KiB retained-line cap consistently to resolved Cargo windows.
                let mut resolved_clipped = false;
                let lines = rendered_lines
                    .into_iter()
                    .enumerate()
                    .map(|(i, text)| {
                        let (clipped_text, was_clipped) = clip_retained_line(text);
                        resolved_clipped |= was_clipped;
                        RetainedLine {
                            line_no: anchor_line,
                            text: clipped_text,
                            priority: if i == 0 { 3 } else { 0 },
                        }
                    })
                    .collect();
                let anchor = Anchor {
                    kind: "cargo_json_error",
                    line: anchor_line,
                    text: anchor_text,
                };
                (
                    !resolved_clipped,
                    Outcome::Failure,
                    failure,
                    vec![anchor],
                    lines,
                    resolved_clipped,
                )
            }
            CargoFinal::Unresolved {
                has_failure,
                fallback_failure,
            } => {
                let (lines, overflowed) = merge_mixed_lines(
                    scan.retained.0,
                    scan.unknown_tail,
                    scan.retained.1 || scan.retained_line_clipped,
                );
                let outcome = if has_failure || !scan.anchors.is_empty() {
                    Outcome::Failure
                } else {
                    Outcome::Unknown
                };
                let hints = merge_hints(fallback_failure, scan.plain_hints);
                (false, outcome, hints, scan.anchors, lines, overflowed)
            }
            CargoFinal::NotCargo => {
                let clean_ok = !input_truncated && !scan.malformed_escape;
                if scan.non_ws_lines == 0 && clean_ok {
                    no_failure(true, Outcome::Empty, Vec::new(), false)
                } else if !scan.anchors.is_empty() {
                    (
                        false,
                        Outcome::Failure,
                        scan.plain_hints,
                        scan.anchors,
                        scan.retained.0,
                        scan.retained.1 || scan.retained_line_clipped,
                    )
                } else if scan.completed_clean && scan.unexplained_lines == 0 && clean_ok {
                    no_failure(true, Outcome::Clean, scan.green_tail, false)
                } else {
                    let clipped =
                        scan.non_ws_lines > scan.unknown_tail.len() || scan.retained_line_clipped;
                    no_failure(false, Outcome::Unknown, scan.unknown_tail, clipped)
                }
            }
        };

    let (window, win_trunc) = build_window(&window_lines, max_lines, max_bytes);
    if stage0_resolved && outcome == Outcome::Failure && (extra_trunc || win_trunc) {
        stage0_resolved = false;
    }
    let kept_lines = if window.is_empty() {
        0
    } else {
        window.lines().count()
    };
    let kept_bytes = window.len();
    let mut stats = SliceStats {
        input_lines: scan.input_lines,
        input_bytes: scan.input_bytes,
        kept_lines,
        kept_bytes,
        dropped_lines: scan.input_lines.saturating_sub(kept_lines),
        ansi_stripped: scan.ansi_stripped,
        truncated: false,
        truncation_reasons: Vec::new(),
        approx_raw_tokens: scan.input_bytes.div_ceil(4),
        approx_emitted_tokens: kept_bytes.div_ceil(4),
        input_sha256: scan.input_sha256,
    };
    if scan.stream_capped {
        stats.add_reason("stream");
    }
    if scan.line_capped {
        stats.add_reason("line");
    }
    if extra_trunc || win_trunc {
        stats.add_reason("window");
    }
    let result = SliceResult {
        stage0_resolved,
        outcome,
        failure,
        stats,
        anchors,
        window,
    };
    (result, window_lines)
}

fn merge_mixed_lines(
    retained: Vec<RetainedLine>,
    unknown: Vec<RetainedLine>,
    already_overflowed: bool,
) -> (Vec<RetainedLine>, bool) {
    if unknown.is_empty() {
        return (retained, already_overflowed);
    }
    if retained.is_empty() {
        return (unknown, already_overflowed);
    }
    let mut combined: Vec<RetainedLine> = retained.into_iter().filter(|l| l.line_no > 0).collect();
    for mut u in unknown {
        if !combined
            .iter()
            .any(|r| r.line_no == u.line_no && r.text == u.text)
        {
            u.priority = u.priority.max(1);
            combined.push(u);
        }
    }
    combined.sort_by_key(|l| l.line_no);
    let capped = combined.len() > 520;
    if capped {
        combined.truncate(520);
    }
    (combined, already_overflowed || capped)
}

type OutcomeTuple = (
    bool,
    Outcome,
    FailureHints,
    Vec<Anchor>,
    Vec<RetainedLine>,
    bool,
);

fn no_failure(
    resolved: bool,
    outcome: Outcome,
    lines: Vec<RetainedLine>,
    extra_trunc: bool,
) -> OutcomeTuple {
    (
        resolved,
        outcome,
        FailureHints::default(),
        Vec::new(),
        lines,
        extra_trunc,
    )
}

pub(crate) fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ci-slice timed out",
        ));
    }
    Ok(())
}

fn scan_file(reader: &mut impl Read, scanner: &mut Scanner, deadline: Instant) -> io::Result<()> {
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
fn scan_stdin(scanner: &mut Scanner, deadline: Instant) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use ansi::clean_line;
    use std::{fmt::Write as _, time::Duration};

    fn slice_mem(input: &[u8], max_lines: usize, max_bytes: usize) -> SliceResult {
        slice_mem_with_cap(input, max_lines, max_bytes, MAX_STREAM_BYTES)
    }

    fn slice_mem_with_cap(
        input: &[u8],
        max_lines: usize,
        max_bytes: usize,
        stream_cap: usize,
    ) -> SliceResult {
        let mut scanner = Scanner::new(stream_cap);
        let deadline = Instant::now() + Duration::from_secs(10);
        let _ = scanner.feed_chunk(input, deadline).unwrap();
        let (mut res, lines) = assemble_result(scanner.into_output(), max_lines, max_bytes);
        let _ =
            render_bounded_json(&mut res, &lines, max_lines, max_bytes, false, deadline).unwrap();
        res
    }

    #[test]
    fn ansi_osc_cr_and_malformed_escapes_preserve_diagnostics() {
        let raw = "\x1b[1;32mBuilding\x1b[0m\r\x1b]8;;file:///a.rs\x07\x1b[31merror[E0425]\x1b[0m: missing\x1b]8;;\x1b\\";
        let c = clean_line(raw);
        assert!(c.had_ansi && !c.malformed_escape);
        assert_eq!(c.text, "error[E0425]: missing");

        let bad_osc = "warning: ok\n\x1b]8;;unterminated error: failed\nFinished `dev` profile\n";
        let res = slice_mem(bad_osc.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        assert!(!res.stage0_resolved);
        assert_ne!(res.outcome, Outcome::Clean);
        assert!(res.window.contains("error: failed"));

        let esc_utf8 = clean_line("\x1b🚀 ok");
        assert!(esc_utf8.malformed_escape);
        assert_eq!(esc_utf8.text, "🚀 ok");
    }

    #[test]
    fn p0_1_warnings_and_partial_success_never_hide_failures() {
        for sample in [
            "warning: harmless\nSIGSEGV\n",
            "Finished `dev` profile in 0.1s\nDiff in src/lib.rs:\n",
            "test result: ok. 12 passed; 0 failed\nexit status: 1\n",
            "Finished `dev` profile in 0.1s\nunexplained novel tool crash\n",
            "warning: lonely warning with no completion\n",
        ] {
            let res = slice_mem(sample.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
            assert!(
                !res.stage0_resolved && res.outcome != Outcome::Clean,
                "sample must NOT resolve clean: {sample:?} -> {:?} resolved={}",
                res.outcome,
                res.stage0_resolved
            );
        }
    }

    #[test]
    fn p0_2_truncated_stream_never_resolves_clean_or_empty() {
        let log = "Finished `dev` profile in 0.1s\npadding padding\nerror: tail fail\n";
        let res = slice_mem_with_cap(log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES, 40);
        assert!(res.stats.truncated);
        assert!(!res.stage0_resolved);
        assert_ne!(res.outcome, Outcome::Clean);
    }

    #[test]
    fn p0_3_and_p1_1_and_p1_2_cargo_json_invariants() {
        let lone = "{\"reason\":\"compiler-artifact\",\"package_id\":\"a\"}\n";
        let r = slice_mem(lone.as_bytes(), 250, 24_000);
        assert!(!r.stage0_resolved && r.outcome != Outcome::Clean);

        let ice = "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"ice\",\"message\":\"internal compiler error\",\"spans\":[],\"rendered\":\"error: internal compiler error\\n\"}}\n";
        let r = slice_mem(ice.as_bytes(), 250, 24_000);
        assert_eq!(r.outcome, Outcome::Failure);

        let unknown = "{\"reason\":\"build-finished\",\"success\":true}\n{\"error\":\"bad\"}\n";
        let r = slice_mem(unknown.as_bytes(), 250, 24_000);
        assert!(!r.stage0_resolved && r.outcome != Outcome::Clean);

        let fail_bf = "warning: note\n{\"reason\":\"build-finished\",\"success\":false}\n";
        let r = slice_mem(fail_bf.as_bytes(), 250, 24_000);
        assert!(!r.stage0_resolved && r.outcome == Outcome::Failure);

        let summary_first = concat!(
            "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"aborting due to 1 previous error\",\"code\":null,\"spans\":[],\"rendered\":\"error: aborting due to 1 previous error\\n\"}}\n",
            "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"mismatched types\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":10,\"is_primary\":true}],\"rendered\":\"error[E0308]: mismatched types\\n10 | fn helper() {}\\n\"}}\n",
            "{\"reason\":\"build-finished\",\"success\":false}\n"
        );
        let r = slice_mem(summary_first.as_bytes(), 250, 24_000);
        assert!(r.stage0_resolved);
        assert_eq!(r.failure.error_code.as_deref(), Some("E0308"));
        assert_eq!(r.failure.primary_file.as_deref(), Some("src/lib.rs"));
        assert_eq!(r.failure.line_number, Some(10));
        assert_eq!(r.failure.failing_test, None);
    }

    #[test]
    fn windows_drive_paths_and_clippy_deny_codes_are_extracted() {
        let win_log = "FAIL [ 0.01s] navo::fs win_test\nthread 'background_worker' panicked at C:\\work\\navo\\src\\fs.rs:88:\nERROR_ACCESS_DENIED\n";
        let res = slice_mem(win_log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        assert_eq!(res.outcome, Outcome::Failure);
        assert_eq!(
            res.failure.error_code.as_deref(),
            Some("ERROR_ACCESS_DENIED")
        );
        assert_eq!(
            res.failure.primary_file.as_deref(),
            Some("C:/work/navo/src/fs.rs")
        );
        assert_eq!(res.failure.line_number, Some(88));
        assert_eq!(res.failure.failing_test.as_deref(), Some("win_test"));

        let worker_only = "thread 'background_worker' panicked at src/worker.rs:12:5:\nboom\n";
        let wres = slice_mem(
            worker_only.as_bytes(),
            DEFAULT_SLICE_LINES,
            DEFAULT_SLICE_BYTES,
        );
        assert_eq!(wres.failure.failing_test, None);

        let clippy_log = "error: used `unwrap()` on a `Result` value\n  --> src/app.rs:19:5\n   = note: `-D clippy::unwrap-used` implied by `-D warnings`\n";
        let cres = slice_mem(
            clippy_log.as_bytes(),
            DEFAULT_SLICE_LINES,
            DEFAULT_SLICE_BYTES,
        );
        assert_eq!(cres.outcome, Outcome::Failure);
        assert_eq!(
            cres.failure.error_code.as_deref(),
            Some("clippy::unwrap_used")
        );
        assert_eq!(cres.failure.primary_file.as_deref(), Some("src/app.rs"));
        assert_eq!(cres.failure.line_number, Some(19));
    }

    #[test]
    fn ten_thousand_line_log_slices_under_budget_and_fast() {
        let mut log = String::with_capacity(700_000);
        for i in 0..9_990 {
            let _ = writeln!(log, "   Compiling dep_{i:04} v0.1.0 (/w/dep_{i:04})");
        }
        log.push_str("error[E0308]: mismatched types\n  --> src/lib.rs:42:9\n");
        let start = Instant::now();
        let res = slice_mem(log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        let elapsed = start.elapsed();
        assert_eq!(res.outcome, Outcome::Failure);
        assert_eq!(res.failure.error_code.as_deref(), Some("E0308"));
        assert!(res.stats.kept_lines <= DEFAULT_SLICE_LINES);
        assert!(
            elapsed.as_millis() < 250,
            "unexpectedly slow even in unoptimized debug build: {elapsed:?}"
        );
    }
}
