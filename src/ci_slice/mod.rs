//! Deterministic Stage-0 CI/build/test log slicer (`engram-lens ci-slice`).
//!
//! 100% offline, zero-ML, zero-network: strips ANSI/progress noise, short-circuits
//! clean/warning-only green logs and `cargo --message-format=json` compiler errors,
//! and emits a bounded error window (`ir.v1`) for downstream System-1 extraction.

mod cargo_json;
mod detect;
mod envelope;
mod hints;

use crate::{capture::Limits, read::open_regular};
use cargo_json::{CargoJsonOutcome, try_parse_cargo_json};
use clap::{Args, ValueEnum};
use detect::{classify_anchor, clean_line, is_green_signal, is_noise_line};
use envelope::{render_json, render_text, sha256_hex, truncate_utf8};
use hints::extract_failure_hints;
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    time::Instant,
};

pub(crate) const DEFAULT_SLICE_LINES: usize = 250;
pub(crate) const HARD_MAX_SLICE_LINES: usize = 300;
pub(crate) const DEFAULT_SLICE_BYTES: usize = 24_000;
const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPORTED_ANCHORS: usize = 16;
const CONTEXT_BEFORE: usize = 4;
const CONTEXT_AFTER: usize = 14;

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
    pub approx_raw_tokens: usize,
    pub approx_emitted_tokens: usize,
    pub input_sha256: String,
}

pub(crate) struct SliceResult {
    pub stage0_resolved: bool,
    pub outcome: Outcome,
    pub failure: FailureHints,
    pub stats: SliceStats,
    pub anchors: Vec<Anchor>,
    pub window: String,
}

/// Read the input log (bounded), slice it deterministically, and render the requested format.
pub(crate) fn run(args: &CiSliceArgs, limits: Limits, deadline: Instant) -> io::Result<String> {
    let (raw, input_capped) = read_input(args.path.as_deref(), deadline)?;
    let max_lines = limits.lines.clamp(1, HARD_MAX_SLICE_LINES);
    let max_bytes = limits.bytes.max(1);
    let mut result = slice_bytes(&raw, max_lines, max_bytes);
    result.stats.truncated |= input_capped;
    Ok(match args.format {
        SliceFormat::Ir => render_json(&result, false),
        SliceFormat::Json => render_json(&result, true),
        SliceFormat::Text => render_text(&result, max_lines, max_bytes),
    })
}

fn read_input(path: Option<&Path>, deadline: Instant) -> io::Result<(Vec<u8>, bool)> {
    match path {
        Some(p) if p != Path::new("-") => {
            let mut file = open_regular(p)?;
            read_bounded(&mut file, deadline)
        }
        _ => {
            let stdin = io::stdin();
            let mut locked = stdin.lock();
            read_bounded(&mut locked, deadline)
        }
    }
}

fn read_bounded(reader: &mut impl Read, deadline: Instant) -> io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    let mut capped = false;
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ci-slice timed out while reading input",
            ));
        }
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_INPUT_BYTES.saturating_sub(out.len());
                if n > remaining {
                    out.extend_from_slice(&buf[..remaining]);
                    capped = true;
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((out, capped))
}

fn slice_bytes(input: &[u8], max_lines: usize, max_bytes: usize) -> SliceResult {
    let input_sha256 = sha256_hex(input);
    let input_bytes = input.len();
    let text = String::from_utf8_lossy(input);
    let mut cleaned = Vec::new();
    let mut ansi_stripped = false;
    for raw_line in text.split('\n') {
        let (clean, had_ansi) = clean_line(raw_line);
        ansi_stripped |= had_ansi;
        cleaned.push(clean);
    }
    if text.ends_with('\n') && cleaned.last().is_some_and(String::is_empty) {
        cleaned.pop();
    }
    let input_lines = cleaned.len();

    if let Some(cargo_outcome) = try_parse_cargo_json(&cleaned) {
        return finish_cargo_json(
            cargo_outcome,
            input_lines,
            input_bytes,
            ansi_stripped,
            input_sha256,
            max_lines,
            max_bytes,
        );
    }

    let non_ws_lines = cleaned.iter().filter(|l| !l.trim().is_empty()).count();
    if non_ws_lines == 0 {
        return build_result(
            true,
            Outcome::Empty,
            FailureHints::default(),
            Vec::new(),
            String::new(),
            false,
            input_lines,
            input_bytes,
            ansi_stripped,
            input_sha256,
        );
    }

    let mut anchors = Vec::new();
    let mut anchor_indices = Vec::new();
    let mut green_lines = Vec::new();
    for (idx, line) in cleaned.iter().enumerate() {
        if let Some(kind) = classify_anchor(line) {
            anchor_indices.push(idx);
            if anchors.len() < MAX_REPORTED_ANCHORS {
                let (snippet, _) = truncate_utf8(line.trim(), 200);
                anchors.push(Anchor {
                    kind,
                    line: idx + 1,
                    text: snippet.to_owned(),
                });
            }
        } else if is_green_signal(line) {
            green_lines.push(line.clone());
        }
    }

    if !anchor_indices.is_empty() {
        let selected = collect_anchor_windows(&cleaned, &anchor_indices);
        let (window, truncated) = cap_window_lines(&selected, max_lines, max_bytes);
        let failure = extract_failure_hints(&cleaned, &anchor_indices);
        return build_result(
            false,
            Outcome::Failure,
            failure,
            anchors,
            window,
            truncated,
            input_lines,
            input_bytes,
            ansi_stripped,
            input_sha256,
        );
    }

    if !green_lines.is_empty() {
        let keep_start = green_lines.len().saturating_sub(3);
        let (window, truncated) =
            cap_window_lines(&green_lines[keep_start..], max_lines, max_bytes);
        return build_result(
            true,
            Outcome::Clean,
            FailureHints::default(),
            Vec::new(),
            window,
            truncated,
            input_lines,
            input_bytes,
            ansi_stripped,
            input_sha256,
        );
    }

    let filtered: Vec<String> = cleaned
        .into_iter()
        .filter(|l| !is_noise_line(l) && !l.trim().is_empty())
        .collect();
    let tail_start = filtered.len().saturating_sub(max_lines);
    let (window, truncated) = cap_window_lines(&filtered[tail_start..], max_lines, max_bytes);
    build_result(
        false,
        Outcome::Unknown,
        FailureHints::default(),
        Vec::new(),
        window,
        truncated || tail_start > 0,
        input_lines,
        input_bytes,
        ansi_stripped,
        input_sha256,
    )
}

fn finish_cargo_json(
    outcome: CargoJsonOutcome,
    input_lines: usize,
    input_bytes: usize,
    ansi_stripped: bool,
    input_sha256: String,
    max_lines: usize,
    max_bytes: usize,
) -> SliceResult {
    match outcome {
        CargoJsonOutcome::Clean => build_result(
            true,
            Outcome::Clean,
            FailureHints::default(),
            Vec::new(),
            String::new(),
            false,
            input_lines,
            input_bytes,
            ansi_stripped,
            input_sha256,
        ),
        CargoJsonOutcome::Error {
            failure,
            rendered_lines,
            anchor_line,
            anchor_text,
        } => {
            let (window, truncated) = cap_window_lines(&rendered_lines, max_lines, max_bytes);
            build_result(
                true,
                Outcome::Failure,
                failure,
                vec![Anchor {
                    kind: "cargo_json_error",
                    line: anchor_line,
                    text: anchor_text,
                }],
                window,
                truncated,
                input_lines,
                input_bytes,
                ansi_stripped,
                input_sha256,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_result(
    stage0_resolved: bool,
    outcome: Outcome,
    failure: FailureHints,
    anchors: Vec<Anchor>,
    window: String,
    truncated: bool,
    input_lines: usize,
    input_bytes: usize,
    ansi_stripped: bool,
    input_sha256: String,
) -> SliceResult {
    let kept_lines = if window.is_empty() {
        0
    } else {
        window.lines().count()
    };
    let kept_bytes = window.len();
    SliceResult {
        stage0_resolved,
        outcome,
        failure,
        stats: SliceStats {
            input_lines,
            input_bytes,
            kept_lines,
            kept_bytes,
            dropped_lines: input_lines.saturating_sub(kept_lines),
            ansi_stripped,
            truncated,
            approx_raw_tokens: input_bytes.div_ceil(4),
            approx_emitted_tokens: kept_bytes.div_ceil(4),
            input_sha256,
        },
        anchors,
        window,
    }
}

fn collect_anchor_windows(lines: &[String], anchor_indices: &[usize]) -> Vec<String> {
    let last_idx = lines.len().saturating_sub(1);
    let mut intervals: Vec<(usize, usize)> = Vec::new();
    for &idx in anchor_indices {
        let start = idx.saturating_sub(CONTEXT_BEFORE);
        let end = (idx + CONTEXT_AFTER).min(last_idx);
        if let Some(prev) = intervals.last_mut()
            && start <= prev.1.saturating_add(2)
        {
            prev.1 = prev.1.max(end);
            continue;
        }
        intervals.push((start, end));
    }

    let mut anchor_mask = vec![false; lines.len()];
    for &idx in anchor_indices {
        anchor_mask[idx] = true;
    }

    let mut out = Vec::new();
    let mut prev_end: Option<usize> = None;
    for (start, end) in intervals {
        if let Some(pe) = prev_end
            && start > pe + 1
        {
            let skipped = start - pe - 1;
            out.push(format!("... [{skipped} lines omitted] ..."));
        }
        let mut prev_blank = false;
        for idx in start..=end {
            let line = &lines[idx];
            if !anchor_mask[idx] && is_noise_line(line) {
                continue;
            }
            let blank = line.trim().is_empty();
            if blank && prev_blank {
                continue;
            }
            prev_blank = blank;
            out.push(line.clone());
        }
        prev_end = Some(end);
    }
    out
}

fn cap_window_lines(lines: &[String], max_lines: usize, max_bytes: usize) -> (String, bool) {
    let mut truncated = false;
    let bounded: Vec<String> = if lines.len() > max_lines {
        truncated = true;
        if max_lines <= 3 {
            lines[..max_lines].to_vec()
        } else {
            let head_len = ((max_lines * 7) / 10).clamp(1, max_lines - 2);
            let tail_len = max_lines - head_len - 1;
            let omitted = lines.len() - head_len - tail_len;
            let mut merged = Vec::with_capacity(max_lines);
            merged.extend_from_slice(&lines[..head_len]);
            merged.push(format!("... [{omitted} lines omitted] ..."));
            merged.extend_from_slice(&lines[lines.len() - tail_len..]);
            merged
        }
    } else {
        lines.to_vec()
    };

    let joined = bounded.join("\n");
    let (capped, byte_cut) = truncate_utf8(&joined, max_bytes);
    (capped.to_owned(), truncated || byte_cut)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn ansi_and_osc_hyperlinks_and_cr_progress_are_stripped() {
        let raw = "\x1b[1;32mBuilding\x1b[0m\r\x1b]8;;file:///a.rs\x07\x1b[31merror[E0425]\x1b[0m: missing\x1b]8;;\x1b\\";
        let (clean, had_ansi) = clean_line(raw);
        assert!(had_ansi);
        assert_eq!(clean, "error[E0425]: missing");
    }

    #[test]
    fn warning_mentioning_error_is_never_classified_as_failure() {
        let log = "warning: unused variable `error_code`\n  --> src/lib.rs:12:9\nwarning: `demo` generated 1 warning\nFinished `dev` profile in 0.4s\n";
        let res = slice_bytes(log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        assert!(res.stage0_resolved);
        assert_eq!(res.outcome, Outcome::Clean);
        assert_eq!(res.failure, FailureHints::default());
        assert!(res.anchors.is_empty());
    }

    #[test]
    fn cargo_json_warning_only_resolves_clean() {
        let log = "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"message\":\"unused\",\"spans\":[],\"rendered\":\"warning: unused\\n\"}}\n{\"reason\":\"build-finished\",\"success\":true}\n";
        let res = slice_bytes(log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        assert!(res.stage0_resolved);
        assert_eq!(res.outcome, Outcome::Clean);
        assert_eq!(res.failure, FailureHints::default());
    }

    #[test]
    fn windows_drive_paths_and_clippy_deny_codes_are_extracted() {
        let win_log =
            "thread 'win_test' panicked at C:\\work\\navo\\src\\fs.rs:88:\nERROR_ACCESS_DENIED\n";
        let res = slice_bytes(win_log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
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

        let clippy_log = "error: used `unwrap()` on a `Result` value\n  --> src/app.rs:19:5\n   = note: `-D clippy::unwrap-used` implied by `-D warnings`\n";
        let cres = slice_bytes(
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
        let res = slice_bytes(log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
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
