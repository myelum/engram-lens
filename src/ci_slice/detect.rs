//! Warning-block tracking and unified failure anchor classification + overflow snippet extraction.

use super::{envelope::truncate_utf8, green::parse_ascii_u64};
use std::ops::Range;

pub(crate) const EXCEPTIONS: &[&str] = &[
    "AssertionError",
    "TypeError",
    "ReferenceError",
    "SyntaxError",
    "RangeError",
    "ModuleNotFoundError",
    "ImportError",
    "KeyError",
    "ValueError",
    "AttributeError",
    "RuntimeError",
];

/// Unified classification match carrying the exact byte span (in the trimmed line)
/// that triggered failure detection, plus any second required prefix/token span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AnchorMatch {
    pub kind: &'static str,
    pub required_prefix: Option<Range<usize>>,
    pub span: Range<usize>,
    pub anchor_at_end: bool,
}

impl AnchorMatch {
    fn single(kind: &'static str, span: Range<usize>) -> Self {
        Self {
            kind,
            required_prefix: None,
            span,
            anchor_at_end: false,
        }
    }

    fn two_part(kind: &'static str, required_prefix: Range<usize>, span: Range<usize>) -> Self {
        Self {
            kind,
            required_prefix: Some(required_prefix),
            span,
            anchor_at_end: false,
        }
    }

    fn end_anchored(kind: &'static str, required_prefix: Range<usize>, span: Range<usize>) -> Self {
        Self {
            kind,
            required_prefix: Some(required_prefix),
            span,
            anchor_at_end: true,
        }
    }
}

pub(crate) fn is_warning_start(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("warning:")
        || t.starts_with("warning[")
        || t.starts_with("##[warning]")
        || t.starts_with("::warning")
}

pub(crate) fn is_warning_continuation(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return true;
    }
    if t.starts_with("--> ")
        || t.starts_with('|')
        || t.starts_with("= note:")
        || t.starts_with("= help:")
        || t.starts_with("For more information about")
    {
        return true;
    }
    let digits_end = t.bytes().take_while(u8::is_ascii_digit).count();
    digits_end > 0 && t[digits_end..].trim_start().starts_with('|')
}

/// Classify a cleaned line as a failure anchor, returning its anchor kind if it is a failure.
pub(crate) fn classify_anchor(line: &str) -> Option<&'static str> {
    classify_anchor_match(line).map(|m| m.kind)
}

/// Single authoritative failure anchor classifier returning both anchor kind and matched byte span.
pub(crate) fn classify_anchor_match(line: &str) -> Option<AnchorMatch> {
    let t = line.trim();
    if t.is_empty() || is_warning_start(t) {
        return None;
    }
    if let Some(m) = match_prefix_any(t, "cargo_error", &["error[", "error:"]) {
        return Some(m);
    }
    if let Some(m) = match_prefix_any(t, "gha_error", &["##[error]", "::error"]) {
        return Some(m);
    }
    if let Some(m) = classify_test_failure(t) {
        return Some(m);
    }
    if t.starts_with("thread '")
        && let Some(pos) = t.find(" panicked at ")
    {
        return Some(AnchorMatch::two_part(
            "rust_panic",
            0.."thread '".len(),
            pos..pos + " panicked at ".len(),
        ));
    }
    if let Some(span) = find_win_error_span(t) {
        return Some(AnchorMatch::single("win_error", span));
    }
    if let Some(pos) = t.find("error TS") {
        return Some(AnchorMatch::single("ts_error", pos..pos + "error TS".len()));
    }
    if let Some(m) = classify_py_error(t) {
        return Some(m);
    }
    if let Some(pos) = t.find("Process completed with exit code ")
        && !t.ends_with("exit code 0.")
    {
        return Some(AnchorMatch::single(
            "gha_error",
            pos..pos + "Process completed with exit code ".len(),
        ));
    }
    classify_generic_failure(t)
}

/// Extract a UTF-8-safe `<= max_len` snippet from an already-classified anchor line,
/// anchored on the exact byte span returned by `classify_anchor_match` so reclassification
/// never loses the failure marker.
pub(crate) fn extract_anchor_snippet(
    cleaned: &str,
    matched: &AnchorMatch,
    max_len: usize,
) -> String {
    let t = cleaned.trim();
    if t.len() <= max_len {
        return t.to_owned();
    }
    if matched.anchor_at_end {
        let suffix = &t[matched.span.start..matched.span.end];
        let sep = "...";
        let head_budget = max_len.saturating_sub(suffix.len() + sep.len());
        let (head, _) = truncate_utf8(t, head_budget.min(matched.span.start));
        return format!("{head}{sep}{suffix}");
    }
    if let Some(req) = matched.required_prefix.clone() {
        let (first, second) = if req.start <= matched.span.start {
            (req, matched.span.clone())
        } else {
            (matched.span.clone(), req)
        };
        if second.end <= first.start + max_len {
            let (slice, _) = truncate_utf8(&t[first.start..], max_len);
            return slice.trim().to_owned();
        }
        let sep = if matched.kind == "rust_panic" {
            "...'"
        } else {
            " ... "
        };
        let first_len = first.end - first.start;
        let second_len = second.end - second.start;
        let tail_min = second_len.min(max_len.saturating_sub(sep.len() + first_len));
        let head_max = max_len.saturating_sub(sep.len() + tail_min);
        let head_budget = first_len
            .max(64.min(max_len / 4))
            .min(head_max)
            .min(second.start - first.start);
        let (head, _) = truncate_utf8(&t[first.start..], head_budget);
        let tail_budget = max_len.saturating_sub(head.len() + sep.len());
        let (tail, _) = truncate_utf8(&t[second.start..], tail_budget);
        return format!("{head}{sep}{tail}");
    }
    let (slice, _) = truncate_utf8(&t[matched.span.start..], max_len);
    slice.trim().to_owned()
}

/// Harvest bounded anchor snippets from a single cleaned CR-delimited overflow segment.
/// Uses `classify_anchor_match` as the single source of truth so every classified failure
/// preserves its exact identifying marker, and also discovers start-anchored failures
/// embedded mid-segment after raw overflow padding.
pub(crate) fn harvest_overflow_segment(cleaned_seg: &str, max_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let t = cleaned_seg.trim();
    if t.is_empty() {
        return out;
    }
    let mut offset = 0usize;
    for _ in 0..16 {
        if offset >= t.len() {
            break;
        }
        let slice = &t[offset..];
        let Some(matched) = classify_anchor_match(slice) else {
            harvest_embedded_starts(slice, max_len, &mut out);
            break;
        };
        out.push(extract_anchor_snippet(slice, &matched, max_len));
        let advance = matched.span.end.max(1);
        offset = next_char_boundary(t, offset.saturating_add(advance));
    }
    out
}

fn harvest_embedded_starts(text: &str, max_len: usize, out: &mut Vec<String>) {
    let mut offset = 0usize;
    while offset < text.len() {
        let Some(rel) = find_embedded_start_offset(&text[offset..]) else {
            break;
        };
        let abs = offset + rel;
        let cand = &text[abs..];
        if let Some(matched) = classify_anchor_match(cand) {
            out.push(extract_anchor_snippet(cand, &matched, max_len));
            let advance = matched.span.end.max(1);
            offset = next_char_boundary(text, abs.saturating_add(advance));
        } else {
            offset = next_char_boundary(text, abs + 1);
        }
    }
}

fn find_embedded_start_offset(text: &str) -> Option<usize> {
    const START_PREFIXES: &[&str] = &[
        "error[",
        "error:",
        "##[error]",
        "::error",
        "FAIL [",
        "TIMEOUT [",
        "LEAK [",
        "FAIL ",
        "FAILED ",
        "(fail) ",
        "test result:",
        "test ",
        "Summary [",
        "===",
        "thread '",
        "Traceback (most recent call last):",
        "E       ",
        "UnhandledPromiseRejection",
        "fatal:",
        "Diff in ",
        "Found ",
    ];
    let static_min = START_PREFIXES.iter().filter_map(|p| text.find(p)).min();
    let exc_min = EXCEPTIONS
        .iter()
        .filter_map(|e| {
            let mut pos = 0;
            while let Some(rel) = text[pos..].find(e) {
                let idx = pos + rel;
                if text[idx + e.len()..].starts_with(':') {
                    return Some(idx);
                }
                pos = idx + e.len();
            }
            None
        })
        .min();
    match (static_min, exc_min) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn next_char_boundary(text: &str, mut idx: usize) -> usize {
    if idx >= text.len() {
        return text.len();
    }
    while idx < text.len() && !text.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn match_prefix_any(t: &str, kind: &'static str, prefixes: &[&str]) -> Option<AnchorMatch> {
    prefixes
        .iter()
        .find(|p| t.starts_with(**p))
        .map(|p| AnchorMatch::single(kind, 0..p.len()))
}

fn classify_test_failure(t: &str) -> Option<AnchorMatch> {
    const DIRECT: &[&str] = &[
        "FAIL [",
        "TIMEOUT [",
        "LEAK [",
        "FAIL ",
        "(fail) ",
        "FAILED ",
        "test result: FAILED",
    ];
    if let Some(m) = match_prefix_any(t, "test_failure", DIRECT) {
        return Some(m);
    }
    if t.starts_with("test ")
        && let Some(start) = t.len().checked_sub(" ... FAILED".len())
        && t.ends_with(" ... FAILED")
    {
        return Some(AnchorMatch::end_anchored(
            "test_failure",
            0.."test ".len(),
            start..t.len(),
        ));
    }
    for prefix in ["test result:", "Summary [", "==="] {
        if t.starts_with(prefix)
            && let Some(span) = find_positive_count_span(t, "failed")
        {
            return Some(AnchorMatch::two_part("test_failure", 0..prefix.len(), span));
        }
    }
    if let (Some(cc), Some(fl)) = (t.find("::"), t.find(" FAILED [")) {
        return Some(AnchorMatch::two_part(
            "test_failure",
            cc..cc + 2,
            fl..fl + " FAILED [".len(),
        ));
    }
    None
}

fn find_win_error_span(t: &str) -> Option<Range<usize>> {
    const WIN_MARKERS: &[&str] = &[
        "ERROR_SHARING_VIOLATION",
        "ERROR_ACCESS_DENIED",
        "STATUS_ACCESS_VIOLATION",
        "STATUS_STACK_OVERFLOW",
        "exit code: 0xc000",
        "fatal error LNK",
        "error LNK",
        "error C2",
    ];
    for marker in WIN_MARKERS {
        if let Some(pos) = t.find(marker) {
            return Some(pos..pos + marker.len());
        }
    }
    find_nonzero_os_error_span(t)
}

fn classify_py_error(t: &str) -> Option<AnchorMatch> {
    if let Some(m) = match_prefix_any(
        t,
        "py_error",
        &[
            "Traceback (most recent call last):",
            "E       ",
            "UnhandledPromiseRejection",
        ],
    ) {
        return Some(m);
    }
    for exc in EXCEPTIONS {
        if t.starts_with(exc) && t[exc.len()..].starts_with(':') {
            return Some(AnchorMatch::single("py_error", 0..exc.len() + 1));
        }
    }
    None
}

fn classify_generic_failure(t: &str) -> Option<AnchorMatch> {
    for marker in [
        "undefined reference to ",
        "ld: error:",
        "Segmentation fault",
    ] {
        if let Some(pos) = t.find(marker) {
            return Some(AnchorMatch::single(
                "generic_error",
                pos..pos + marker.len(),
            ));
        }
    }
    if let Some(m) = match_prefix_any(t, "generic_error", &["fatal:", "Diff in "]) {
        return Some(m);
    }
    if let Some(span) = find_signal_token_span(t) {
        return Some(AnchorMatch::single("generic_error", span));
    }
    if let Some(span) = find_nonzero_exit_status_span(t) {
        return Some(AnchorMatch::single("generic_error", span));
    }
    if t.starts_with("Found ")
        && let Some(span) = find_positive_count_span(t, "error")
    {
        return Some(AnchorMatch::two_part(
            "generic_error",
            0.."Found ".len(),
            span,
        ));
    }
    None
}

fn find_signal_token_span(t: &str) -> Option<Range<usize>> {
    for (start, end, tok) in ascii_alnum_spans(t) {
        if matches!(tok, "SIGSEGV" | "SIGABRT" | "SIGBUS" | "SIGKILL" | "SIGILL") {
            return Some(start..end);
        }
    }
    None
}

fn find_nonzero_exit_status_span(t: &str) -> Option<Range<usize>> {
    for prefix in ["exit status: ", "exit status ", "exit code: ", "exit code "] {
        let mut offset = 0;
        while let Some(rel) = t[offset..].find(prefix) {
            let pos = offset + rel;
            let digits_start = pos + prefix.len();
            let digits_len = t[digits_start..]
                .bytes()
                .take_while(u8::is_ascii_digit)
                .count();
            if let Ok(code) = t[digits_start..digits_start + digits_len].parse::<u64>()
                && code != 0
            {
                return Some(pos..digits_start + digits_len);
            }
            offset = digits_start;
        }
    }
    None
}

fn find_nonzero_os_error_span(t: &str) -> Option<Range<usize>> {
    let prefix = "os error ";
    let mut offset = 0;
    while let Some(rel) = t[offset..].find(prefix) {
        let pos = offset + rel;
        let digits_start = pos + prefix.len();
        let digits_len = t[digits_start..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        if let Ok(code) = t[digits_start..digits_start + digits_len].parse::<u64>()
            && code != 0
        {
            return Some(pos..digits_start + digits_len);
        }
        offset = digits_start;
    }
    None
}

fn find_positive_count_span(line: &str, keyword: &str) -> Option<Range<usize>> {
    let mut prev: Option<(usize, usize, &str)> = None;
    for (start, end, tok) in ascii_alnum_spans(line) {
        let matches_kw = tok.eq_ignore_ascii_case(keyword)
            || (keyword == "error" && tok.eq_ignore_ascii_case("errors"));
        if matches_kw && prev.map(|(_, _, p)| p).and_then(parse_ascii_u64) != Some(0) {
            let span_start = prev.map_or(start, |(s, _, _)| s);
            return Some(span_start..end);
        }
        prev = Some((start, end, tok));
    }
    None
}

fn ascii_alnum_spans(line: &str) -> impl Iterator<Item = (usize, usize, &str)> {
    let bytes = line.as_bytes();
    let mut idx = 0usize;
    std::iter::from_fn(move || {
        while idx < bytes.len() && !bytes[idx].is_ascii_alphanumeric() {
            idx += 1;
        }
        if idx >= bytes.len() {
            return None;
        }
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_alphanumeric() {
            idx += 1;
        }
        Some((start, idx, &line[start..idx]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_classifier_round_trips_through_overflow_snippet_extraction() {
        let pad = "z".repeat(600);
        let samples = vec![
            (format!("error[E0308]: {pad} tail"), "cargo_error"),
            (format!("error: {pad} tail"), "cargo_error"),
            (format!("##[error]{pad} boom"), "gha_error"),
            (format!("::error file=a.rs::{pad}"), "gha_error"),
            (
                format!("prefix {pad} Process completed with exit code 1."),
                "gha_error",
            ),
            (format!("FAIL [ 0.1s] {pad} my_test"), "test_failure"),
            (format!("TIMEOUT [ 1s] {pad} my_test"), "test_failure"),
            (format!("LEAK [ 1s] {pad} my_test"), "test_failure"),
            (format!("test my_case_{pad} ... FAILED"), "test_failure"),
            (
                format!("test result: {pad} 0 passed; 1 failed"),
                "test_failure",
            ),
            (
                format!("Summary [1s] {pad} 1 passed, 2 failed"),
                "test_failure",
            ),
            (format!("=== {pad} 1 failed in 1s ==="), "test_failure"),
            (
                format!("tests/a.py::case_{pad} FAILED [100%]"),
                "test_failure",
            ),
            (
                format!("thread 'worker_{pad}' panicked at src/lib.rs:9:1: boom"),
                "rust_panic",
            ),
            (format!("prefix {pad} fatal error LNK1104 bad"), "win_error"),
            (
                format!("prefix {pad} error LNK2019 unresolved"),
                "win_error",
            ),
            (format!("prefix {pad} error C2065 undeclared"), "win_error"),
            (format!("prefix {pad} ERROR_SHARING_VIOLATION"), "win_error"),
            (format!("prefix {pad} os error 32"), "win_error"),
            (format!("prefix {pad} error TS2322 bad type"), "ts_error"),
            (format!("AssertionError: {pad} bad"), "py_error"),
            (
                format!("prefix {pad} undefined reference to `foo`"),
                "generic_error",
            ),
            (format!("prefix {pad} ld: error: bad"), "generic_error"),
            (
                format!("prefix {pad} Segmentation fault (core dumped)"),
                "generic_error",
            ),
            (format!("prefix {pad} SIGSEGV"), "generic_error"),
            (format!("prefix {pad} exit status: 139"), "generic_error"),
            (format!("Found {pad} 2 errors in src/a.ts"), "generic_error"),
        ];
        for (line, expected_kind) in samples {
            let matched = classify_anchor_match(&line)
                .unwrap_or_else(|| panic!("failed to classify {expected_kind}: {line}"));
            assert_eq!(matched.kind, expected_kind);
            let snippet = extract_anchor_snippet(&line, &matched, 512);
            assert!(
                snippet.len() <= 512,
                "{expected_kind} snippet exceeded 512B: {}",
                snippet.len()
            );
            assert_eq!(
                classify_anchor(&snippet),
                Some(expected_kind),
                "reclassification lost {expected_kind}: snippet={snippet:?}"
            );
        }
    }
}
