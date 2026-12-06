//! Warning-prefix checks and unified failure anchor classification.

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

/// Classify a cleaned line or open truncated head segment as a failure anchor.
/// When `is_segment_end` is `false`, end-anchored and right-boundary-sensitive matches
/// touching the truncation cut are deferred instead of accepted prematurely.
pub(crate) fn classify_anchor_bounded(line: &str, is_segment_end: bool) -> Option<&'static str> {
    classify_anchor_match_bounded(line, None, is_segment_end).map(|m| m.kind)
}

/// Single authoritative failure anchor classifier with explicit left/right boundary awareness.
/// When `line` has no leading whitespace and `left_prev` is non-whitespace, start-of-line prefix
/// rules are suppressed (e.g., `aerror:`, `foo/error:`, `aFAIL `, `aValueError:`); when
/// `left_prev` is ASCII alphanumeric, offset-0 signal tokens (e.g., `aSIGSEGV`) are also rejected.
/// All returned byte spans index into `line.trim()`.
pub(crate) fn classify_anchor_match_bounded(
    line: &str,
    left_prev: Option<char>,
    is_segment_end: bool,
) -> Option<AnchorMatch> {
    let t_open = line.trim_start();
    let t = t_open.trim_end();
    if t.is_empty() || is_warning_start(t) {
        return None;
    }
    let boundary_prev = (t_open.len() == line.len()).then_some(left_prev).flatten();
    let allow_prefix = boundary_prev.is_none_or(char::is_whitespace);
    let open_left_alnum = boundary_prev.is_some_and(|c| c.is_ascii_alphanumeric());
    if allow_prefix && let Some(m) = match_prefix_any(t, "cargo_error", &["error[", "error:"]) {
        return Some(m);
    }
    if allow_prefix && let Some(m) = match_prefix_any(t, "gha_error", &["##[error]", "::error"]) {
        return Some(m);
    }
    if let Some(m) = classify_test_failure(t, t_open, allow_prefix, is_segment_end) {
        return Some(m);
    }
    if allow_prefix
        && let Some(rest) = t.strip_prefix("thread '")
        && let Some(rel) = rest.find(" panicked at ")
    {
        let pos = "thread '".len() + rel;
        return Some(AnchorMatch::two_part(
            "rust_panic",
            0.."thread '".len(),
            pos..pos + " panicked at ".len(),
        ));
    }
    if let Some(span) = find_win_error_span(t, t_open, is_segment_end) {
        return Some(AnchorMatch::single("win_error", span));
    }
    if let Some(pos) = t.find("error TS") {
        return Some(AnchorMatch::single("ts_error", pos..pos + "error TS".len()));
    }
    if allow_prefix && let Some(m) = classify_py_error(t) {
        return Some(m);
    }
    if let Some(m) = classify_gha_exit_code(t_open, is_segment_end) {
        return Some(m);
    }
    classify_generic_failure(t, t_open, allow_prefix, open_left_alnum, is_segment_end)
}

fn classify_gha_exit_code(t_open: &str, is_segment_end: bool) -> Option<AnchorMatch> {
    const PREFIX: &str = "Process completed with exit code ";
    let mut offset = 0;
    while let Some(rel) = t_open[offset..].find(PREFIX) {
        let pos = offset + rel;
        let prefix_end = pos + PREFIX.len();
        offset = prefix_end;
        let trimmed = t_open[prefix_end..].trim_start();
        if trimmed.is_empty() {
            return None;
        }
        let code_start = t_open.len() - trimmed.len();
        let bytes = trimmed.as_bytes();
        let sign_len = usize::from(matches!(bytes[0], b'-' | b'+'));
        let digits_len = bytes[sign_len..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits_len == 0 {
            continue;
        }
        let digits = &trimmed[sign_len..sign_len + digits_len];
        if !digits.bytes().any(|b| b != b'0') {
            continue;
        }
        let after_digits = &trimmed[sign_len + digits_len..];
        let (dot_len, rest) = match after_digits.strip_prefix('.') {
            Some(r) => (1, r),
            None => (0, after_digits),
        };
        let boundary_ok = match rest.chars().next() {
            None => is_segment_end,
            Some(c) => c.is_whitespace(),
        };
        if !boundary_ok {
            continue;
        }
        let code_len = sign_len + digits_len + dot_len;
        return Some(AnchorMatch::two_part(
            "gha_error",
            pos..prefix_end,
            code_start..code_start + code_len,
        ));
    }
    None
}

fn match_prefix_any(t: &str, kind: &'static str, prefixes: &[&str]) -> Option<AnchorMatch> {
    prefixes
        .iter()
        .find(|p| t.starts_with(**p))
        .map(|p| AnchorMatch::single(kind, 0..p.len()))
}

fn classify_test_failure(
    t: &str,
    t_open: &str,
    allow_prefix: bool,
    is_segment_end: bool,
) -> Option<AnchorMatch> {
    const DIRECT: &[&str] = &[
        "FAIL [",
        "TIMEOUT [",
        "LEAK [",
        "FAIL ",
        "(fail) ",
        "test result: FAILED",
    ];
    if allow_prefix {
        if let Some(m) = match_prefix_any(t, "test_failure", DIRECT) {
            return Some(m);
        }
        if let Some(rest) = t.strip_prefix("FAILED ")
            && !rest.trim_start().starts_with('[')
        {
            return Some(AnchorMatch::single("test_failure", 0.."FAILED ".len()));
        }
        if is_segment_end
            && let Some(rest) = t.strip_prefix("test ")
            && let Some(rel) = rest.len().checked_sub(" ... FAILED".len())
            && rest.ends_with(" ... FAILED")
        {
            let start = "test ".len() + rel;
            return Some(AnchorMatch::end_anchored(
                "test_failure",
                0.."test ".len(),
                start..t.len(),
            ));
        }
        for prefix in ["test result:", "Summary [", "==="] {
            if let Some(rest) = t_open.strip_prefix(prefix)
                && let Some(span) = find_positive_count_span(rest, "failed", is_segment_end)
            {
                return Some(AnchorMatch::two_part(
                    "test_failure",
                    0..prefix.len(),
                    prefix.len() + span.start..prefix.len() + span.end,
                ));
            }
        }
    }
    if let Some(cc) = t.find("::")
        && let Some(rel) = t[cc + 2..].find(" FAILED [")
    {
        let fl = cc + 2 + rel;
        return Some(AnchorMatch::two_part(
            "test_failure",
            cc..cc + 2,
            fl..fl + " FAILED [".len(),
        ));
    }
    None
}

fn find_win_error_span(t: &str, t_open: &str, is_segment_end: bool) -> Option<Range<usize>> {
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
    find_nonzero_os_error_span(t_open, is_segment_end)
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

fn classify_generic_failure(
    t: &str,
    t_open: &str,
    allow_prefix: bool,
    left_prev_alnum: bool,
    is_segment_end: bool,
) -> Option<AnchorMatch> {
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
    if allow_prefix && let Some(m) = match_prefix_any(t, "generic_error", &["fatal:", "Diff in "]) {
        return Some(m);
    }
    if let Some(span) = find_signal_token_span(t_open, left_prev_alnum, is_segment_end) {
        return Some(AnchorMatch::single("generic_error", span));
    }
    if let Some(span) = find_nonzero_exit_status_span(t_open, is_segment_end) {
        return Some(AnchorMatch::single("generic_error", span));
    }
    if allow_prefix
        && let Some(rest) = t_open.strip_prefix("Found ")
        && let Some(span) = find_positive_count_span(rest, "error", is_segment_end)
    {
        return Some(AnchorMatch::two_part(
            "generic_error",
            0.."Found ".len(),
            "Found ".len() + span.start.."Found ".len() + span.end,
        ));
    }
    None
}

fn find_signal_token_span(
    t_open: &str,
    left_prev_alnum: bool,
    is_segment_end: bool,
) -> Option<Range<usize>> {
    for (start, end, tok) in ascii_alnum_spans(t_open) {
        if (start > 0 || !left_prev_alnum)
            && (is_segment_end || end < t_open.len())
            && matches!(tok, "SIGSEGV" | "SIGABRT" | "SIGBUS" | "SIGKILL" | "SIGILL")
        {
            return Some(start..end);
        }
    }
    None
}

fn has_valid_code_boundary(rest: &str, is_segment_end: bool) -> bool {
    let mut chars = rest.chars();
    match chars.next() {
        None => is_segment_end,
        Some('.') => match chars.next() {
            None => is_segment_end,
            Some(c) => c.is_whitespace() || matches!(c, ')' | ']' | ',' | ';'),
        },
        Some(c) => c.is_whitespace() || matches!(c, ')' | ']' | ',' | ';' | ':'),
    }
}

fn find_nonzero_exit_status_span(t_open: &str, is_segment_end: bool) -> Option<Range<usize>> {
    for prefix in ["exit status: ", "exit status ", "exit code: ", "exit code "] {
        let mut offset = 0;
        while let Some(rel) = t_open[offset..].find(prefix) {
            let pos = offset + rel;
            let code_start = pos + prefix.len();
            let after = &t_open[code_start..];
            let bytes = after.as_bytes();
            let sign_len = usize::from(bytes.first().is_some_and(|b| matches!(b, b'-' | b'+')));
            let digits_len = bytes[sign_len..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let digits = &after[sign_len..sign_len + digits_len];
            let rest = &after[sign_len + digits_len..];
            if digits_len > 0
                && digits.bytes().any(|b| b != b'0')
                && has_valid_code_boundary(rest, is_segment_end)
            {
                return Some(pos..code_start + sign_len + digits_len);
            }
            offset = code_start;
        }
    }
    None
}

fn find_nonzero_os_error_span(t_open: &str, is_segment_end: bool) -> Option<Range<usize>> {
    let prefix = "os error ";
    let mut offset = 0;
    while let Some(rel) = t_open[offset..].find(prefix) {
        let pos = offset + rel;
        let digits_start = pos + prefix.len();
        let digits_len = t_open[digits_start..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let rest = &t_open[digits_start + digits_len..];
        if let Ok(code) = t_open[digits_start..digits_start + digits_len].parse::<u64>()
            && code != 0
            && has_valid_code_boundary(rest, is_segment_end)
        {
            return Some(pos..digits_start + digits_len);
        }
        offset = digits_start;
    }
    None
}

pub(crate) fn find_positive_count_span(
    line: &str,
    keyword: &str,
    is_segment_end: bool,
) -> Option<Range<usize>> {
    let mut prev: Option<(usize, usize, &str)> = None;
    for (start, end, tok) in ascii_alnum_spans(line) {
        let matches_kw = tok.eq_ignore_ascii_case(keyword)
            || (keyword == "error" && tok.eq_ignore_ascii_case("errors"));
        if matches_kw
            && (is_segment_end || end < line.len())
            && let Some((prev_start, _, prev_tok)) = prev
            && is_nonzero_ascii_digits(prev_tok)
        {
            return Some(prev_start..end);
        }
        prev = Some((start, end, tok));
    }
    None
}

fn is_nonzero_ascii_digits(tok: &str) -> bool {
    !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()) && tok.bytes().any(|b| b != b'0')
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
pub(crate) fn classify_anchor(line: &str) -> Option<&'static str> {
    classify_anchor_bounded(line, true)
}

#[cfg(test)]
pub(crate) fn classify_anchor_match(line: &str) -> Option<AnchorMatch> {
    classify_anchor_match_bounded(line, None, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warning_lines_are_not_classified_as_failure_anchors() {
        assert!(is_warning_start("warning: unused variable"));
        assert!(is_warning_start("  ##[warning]deprecated"));
        assert_eq!(classify_anchor("warning: unused variable"), None);
        assert_eq!(
            classify_anchor("error[E0308]: mismatched"),
            Some("cargo_error")
        );
    }

    #[test]
    fn two_part_rules_enforce_strict_ordering_and_positive_integer_counts() {
        for rejected in [
            " FAILED [100%] tests/a.py::case",
            "xxxx FAILED [100%] tests/a.py::case",
            "FAILED [100%]",
            "test ... FAILED",
            " panicked at src/lib.rs:1:1 thread 'worker'",
            "Summary [0 failed",
            "Summary [   failed",
            "Summary [1s] failed",
            "Summary [1s] 0 failed",
            "=== failed ===",
            "=== 0 failed ===",
            "test result: ok. 1 passed; 0 failed",
            "Found error in src/a.ts",
            "Found 0 errors in src/a.ts",
            " 1 failed Summary [",
        ] {
            assert_eq!(classify_anchor(rejected), None, "must reject {rejected:?}");
        }
        for (accepted, expected) in [
            ("tests/a.py::case FAILED [100%]", "test_failure"),
            (
                "FAILED [100%] tests/a.py::case FAILED [100%]",
                "test_failure",
            ),
            ("FAILED tests/a.py::case - AssertionError", "test_failure"),
            ("test foo ... FAILED", "test_failure"),
            ("thread 'worker' panicked at src/lib.rs:1:1", "rust_panic"),
            ("Summary [1s] 1 failed", "test_failure"),
            ("Summary [1s] 0 failed, 2 failed", "test_failure"),
            ("=== 1 failed in 0.1s ===", "test_failure"),
            (
                "test result: ok. 1 passed; 999999999999999999999999999 failed",
                "test_failure",
            ),
            ("Found 1 error in src/a.ts", "generic_error"),
            ("Found 2 errors in src/a.ts", "generic_error"),
        ] {
            let m = classify_anchor_match(accepted)
                .unwrap_or_else(|| panic!("must accept {accepted:?}"));
            assert_eq!(m.kind, expected, "{accepted:?}");
            if let Some(req) = m.required_prefix {
                assert!(
                    req.end <= m.span.start,
                    "prefix_end {} > suffix_start {} for {accepted:?}",
                    req.end,
                    m.span.start
                );
            }
        }
    }

    #[test]
    fn open_truncated_segments_defer_unconfirmed_right_boundary_matches() {
        for deferred in [
            "Summary [1 failed",
            "Found 1 error",
            "Found 1 errors",
            "test foo ... FAILED",
            "test foo ... FAILED   ",
            "prefix SIGSEGV",
            "prefix exit status: 1",
            "prefix exit status: 1.",
            "prefix os error 32",
            "prefix os error 32.",
            "Process completed with exit code 1",
            "Process completed with exit code 1.",
        ] {
            assert_eq!(
                classify_anchor_bounded(deferred, false),
                None,
                "must defer open boundary match for {deferred:?}"
            );
            assert!(
                classify_anchor_bounded(deferred, true).is_some(),
                "must accept complete match for {deferred:?}"
            );
        }
        for confirmed in [
            ("Summary [1 failed ", "test_failure"),
            ("Found 1 error ", "generic_error"),
            ("Found 1 errors,", "generic_error"),
            ("prefix SIGSEGV ", "generic_error"),
            ("prefix exit status: 1 ", "generic_error"),
            ("prefix exit status: 1. ", "generic_error"),
            ("prefix os error 32)", "win_error"),
            ("prefix os error 32. ", "win_error"),
            ("Process completed with exit code 1 ", "gha_error"),
            ("Process completed with exit code 1. ", "gha_error"),
        ] {
            assert_eq!(
                classify_anchor_bounded(confirmed.0, false),
                Some(confirmed.1),
                "must accept confirmed boundary match for {:?}",
                confirmed.0
            );
        }
        for sig in ["SIGSEGV ", "SIGABRT ", "SIGBUS ", "SIGKILL ", "SIGILL "] {
            assert_eq!(
                classify_anchor_match_bounded(sig, Some('a'), true),
                None,
                "alnum left context must reject {sig:?}"
            );
            assert_eq!(
                classify_anchor_match_bounded(&format!(" {sig}"), Some('a'), true).map(|m| m.kind),
                Some("generic_error"),
                "leading space breaks left alnum context for {sig:?}"
            );
            assert_eq!(
                classify_anchor_match_bounded(&format!("foo {sig}"), Some('a'), true)
                    .map(|m| m.kind),
                Some("generic_error"),
                "later token unaffected by left context for {sig:?}"
            );
        }
        for (sample, expected) in [
            ("error: issue", "cargo_error"),
            ("error[E0308]: bad", "cargo_error"),
            ("fatal: boom", "generic_error"),
            ("FAIL pkg", "test_failure"),
            ("FAILED pkg", "test_failure"),
            ("ValueError: bad", "py_error"),
            ("Traceback (most recent call last):", "py_error"),
            ("Summary [1 failed", "test_failure"),
            ("Found 1 error", "generic_error"),
            ("##[error]boom", "gha_error"),
        ] {
            for prev in ['a', '_', '/', '-', '.'] {
                assert_eq!(
                    classify_anchor_match_bounded(sample, Some(prev), true),
                    None,
                    "non-whitespace left context {prev:?} must reject {sample:?}"
                );
            }
            assert_eq!(
                classify_anchor_match_bounded(sample, Some(' '), true).map(|m| m.kind),
                Some(expected),
                "space left context must accept {sample:?}"
            );
        }
    }
}
