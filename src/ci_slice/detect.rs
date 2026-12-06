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
    if let Some(rest) = t.strip_prefix("thread '")
        && let Some(rel) = rest.find(" panicked at ")
    {
        let pos = "thread '".len() + rel;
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
    if let Some(m) = classify_gha_exit_code(t) {
        return Some(m);
    }
    classify_generic_failure(t)
}

fn classify_gha_exit_code(t: &str) -> Option<AnchorMatch> {
    const PREFIX: &str = "Process completed with exit code ";
    let mut offset = 0;
    while let Some(rel) = t[offset..].find(PREFIX) {
        let pos = offset + rel;
        let prefix_end = pos + PREFIX.len();
        offset = prefix_end;
        let trimmed = t[prefix_end..].trim_start();
        if trimmed.is_empty() {
            return None;
        }
        let code_start = t.len() - trimmed.len();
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
        if rest.chars().next().is_some_and(|c| !c.is_whitespace()) {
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

fn classify_test_failure(t: &str) -> Option<AnchorMatch> {
    const DIRECT: &[&str] = &[
        "FAIL [",
        "TIMEOUT [",
        "LEAK [",
        "FAIL ",
        "(fail) ",
        "test result: FAILED",
    ];
    if let Some(m) = match_prefix_any(t, "test_failure", DIRECT) {
        return Some(m);
    }
    if let Some(rest) = t.strip_prefix("FAILED ")
        && !rest.trim_start().starts_with('[')
    {
        return Some(AnchorMatch::single("test_failure", 0.."FAILED ".len()));
    }
    if let Some(rest) = t.strip_prefix("test ")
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
        if let Some(rest) = t.strip_prefix(prefix)
            && let Some(span) = find_positive_count_span(rest, "failed")
        {
            return Some(AnchorMatch::two_part(
                "test_failure",
                0..prefix.len(),
                prefix.len() + span.start..prefix.len() + span.end,
            ));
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
    if let Some(rest) = t.strip_prefix("Found ")
        && let Some(span) = find_positive_count_span(rest, "error")
    {
        return Some(AnchorMatch::two_part(
            "generic_error",
            0.."Found ".len(),
            "Found ".len() + span.start.."Found ".len() + span.end,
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

fn has_valid_code_boundary(rest: &str) -> bool {
    let mut chars = rest.chars();
    match chars.next() {
        None => true,
        Some('.') => chars
            .next()
            .is_none_or(|c| c.is_whitespace() || matches!(c, ')' | ']' | ',' | ';')),
        Some(c) => c.is_whitespace() || matches!(c, ')' | ']' | ',' | ';' | ':'),
    }
}

fn find_nonzero_exit_status_span(t: &str) -> Option<Range<usize>> {
    for prefix in ["exit status: ", "exit status ", "exit code: ", "exit code "] {
        let mut offset = 0;
        while let Some(rel) = t[offset..].find(prefix) {
            let pos = offset + rel;
            let code_start = pos + prefix.len();
            let after = &t[code_start..];
            let bytes = after.as_bytes();
            let sign_len = usize::from(bytes.first().is_some_and(|b| matches!(b, b'-' | b'+')));
            let digits_len = bytes[sign_len..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let digits = &after[sign_len..sign_len + digits_len];
            let rest = &after[sign_len + digits_len..];
            if digits_len > 0 && digits.bytes().any(|b| b != b'0') && has_valid_code_boundary(rest)
            {
                return Some(pos..code_start + sign_len + digits_len);
            }
            offset = code_start;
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
        let rest = &t[digits_start + digits_len..];
        if let Ok(code) = t[digits_start..digits_start + digits_len].parse::<u64>()
            && code != 0
            && has_valid_code_boundary(rest)
        {
            return Some(pos..digits_start + digits_len);
        }
        offset = digits_start;
    }
    None
}

pub(crate) fn find_positive_count_span(line: &str, keyword: &str) -> Option<Range<usize>> {
    let mut prev: Option<(usize, usize, &str)> = None;
    for (start, end, tok) in ascii_alnum_spans(line) {
        let matches_kw = tok.eq_ignore_ascii_case(keyword)
            || (keyword == "error" && tok.eq_ignore_ascii_case("errors"));
        if matches_kw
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
}
