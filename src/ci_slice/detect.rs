//! Warning-block tracking and unified failure anchor classification.

use super::green::parse_ascii_u64;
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

/// Strict classification of rustc/clippy warning-block continuation lines.
/// Arbitrary `= note:` / `= help:` / `-->` / `|` text returns `None` so it is
/// counted as unexplained and can never be masked by a subsequent green signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WarningContinuation {
    None,
    /// Validated `--> <path>:<line>:<col>` span header.
    Location,
    /// Validated rustc gutter (`|`, caret/diff annotation, or numbered source line).
    SpanGutter,
    /// Strictly validated rustc/clippy `= note:` / `= help:` boilerplate.
    StrictNote,
}

pub(crate) fn is_warning_start(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("warning:")
        || t.starts_with("warning[")
        || t.starts_with("##[warning]")
        || t.starts_with("::warning")
}

pub(crate) fn classify_warning_continuation(line: &str) -> WarningContinuation {
    let t = line.trim();
    if t.is_empty() {
        return WarningContinuation::None;
    }
    if let Some(rest) = t.strip_prefix("--> ") {
        return if is_valid_diag_location(rest) {
            WarningContinuation::Location
        } else {
            WarningContinuation::None
        };
    }
    if let Some(after_bar) = t.strip_prefix('|') {
        let rest = after_bar.trim_start();
        let valid_gutter = rest.is_empty()
            || rest
                .as_bytes()
                .first()
                .is_some_and(|b| matches!(b, b'^' | b'~' | b'-' | b'+' | b'_'));
        return if valid_gutter {
            WarningContinuation::SpanGutter
        } else {
            WarningContinuation::None
        };
    }
    let digits_end = t.bytes().take_while(u8::is_ascii_digit).count();
    if digits_end > 0 {
        let after = t[digits_end..].trim_start();
        if after == "|" || after.starts_with("| ") {
            return WarningContinuation::SpanGutter;
        }
    }
    if is_strict_warning_note_or_help(t) {
        return WarningContinuation::StrictNote;
    }
    WarningContinuation::None
}

fn is_valid_diag_location(rest: &str) -> bool {
    if rest.is_empty() || rest.contains(char::is_whitespace) {
        return false;
    }
    let Some((before_col, col_s)) = rest.rsplit_once(':') else {
        return false;
    };
    let Some((path, line_s)) = before_col.rsplit_once(':') else {
        return false;
    };
    !path.is_empty()
        && parse_ascii_u64(line_s).is_some()
        && parse_ascii_u64(col_s).is_some()
        && path.bytes().all(|b| b > 0x20 && b != 0x7f)
}

fn is_strict_warning_note_or_help(t: &str) -> bool {
    if t == "= note: the lint level is defined here" {
        return true;
    }
    if let Some(inner) = t
        .strip_prefix("= note: `#[warn(")
        .and_then(|s| s.strip_suffix(")]` on by default"))
    {
        return is_valid_lint_name(inner);
    }
    if let Some(inner) = t
        .strip_prefix("= note: requested on the command line with `-W ")
        .and_then(|s| s.strip_suffix('`'))
    {
        return is_valid_lint_name(inner);
    }
    if let Some(rest) = t.strip_prefix("= note: `-W ")
        && let Some((lint, implied)) = rest.split_once("` implied by `-W ")
        && let Some(by_lint) = implied.strip_suffix('`')
    {
        return is_valid_lint_name(lint) && is_valid_lint_name(by_lint);
    }
    if let Some(rest) = t.strip_prefix("= note: this warning originates in the macro `")
        && let Some((mac, tail)) = rest.split_once('`')
    {
        return is_valid_lint_name(mac)
            && (tail.is_empty()
                || tail == " (in Nightly builds, run with -Z macro-backtrace for more info)");
    }
    if let Some(url_tail) = t.strip_prefix(
        "= help: for further information visit https://rust-lang.github.io/rust-clippy/",
    ) {
        return !url_tail.is_empty()
            && !url_tail.contains(char::is_whitespace)
            && url_tail.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'#')
            });
    }
    false
}

fn is_valid_lint_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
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
    if let Some(m) = classify_gha_exit_code(t) {
        return Some(m);
    }
    classify_generic_failure(t)
}

fn classify_gha_exit_code(t: &str) -> Option<AnchorMatch> {
    const PREFIX: &str = "Process completed with exit code ";
    let pos = t.find(PREFIX)?;
    let prefix_end = pos + PREFIX.len();
    let after = &t[prefix_end..];
    let trimmed = after.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let code_start = t.len() - trimmed.len();
    let bytes = trimmed.as_bytes();
    let sign_len = usize::from(bytes[0] == b'-');
    let digits_len = bytes[sign_len..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digits_len == 0 {
        return None;
    }
    let digits = &trimmed[sign_len..sign_len + digits_len];
    if sign_len == 0 && digits.bytes().all(|b| b == b'0') {
        return None;
    }
    let dot_len = usize::from(bytes.get(sign_len + digits_len) == Some(&b'.'));
    let code_len = sign_len + digits_len + dot_len;
    Some(AnchorMatch::two_part(
        "gha_error",
        pos..prefix_end,
        code_start..code_start + code_len,
    ))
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
    fn warning_continuation_rejects_unvalidated_note_help_and_gutter_text() {
        assert_eq!(
            classify_warning_continuation("  --> src/read.rs:88:9"),
            WarningContinuation::Location
        );
        assert_eq!(
            classify_warning_continuation("  --> disk crashed"),
            WarningContinuation::None
        );
        assert_eq!(
            classify_warning_continuation("   |"),
            WarningContinuation::SpanGutter
        );
        assert_eq!(
            classify_warning_continuation("88 | let x = 0;"),
            WarningContinuation::SpanGutter
        );
        assert_eq!(
            classify_warning_continuation("   |     ^^^ help: prefix with `_`"),
            WarningContinuation::SpanGutter
        );
        assert_eq!(
            classify_warning_continuation("   | disk crashed"),
            WarningContinuation::None
        );
        assert_eq!(
            classify_warning_continuation("   = note: `#[warn(unused_variables)]` on by default"),
            WarningContinuation::StrictNote
        );
        assert_eq!(
            classify_warning_continuation("   = note: disk crashed"),
            WarningContinuation::None
        );
        assert_eq!(
            classify_warning_continuation("   = help: disk crashed"),
            WarningContinuation::None
        );
    }
}
