//! Strict noise/green/warning classification and failure anchor detection.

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

/// Returns `true` ONLY for strictly validated build/progress/passing-test noise lines.
/// Never discards lines containing failure keywords or non-standard suffixes.
pub(crate) fn is_noise_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() || contains_suspicious_word(t) {
        return false;
    }
    if is_cargo_crate_progress(t) {
        return true;
    }
    const EXACT_PREFIXES: &[&str] = &[
        "Updating crates.io",
        "Blocking waiting for file lock",
        "Building [",
        "PASS [",
        "SKIP [",
        "Starting ",
        "Running unittests ",
        "Running tests/",
        "Doc-tests ",
        "##[group]",
        "##[endgroup]",
        "##[command]",
        "Current runner version:",
        "Post job cleanup",
        "Cache restored from key",
        "bun install",
        "Resolving dependencies",
        "Saved lockfile",
        "Using cached ",
        "Installing collected packages:",
        "cachedir:",
        "rootdir:",
        "plugins:",
        "✓ ",
        "✔ ",
    ];
    if EXACT_PREFIXES.iter().any(|p| t.starts_with(p)) {
        return true;
    }
    if t.starts_with("test ") && (t.ends_with(" ... ok") || t.ends_with(" ... ignored")) {
        return true;
    }
    if t.starts_with("running ") && (t.ends_with(" tests") || t.ends_with(" test")) {
        return true;
    }
    t.contains(" PASSED [") || t.ends_with(" PASSED")
}

/// Strictly match Cargo's `Verb <crate> v<digit>...` or `Verb <N> crates/packages` progress lines.
fn is_cargo_crate_progress(t: &str) -> bool {
    const CARGO_VERBS: &[&str] = &[
        "Compiling ",
        "Checking ",
        "Downloading ",
        "Downloaded ",
        "Locking ",
        "Adding ",
        "Removing ",
        "Fresh ",
        "Dirty ",
        "Packaging ",
        "Archiving ",
        "Documenting ",
        "Fetching ",
        "Unpacking ",
    ];
    let Some(rest) = CARGO_VERBS.iter().find_map(|v| t.strip_prefix(v)) else {
        return false;
    };
    let mut parts = rest.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    let is_crate_ver =
        second.starts_with('v') && second.as_bytes().get(1).is_some_and(u8::is_ascii_digit);
    let is_count = first.bytes().all(|b| b.is_ascii_digit())
        && (second.starts_with("crate") || second.starts_with("package"));
    is_crate_ver || is_count
}

fn contains_suspicious_word(t: &str) -> bool {
    t.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| matches!(w.len(), 5..=8))
        .any(|w| {
            w.eq_ignore_ascii_case("failed")
                || w.eq_ignore_ascii_case("error")
                || w.eq_ignore_ascii_case("errors")
                || w.eq_ignore_ascii_case("panic")
                || w.eq_ignore_ascii_case("panicked")
                || w.eq_ignore_ascii_case("fatal")
                || w.eq_ignore_ascii_case("aborted")
                || w.eq_ignore_ascii_case("segfault")
        })
}

/// Returns `true` ONLY for strictly validated overall clean completion signals.
/// Warnings are strictly NEUTRAL; contradictory counts (e.g. `1 failed`) are rejected.
pub(crate) fn is_green_signal(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with("Finished ") {
        let cargo_shape = t.contains(" profile ") || t.contains(" target(s) in ");
        return cargo_shape && !contains_suspicious_word(t);
    }
    if t.starts_with("test result: ok.") {
        return !has_positive_count(t, "failed") && !has_positive_count(t, "error");
    }
    if t == "EXIT_CODE=0" {
        return true;
    }
    if t.starts_with("Summary [") && t.contains("passed") {
        return !has_positive_count(t, "failed")
            && !has_positive_count(t, "timed")
            && !has_positive_count(t, "leaked");
    }
    t.starts_with("===")
        && t.contains(" passed")
        && !has_positive_count(t, "failed")
        && !has_positive_count(t, "error")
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

/// Find the byte offset of an embedded failure anchor inside an oversized overflow suffix.
pub(crate) fn find_embedded_anchor_offset(text: &str) -> Option<usize> {
    const MARKERS: &[&str] = &[
        "error[",
        "error:",
        "FAIL [",
        "panicked at ",
        "##[error]",
        "::error",
        "ERROR_",
        "STATUS_",
        "SIGSEGV",
        "SIGABRT",
        "exit status: ",
        "Traceback (most recent call last):",
        "error TS",
    ];
    MARKERS.iter().filter_map(|m| text.find(m)).min()
}

/// Classify a cleaned line as a failure anchor, returning its anchor kind if it is a failure.
pub(crate) fn classify_anchor(line: &str) -> Option<&'static str> {
    let t = line.trim();
    if t.is_empty() || is_warning_start(t) {
        return None;
    }
    if t.starts_with("error[") || t.starts_with("error:") {
        return Some("cargo_error");
    }
    if t.starts_with("##[error]") || t.starts_with("::error") {
        return Some("gha_error");
    }
    if is_test_failure_line(t) {
        return Some("test_failure");
    }
    if t.starts_with("thread '") && t.contains(" panicked at ") {
        return Some("rust_panic");
    }
    if contains_win_error_token(t)
        || t.contains("fatal error LNK")
        || t.contains("error LNK")
        || t.contains("error C2")
        || has_nonzero_os_error(t)
    {
        return Some("win_error");
    }
    if t.contains("error TS") {
        return Some("ts_error");
    }
    if t.starts_with("Traceback (most recent call last):")
        || t.starts_with("E       ")
        || has_exception_prefix(t)
    {
        return Some("py_error");
    }
    if t.contains("Process completed with exit code ") && !t.ends_with("exit code 0.") {
        return Some("gha_error");
    }
    if is_generic_failure_line(t) {
        return Some("generic_error");
    }
    None
}

fn is_test_failure_line(t: &str) -> bool {
    t.starts_with("FAIL [")
        || t.starts_with("TIMEOUT [")
        || t.starts_with("LEAK [")
        || t.starts_with("FAIL ")
        || t.starts_with("(fail) ")
        || t.starts_with("FAILED ")
        || t.starts_with("test result: FAILED")
        || (t.starts_with("test result:") && has_positive_count(t, "failed"))
        || (t.starts_with("test ") && t.ends_with(" ... FAILED"))
        || (t.contains(" FAILED [") && t.contains("::"))
        || ((t.starts_with("Summary [") || t.starts_with("===")) && has_positive_count(t, "failed"))
}

fn is_generic_failure_line(t: &str) -> bool {
    t.contains("undefined reference to ")
        || t.contains("ld: error:")
        || t.contains("Segmentation fault")
        || t.starts_with("fatal:")
        || t.starts_with("Diff in ")
        || has_signal_token(t)
        || has_nonzero_exit_status(t)
        || (t.starts_with("Found ") && has_positive_count(t, "error"))
}

fn has_signal_token(t: &str) -> bool {
    ["SIGSEGV", "SIGABRT", "SIGBUS", "SIGKILL", "SIGILL"]
        .iter()
        .any(|sig| {
            t.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == *sig)
        })
}

fn has_nonzero_exit_status(t: &str) -> bool {
    for prefix in ["exit status: ", "exit status ", "exit code: ", "exit code "] {
        if let Some(pos) = t.find(prefix) {
            let digits: String = t[pos + prefix.len()..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if let Ok(code) = digits.parse::<u64>()
                && code != 0
            {
                return true;
            }
        }
    }
    false
}

fn has_nonzero_os_error(t: &str) -> bool {
    if let Some(pos) = t.find("os error ") {
        let digits: String = t[pos + "os error ".len()..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if let Ok(code) = digits.parse::<u64>()
            && code != 0
        {
            return true;
        }
    }
    false
}

fn has_positive_count(line: &str, keyword: &str) -> bool {
    let mut prev = "";
    for token in line.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        if (token == keyword || (keyword == "error" && token == "errors"))
            && let Ok(n) = prev.parse::<u64>()
            && n > 0
        {
            return true;
        }
        prev = token;
    }
    false
}

fn contains_win_error_token(line: &str) -> bool {
    line.contains("ERROR_SHARING_VIOLATION")
        || line.contains("ERROR_ACCESS_DENIED")
        || line.contains("STATUS_ACCESS_VIOLATION")
        || line.contains("STATUS_STACK_OVERFLOW")
        || line.contains("exit code: 0xc000")
}

fn has_exception_prefix(trimmed: &str) -> bool {
    trimmed.starts_with("UnhandledPromiseRejection")
        || EXCEPTIONS
            .iter()
            .any(|e| trimmed.starts_with(e) && trimmed[e.len()..].starts_with(':'))
}
