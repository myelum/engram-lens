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

/// Strictly match Cargo's `Verb <crate> v<semver> [(<path>)]` or `Verb <N> crates/packages`.
/// Rejects arbitrary unexplained trailing words such as `Compiling foo v1 disk crashed`.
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
    let mut parts = rest.splitn(3, ' ');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    let tail = parts.next().map(str::trim).unwrap_or("");
    let valid_crate = !first.is_empty()
        && first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    let valid_ver = second.starts_with('v')
        && second.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
        && second[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'));
    let valid_tail = tail.is_empty()
        || (tail.starts_with('(') && tail.ends_with(')') && !tail[1..tail.len() - 1].contains(')'));
    if valid_crate && valid_ver && valid_tail {
        return true;
    }
    let valid_count = !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit());
    let valid_unit = matches!(second, "crate" | "crates" | "package" | "packages");
    let count_tail_ok = tail.is_empty()
        || (tail.starts_with('(') && ends_with_duration(tail))
        || tail == "to latest compatible versions";
    valid_count && valid_unit && count_tail_ok
}

fn ends_with_duration(t: &str) -> bool {
    let Some(last) = t.split_whitespace().last() else {
        return false;
    };
    let num_part = last
        .strip_suffix("ms")
        .or_else(|| last.strip_suffix('s'))
        .or_else(|| last.strip_suffix('m'));
    let Some(num) = num_part else {
        return false;
    };
    !num.is_empty()
        && num.bytes().any(|b| b.is_ascii_digit())
        && num.bytes().all(|b| b.is_ascii_digit() || b == b'.')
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
/// Every clause to the end of the line must match the expected completion grammar.
pub(crate) fn is_green_signal(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with("Finished ") {
        let cargo_shape =
            (t.contains(" profile ") || t.contains(" target(s) in ")) && ends_with_duration(t);
        return cargo_shape && !contains_suspicious_word(t);
    }
    if t == "EXIT_CODE=0" {
        return true;
    }
    if let Some(rest) = t.strip_prefix("test result: ok.") {
        return is_valid_libtest_ok(rest);
    }
    if let Some(rest) = t.strip_prefix("Summary [") {
        return is_valid_nextest_ok(rest);
    }
    if t.starts_with("===") && t.ends_with("===") {
        return is_valid_pytest_ok(t);
    }
    false
}

fn is_valid_libtest_ok(rest: &str) -> bool {
    let (mut saw_passed, mut saw_zero_failed) = (false, false);
    for clause in rest.split(';').map(str::trim).filter(|c| !c.is_empty()) {
        if let Some(dur) = clause.strip_prefix("finished in ") {
            if dur.split_whitespace().count() != 1 || !ends_with_duration(dur) {
                return false;
            }
            continue;
        }
        if let Some(num) = clause.strip_suffix(" filtered out") {
            if parse_ascii_u64(num).is_none() {
                return false;
            }
            continue;
        }
        let Some((n, label)) = parse_count_label(clause) else {
            return false;
        };
        match label {
            "passed" => saw_passed = true,
            "failed" if n == 0 => saw_zero_failed = true,
            "ignored" | "measured" => {}
            _ => return false,
        }
    }
    saw_passed && saw_zero_failed
}

fn is_valid_nextest_ok(rest: &str) -> bool {
    let Some((dur_part, after_bracket)) = rest.split_once(']') else {
        return false;
    };
    let dur = dur_part.trim();
    let Some((run_part, clauses)) = after_bracket.split_once(':') else {
        return false;
    };
    let mut rt = run_part.split_whitespace();
    let run_ok = matches!(
        (
            rt.next().and_then(parse_ascii_u64),
            rt.next(),
            rt.next(),
            rt.next()
        ),
        (Some(_), Some("test" | "tests"), Some("run"), None)
    );
    if !run_ok
        || dur.split_whitespace().count() != 1
        || !ends_with_duration(dur)
        || clauses.contains(';')
    {
        return false;
    }
    let mut saw_passed = false;
    for clause in clauses.split(',').map(str::trim) {
        if let Some(num) = clause.strip_suffix(" timed out") {
            if parse_ascii_u64(num) != Some(0) {
                return false;
            }
            continue;
        }
        let Some((n, label)) = parse_count_label(clause) else {
            return false;
        };
        match label {
            "passed" => saw_passed = true,
            "failed" | "leaked" if n == 0 => {}
            "skipped" => {}
            _ => return false,
        }
    }
    saw_passed
}

fn is_valid_pytest_ok(line: &str) -> bool {
    let Some((counts, dur)) = line.trim_matches('=').trim().rsplit_once(" in ") else {
        return false;
    };
    if dur.split_whitespace().count() != 1 || !ends_with_duration(dur) {
        return false;
    }
    let mut saw_passed = false;
    for clause in counts.split(',').map(str::trim) {
        let Some((n, label)) = parse_count_label(clause) else {
            return false;
        };
        match label {
            "passed" => saw_passed = true,
            "failed" | "error" | "errors" if n == 0 => {}
            "skipped" | "deselected" | "xfailed" | "warning" | "warnings" => {}
            _ => return false,
        }
    }
    saw_passed
}

fn parse_count_label(clause: &str) -> Option<(u64, &str)> {
    let mut parts = clause.split_whitespace();
    let n = parse_ascii_u64(parts.next()?)?;
    let label = parts.next()?;
    parts.next().is_none().then_some((n, label))
}

fn parse_ascii_u64(tok: &str) -> Option<u64> {
    let t = tok.trim();
    (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        .then(|| t.parse::<u64>().ok())
        .flatten()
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
        "TIMEOUT [",
        "LEAK [",
        "FAIL ",
        "FAILED ",
        "(fail) ",
        "test result: FAILED",
        "panicked at ",
        "##[error]",
        "::error",
        "ERROR_",
        "STATUS_",
        "os error ",
        "SIGSEGV",
        "SIGABRT",
        "SIGBUS",
        "exit status: ",
        "Diff in ",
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
    let mut prev: Option<&str> = None;
    for token in line
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
    {
        let matches_kw = token.eq_ignore_ascii_case(keyword)
            || (keyword == "error" && token.eq_ignore_ascii_case("errors"));
        if matches_kw && prev.and_then(parse_ascii_u64) != Some(0) {
            return true;
        }
        prev = Some(token);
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
