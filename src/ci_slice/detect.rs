//! Deterministic ANSI stripping, noise filtering, and failure anchor classification.

/// Strip ANSI/OSC escapes, CR progress overwrites, control bytes, and GHA timestamp prefixes.
pub(crate) fn clean_line(raw: &str) -> (String, bool) {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let trimmed_cr = raw.trim_end_matches('\r');
    let segment = if trimmed_cr.contains('\r') {
        trimmed_cr
            .rsplit('\r')
            .find(|part| !part.is_empty())
            .unwrap_or("")
    } else {
        trimmed_cr
    };
    let (stripped, had_ansi) = strip_ansi(segment);
    let no_ts = strip_gha_timestamp(&stripped);
    (no_ts.to_owned(), had_ansi)
}

fn strip_ansi(input: &str) -> (String, bool) {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut had_ansi = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            had_ansi = true;
            i = skip_escape(bytes, i);
            continue;
        }
        let b = bytes[i];
        if b < 0x20 && b != b'\t' {
            i += 1;
            continue;
        }
        out.push(b);
        i += 1;
    }
    (String::from_utf8_lossy(&out).into_owned(), had_ansi)
}

fn skip_escape(bytes: &[u8], start: usize) -> usize {
    let Some(&next) = bytes.get(start + 1) else {
        return start + 1;
    };
    match next {
        b'[' => {
            let mut j = start + 2;
            while let Some(&b) = bytes.get(j) {
                if (0x40..=0x7E).contains(&b) {
                    return j + 1;
                }
                if !(0x20..=0x3F).contains(&b) {
                    return j;
                }
                j += 1;
            }
            j
        }
        b']' => {
            let mut j = start + 2;
            while let Some(&b) = bytes.get(j) {
                if b == 0x07 {
                    return j + 1;
                }
                if b == 0x1b && bytes.get(j + 1) == Some(&b'\\') {
                    return j + 2;
                }
                j += 1;
            }
            j
        }
        b'(' | b')' => (start + 3).min(bytes.len()),
        _ => (start + 2).min(bytes.len()),
    }
}

/// Strip leading GitHub Actions ISO-8601 timestamp (`2026-12-06T18:10:45.1234567Z `).
fn strip_gha_timestamp(line: &str) -> &str {
    let bytes = line.as_bytes();
    if bytes.len() < 21 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return line;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return line;
    }
    let Some(z_pos) = bytes[19..bytes.len().min(36)]
        .iter()
        .position(|&b| b == b'Z')
    else {
        return line;
    };
    let after_z = 19 + z_pos + 1;
    if bytes.get(after_z) == Some(&b' ') {
        &line[after_z + 1..]
    } else {
        line
    }
}

/// Returns `true` for high-volume build/progress/passing-test noise lines.
pub(crate) fn is_noise_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "Compiling ",
        "Checking ",
        "Downloading ",
        "Downloaded ",
        "Updating crates.io",
        "Locking ",
        "Adding ",
        "Removing ",
        "Fresh ",
        "Dirty ",
        "Packaging ",
        "Archiving ",
        "Documenting ",
        "Blocking waiting for file lock",
        "Fetching ",
        "Unpacking ",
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
        "Collecting ",
        "Using cached ",
        "Installing collected packages:",
        "Prepared ",
        "Installed ",
        "cachedir:",
        "rootdir:",
        "plugins:",
        "✓ ",
        "✔ ",
        "{\"reason\":\"compiler-artifact\"",
        "{\"reason\":\"build-script-executed\"",
    ];
    if PREFIXES.iter().any(|p| t.starts_with(p)) {
        return true;
    }
    if t.starts_with("test ") && (t.ends_with(" ... ok") || t.ends_with(" ... ignored")) {
        return true;
    }
    if t.starts_with("running ") && t.ends_with(" tests") {
        return true;
    }
    t.contains(" PASSED [") || t.ends_with(" PASSED")
}

/// Returns `true` for explicit clean/green build or test completion signals.
pub(crate) fn is_green_signal(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with("warning:") || t.starts_with("warning[") || t.starts_with("Finished ") {
        return true;
    }
    if t.starts_with("test result: ok.") || t.contains("EXIT_CODE=0") {
        return true;
    }
    if t.starts_with("Summary [") && t.contains("passed") && !has_positive_count(t, "failed") {
        return true;
    }
    if t.starts_with("===") && t.contains(" passed") && !has_positive_count(t, "failed") {
        return true;
    }
    false
}

/// Classify a cleaned line as a failure anchor, returning its anchor kind if it is a failure.
/// Explicitly guards against compiler warnings and zero-failure summary lines.
pub(crate) fn classify_anchor(line: &str) -> Option<&'static str> {
    let t = line.trim();
    if t.is_empty() || is_warning_line(t) {
        return None;
    }
    if t.starts_with("error[") || t.starts_with("error:") {
        return Some("cargo_error");
    }
    if t.starts_with("##[error]") || t.starts_with("::error") {
        return Some("gha_error");
    }
    if t.starts_with("FAIL [")
        || t.starts_with("TIMEOUT [")
        || t.starts_with("LEAK [")
        || t.starts_with("FAIL ")
        || t.starts_with("(fail) ")
        || t.starts_with("FAILED ")
        || t.starts_with("test result: FAILED")
        || (t.starts_with("test ") && t.ends_with(" ... FAILED"))
        || (t.contains(" FAILED [") && t.contains("::"))
    {
        return Some("test_failure");
    }
    if t.starts_with("thread '") && t.contains(" panicked at ") {
        return Some("rust_panic");
    }
    if contains_win_error_token(t)
        || t.contains("fatal error LNK")
        || t.contains("error LNK")
        || t.contains("error C2")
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
    if (t.starts_with("Summary [") || t.starts_with("===")) && has_positive_count(t, "failed") {
        return Some("test_failure");
    }
    if t.contains("Process completed with exit code ") && !t.ends_with("exit code 0.") {
        return Some("gha_error");
    }
    if t.contains("undefined reference to ")
        || t.contains("ld: error:")
        || t.contains("Segmentation fault")
        || t.starts_with("fatal:")
        || (t.starts_with("Found ") && has_positive_count(t, "error"))
    {
        return Some("generic_error");
    }
    None
}

fn is_warning_line(trimmed: &str) -> bool {
    trimmed.starts_with("warning:")
        || trimmed.starts_with("warning[")
        || trimmed.starts_with("##[warning]")
        || trimmed.starts_with("::warning")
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

fn has_exception_prefix(trimmed: &str) -> bool {
    trimmed.starts_with("UnhandledPromiseRejection")
        || EXCEPTIONS
            .iter()
            .any(|e| trimmed.starts_with(e) && trimmed[e.len()..].starts_with(':'))
}
