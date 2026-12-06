//! Deterministic ANSI stripping, noise/warning filtering, and failure anchor classification.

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

pub(crate) struct CleanLine {
    pub text: String,
    pub had_ansi: bool,
    pub malformed_escape: bool,
}

/// Strip valid ANSI/OSC escapes, CR progress overwrites, control bytes, and GHA timestamps.
/// Retains diagnostic text conservatively on malformed escapes or anchor-bearing CR segments.
pub(crate) fn clean_line(raw: &str) -> CleanLine {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let trimmed_cr = raw.trim_end_matches('\r');
    if !trimmed_cr.contains('\r') {
        return clean_segment(trimmed_cr);
    }
    let mut had_ansi = false;
    let mut malformed_escape = false;
    let mut last_non_empty: Option<String> = None;
    let mut anchor_hit: Option<String> = None;
    for part in trimmed_cr.split('\r') {
        if part.is_empty() {
            continue;
        }
        let cleaned = clean_segment(part);
        had_ansi |= cleaned.had_ansi;
        malformed_escape |= cleaned.malformed_escape;
        if anchor_hit.is_none() && classify_anchor(&cleaned.text).is_some() {
            anchor_hit = Some(cleaned.text.clone());
        }
        last_non_empty = Some(cleaned.text);
    }
    let text = match (anchor_hit, last_non_empty) {
        (Some(anchor), Some(last)) if classify_anchor(&last).is_none() => anchor,
        (_, Some(last)) => last,
        _ => String::new(),
    };
    CleanLine {
        text,
        had_ansi,
        malformed_escape,
    }
}

fn clean_segment(segment: &str) -> CleanLine {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut had_ansi = false;
    let mut malformed_escape = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            had_ansi = true;
            let (next_i, malformed) = skip_escape(bytes, i);
            malformed_escape |= malformed;
            i = next_i;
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
    let stripped = String::from_utf8_lossy(&out);
    let no_ts = strip_gha_timestamp(&stripped);
    CleanLine {
        text: no_ts.to_owned(),
        had_ansi,
        malformed_escape,
    }
}

fn skip_escape(bytes: &[u8], start: usize) -> (usize, bool) {
    let Some(&next) = bytes.get(start + 1) else {
        return (start + 1, true);
    };
    match next {
        b'[' => skip_csi(bytes, start),
        b']' => skip_osc(bytes, start),
        b'(' | b')' => match bytes.get(start + 2) {
            Some(&b) if (0x20..=0x7E).contains(&b) => (start + 3, false),
            _ => (start + 2, true),
        },
        b if (0x40..=0x5F).contains(&b) || matches!(b, b'=' | b'>' | b'7' | b'8') => {
            (start + 2, false)
        }
        // Never consume a following multibyte UTF-8 lead byte or ordinary text byte.
        _ => (start + 1, true),
    }
}

fn skip_csi(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut j = start + 2;
    let limit = (start + 64).min(bytes.len());
    while j < limit {
        let b = bytes[j];
        if is_csi_final(b) {
            return (j + 1, false);
        }
        if !(0x20..=0x3F).contains(&b) {
            return (start + 2, true);
        }
        j += 1;
    }
    (start + 2, true)
}

fn is_csi_final(b: u8) -> bool {
    matches!(
        b,
        b'm' | b'K' | b'J' | b'H' | b'f' | b'A'
            ..=b'G'
                | b'S'
                | b'T'
                | b'h'
                | b'l'
                | b's'
                | b'u'
                | b'n'
                | b'r'
                | b'q'
                | b'c'
                | b'd'
                | b'P'
                | b'X'
                | b'@'
                | b'L'
                | b'M'
    )
}

fn skip_osc(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut j = start + 2;
    let limit = (start + 512).min(bytes.len());
    while j < limit {
        if bytes[j] == 0x07 {
            return (j + 1, false);
        }
        if bytes[j] == 0x1b && bytes.get(j + 1) == Some(&b'\\') {
            return (j + 2, false);
        }
        j += 1;
    }
    // Unterminated OSC: strip only ESC ] and preserve following diagnostic text.
    (start + 2, true)
}

/// Strip leading GitHub Actions ISO-8601 timestamp (`2026-12-06T18:10:45.1234567Z `).
fn strip_gha_timestamp(line: &str) -> &str {
    let bytes = line.as_bytes();
    if bytes.len() < 21
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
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

/// Returns `true` ONLY for explicit overall clean/green build or test completion signals.
/// Warnings are strictly NEUTRAL and never count as green signals.
pub(crate) fn is_green_signal(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with("Finished ") || t.starts_with("test result: ok.") || t.contains("EXIT_CODE=0")
    {
        return true;
    }
    if t.starts_with("Summary [") && t.contains("passed") && !has_positive_count(t, "failed") {
        return true;
    }
    t.starts_with("===") && t.contains(" passed") && !has_positive_count(t, "failed")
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
/// Explicitly guards against compiler warnings and zero-failure summary lines.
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
