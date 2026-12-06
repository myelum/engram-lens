//! Incremental deterministic Stage-0 `failure.v1` hint extraction.

use super::{FailureHints, detect::EXCEPTIONS, envelope::truncate_utf8};

pub(crate) const MAX_HINT_FIELD_BYTES: usize = 256;

/// Incrementally extracts `failure.v1` hints from lines inside failure anchor scopes.
#[derive(Default)]
pub(crate) struct HintExtractor {
    hints: FailureHints,
    field_clipped: bool,
}

impl HintExtractor {
    pub(crate) fn feed_line(&mut self, line: &str) {
        if self.hints.error_code.is_none()
            && let Some(code) = parse_error_code(line)
        {
            let (val, clipped) = cap_field(code);
            self.field_clipped |= clipped;
            self.hints.error_code = Some(val);
        }
        if self.hints.primary_file.is_none()
            && let Some((file, num)) = parse_file_and_line(line)
        {
            let (val, clipped) = cap_field(file);
            self.field_clipped |= clipped;
            self.hints.primary_file = Some(val);
            self.hints.line_number = num;
        }
        if self.hints.failing_test.is_none()
            && let Some(test) = parse_failing_test(line)
        {
            let (val, clipped) = cap_field(test);
            self.field_clipped |= clipped;
            self.hints.failing_test = Some(val);
        }
    }

    pub(crate) fn finish(self) -> (FailureHints, bool) {
        (self.hints, self.field_clipped)
    }
}

pub(crate) fn merge_hints(primary: FailureHints, fallback: FailureHints) -> FailureHints {
    FailureHints {
        error_code: primary.error_code.or(fallback.error_code),
        primary_file: primary.primary_file.or(fallback.primary_file),
        line_number: primary.line_number.or(fallback.line_number),
        failing_test: primary.failing_test.or(fallback.failing_test),
    }
}

pub(crate) fn cap_field(value: String) -> (String, bool) {
    let (capped, clipped) = truncate_utf8(&value, MAX_HINT_FIELD_BYTES);
    (capped.to_owned(), clipped)
}

fn parse_error_code(line: &str) -> Option<String> {
    let t = line.trim();
    if let Some(rest) = t.strip_prefix("error[")
        && let Some((code, _)) = rest.split_once(']')
        && !code.is_empty()
    {
        return Some(code.to_owned());
    }
    for prefix in ["ERROR_", "STATUS_"] {
        if let Some(pos) = t.find(prefix) {
            let token: String = t[pos..]
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if token.len() > prefix.len() {
                return Some(token);
            }
        }
    }
    if let Some(pos) = t.find("error TS") {
        let token: String = t[pos + "error ".len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if token.len() > 2 {
            return Some(token);
        }
    }
    if let Some(pos) = t.find("os error ") {
        let digits: String = t[pos + "os error ".len()..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if !digits.is_empty() {
            return Some(format!("os error {digits}"));
        }
    }
    for exc in EXCEPTIONS {
        if t.starts_with(exc) && t[exc.len()..].starts_with(':') {
            return Some((*exc).to_owned());
        }
    }
    if let Some(pos) = t.find("clippy::") {
        let token: String = t[pos..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
            .collect();
        if token.len() > "clippy::".len() {
            return Some(token.replace('-', "_"));
        }
    }
    None
}

fn parse_file_and_line(line: &str) -> Option<(String, Option<u64>)> {
    let t = line.trim();
    if let Some(rest) = t.strip_prefix("--> ") {
        return split_colon_location(rest);
    }
    if let Some((_, after)) = t.split_once(" panicked at ") {
        let candidate = after
            .rsplit_once(", ")
            .map_or(after, |(_, rhs)| rhs)
            .trim_end_matches(':');
        if let Some(loc) = split_colon_location(candidate) {
            return Some(loc);
        }
    }
    if let Some(rest) = t.strip_prefix("::error ")
        && let Some((meta, _)) = rest.split_once("::")
    {
        return parse_gha_file_line(meta);
    }
    if let Some(err_pos) = t.find("error TS") {
        let prefix = t[..err_pos].trim_end_matches([':', '-', ' ']);
        if let Some((path, coords)) = prefix.split_once('(')
            && let Some((line_str, _)) = coords.split_once(',')
            && let Ok(num) = line_str.parse::<u64>()
        {
            return Some((path.trim().replace('\\', "/"), (num > 0).then_some(num)));
        }
        if let Some(loc) = split_colon_location(prefix) {
            return Some(loc);
        }
    }
    if let Some(rest) = t.strip_prefix("File \"")
        && let Some((path, after)) = rest.split_once("\", line ")
    {
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(num) = digits.parse::<u64>() {
            return Some((path.replace('\\', "/"), (num > 0).then_some(num)));
        }
    }
    None
}

fn parse_gha_file_line(meta: &str) -> Option<(String, Option<u64>)> {
    let mut file = None;
    let mut line_num = None;
    for part in meta.split(',') {
        let p = part.trim();
        if let Some(f) = p.strip_prefix("file=") {
            file = Some(f.replace('\\', "/"));
        } else if let Some(l) = p.strip_prefix("line=") {
            line_num = l.parse::<u64>().ok().filter(|&n| n > 0);
        }
    }
    file.map(|f| (f, line_num))
}

fn split_colon_location(text: &str) -> Option<(String, Option<u64>)> {
    let trimmed = text.trim();
    let (before_last, last) = trimmed.rsplit_once(':')?;
    let last_num = last.parse::<u64>().ok()?;
    if let Some((path, line_str)) = before_last.rsplit_once(':')
        && let Ok(line) = line_str.parse::<u64>()
        && !path.is_empty()
    {
        return Some((path.replace('\\', "/"), (line > 0).then_some(line)));
    }
    (!before_last.is_empty()).then(|| {
        (
            before_last.replace('\\', "/"),
            (last_num > 0).then_some(last_num),
        )
    })
}

/// Extract a failing test identifier ONLY from explicit test-runner failure markers.
/// Never guesses from compiler `#[test] fn` snippets or arbitrary panic thread names.
fn parse_failing_test(line: &str) -> Option<String> {
    let t = line.trim();
    if (t.starts_with("FAIL [") || t.starts_with("TIMEOUT [") || t.starts_with("LEAK ["))
        && let Some((_, rest)) = t.split_once(']')
        && let Some(last) = rest.split_whitespace().last()
    {
        return Some(leaf_ident(last));
    }
    if let Some(rest) = t.strip_prefix("test ")
        && let Some((name, _)) = rest.split_once(" ... FAILED")
    {
        return Some(leaf_ident(name.trim()));
    }
    if let Some(rest) = t.strip_prefix("---- ")
        && let Some((name, _)) = rest
            .split_once(" stdout ----")
            .or_else(|| rest.split_once(" stderr ----"))
    {
        return Some(leaf_ident(name.trim()));
    }
    if let Some(rest) = t.strip_prefix("FAILED ")
        && let Some(target) = rest.split_whitespace().next()
        && target.contains("::")
    {
        return Some(leaf_ident(target));
    }
    if let Some((target, _)) = t.split_once(" FAILED")
        && target.contains("::")
    {
        return Some(leaf_ident(target.trim()));
    }
    if let Some(rest) = t
        .strip_prefix("(fail) ")
        .or_else(|| t.strip_prefix("✗ "))
        .or_else(|| t.strip_prefix("× "))
        && let Some(name) = rest.split_whitespace().next()
        && !name.is_empty()
    {
        return Some(leaf_ident(name));
    }
    None
}

fn leaf_ident(name: &str) -> String {
    name.rsplit("::").next().unwrap_or(name).to_owned()
}
