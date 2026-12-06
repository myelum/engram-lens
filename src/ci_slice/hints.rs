//! Incremental deterministic Stage-0 `failure.v1` hint extraction.

use super::{FailureHints, detect::EXCEPTIONS, envelope::truncate_utf8};

pub(crate) const MAX_HINT_FIELD_BYTES: usize = 256;

/// Incrementally extracts `failure.v1` hints from lines inside failure anchor scopes.
#[derive(Default)]
pub(crate) struct HintExtractor {
    hints: FailureHints,
    saw_test_attr_prev: bool,
}

impl HintExtractor {
    pub(crate) fn feed_line(&mut self, line: &str) {
        if self.hints.error_code.is_none() {
            self.hints.error_code = parse_error_code(line).map(cap_field);
        }
        if self.hints.primary_file.is_none()
            && let Some((file, num)) = parse_file_and_line(line)
        {
            self.hints.primary_file = Some(cap_field(file));
            self.hints.line_number = Some(num);
        }
        if self.hints.failing_test.is_none() {
            if let Some(name) = parse_failing_test(line) {
                self.hints.failing_test = Some(cap_field(name));
            } else if self.saw_test_attr_prev
                && let Some(name) = parse_snippet_fn_name(line)
            {
                self.hints.failing_test = Some(cap_field(name));
            }
        }
        let code_part = snippet_code_part(line);
        if is_test_attribute(code_part) {
            self.saw_test_attr_prev = true;
        } else if !code_part.is_empty() && !code_part.starts_with("#[") {
            self.saw_test_attr_prev = false;
        }
    }

    pub(crate) fn finish(self) -> FailureHints {
        self.hints
    }
}

/// Extract a failing test name from a structured compiler snippet ONLY when an explicit
/// `#[test]` (or `#[...::test]` / `#[rstest]`) attribute precedes the `fn` declaration.
pub(crate) fn extract_annotated_test_from_snippet(snippet: &str) -> Option<String> {
    let mut saw_test_attr = false;
    for line in snippet.lines() {
        let code = snippet_code_part(line);
        if saw_test_attr && let Some(name) = parse_snippet_fn_name(line) {
            return Some(cap_field(name));
        }
        if is_test_attribute(code) {
            saw_test_attr = true;
        } else if !code.is_empty() && !code.starts_with("#[") {
            saw_test_attr = false;
        }
    }
    None
}

pub(crate) fn cap_field(value: String) -> String {
    let (capped, _) = truncate_utf8(&value, MAX_HINT_FIELD_BYTES);
    capped.to_owned()
}

fn snippet_code_part(line: &str) -> &str {
    line.split_once('|').map_or(line, |(_, rhs)| rhs).trim()
}

fn is_test_attribute(code: &str) -> bool {
    if !code.starts_with("#[") || !code.ends_with(']') {
        return false;
    }
    let inner = code[2..code.len() - 1].trim();
    let head = inner.split('(').next().unwrap_or(inner).trim();
    head == "test" || head.ends_with("::test") || head == "rstest"
}

fn parse_snippet_fn_name(line: &str) -> Option<String> {
    let code = snippet_code_part(line);
    let rest = code
        .strip_prefix("fn ")
        .or_else(|| code.strip_prefix("async fn "))
        .or_else(|| code.strip_prefix("pub fn "))
        .or_else(|| code.strip_prefix("pub(crate) fn "))?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty() && name != "main").then_some(name)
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

fn parse_file_and_line(line: &str) -> Option<(String, u64)> {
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
            return Some((path.trim().replace('\\', "/"), num));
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
            return Some((path.replace('\\', "/"), num));
        }
    }
    None
}

fn parse_gha_file_line(meta: &str) -> Option<(String, u64)> {
    let mut file = None;
    let mut line_num = None;
    for part in meta.split(',') {
        let p = part.trim();
        if let Some(f) = p.strip_prefix("file=") {
            file = Some(f.replace('\\', "/"));
        } else if let Some(l) = p.strip_prefix("line=") {
            line_num = l.parse::<u64>().ok();
        }
    }
    file.zip(line_num)
}

fn split_colon_location(text: &str) -> Option<(String, u64)> {
    let trimmed = text.trim();
    let (before_last, last) = trimmed.rsplit_once(':')?;
    let last_num = last.parse::<u64>().ok()?;
    if let Some((path, line_str)) = before_last.rsplit_once(':')
        && let Ok(line) = line_str.parse::<u64>()
        && !path.is_empty()
    {
        return Some((path.replace('\\', "/"), line));
    }
    (!before_last.is_empty()).then(|| (before_last.replace('\\', "/"), last_num))
}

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
    if let Some(rest) = t.strip_prefix("thread '")
        && let Some((thread_name, _)) = rest.split_once("' panicked at")
        && thread_name != "main"
        && thread_name != "unnamed"
        && !thread_name.starts_with("tokio-runtime")
    {
        return Some(leaf_ident(thread_name));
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
    None
}

fn leaf_ident(name: &str) -> String {
    name.rsplit("::").next().unwrap_or(name).to_owned()
}
