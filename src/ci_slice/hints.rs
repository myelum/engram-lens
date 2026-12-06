//! Deterministic Stage-0 `failure.v1` hint extraction from failure anchor windows.

use super::{FailureHints, cargo_json::extract_fn_name_from_snippet, detect::EXCEPTIONS};

/// Extract deterministic Stage-0 failure hints strictly from failure anchor windows.
pub(crate) fn extract_failure_hints(lines: &[String], anchor_indices: &[usize]) -> FailureHints {
    let mut hints = FailureHints::default();
    if anchor_indices.is_empty() {
        return hints;
    }
    let mut in_scope = vec![false; lines.len()];
    for &idx in anchor_indices {
        let end = (idx + 12).min(lines.len().saturating_sub(1));
        for slot in &mut in_scope[idx..=end] {
            *slot = true;
        }
    }
    let mut snippet_lines = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if !in_scope[idx] {
            continue;
        }
        snippet_lines.push(line.as_str());
        if hints.error_code.is_none() {
            hints.error_code = parse_error_code(line);
        }
        if hints.primary_file.is_none()
            && let Some((file, num)) = parse_file_and_line(line)
        {
            hints.primary_file = Some(file);
            hints.line_number = Some(num);
        }
        if hints.failing_test.is_none() {
            hints.failing_test = parse_failing_test(line);
        }
    }
    if hints.failing_test.is_none() {
        hints.failing_test = extract_fn_name_from_snippet(&snippet_lines.join("\n"));
    }
    hints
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
    if let Some(rest) = t.strip_prefix("thread '")
        && let Some((thread_name, _)) = rest.split_once("' panicked at")
        && thread_name != "main"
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
