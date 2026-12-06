//! Zero-dependency RFC-8259 JSON parser and `cargo --message-format=json` short-circuit.

use super::{FailureHints, clean_line};
use std::collections::HashMap;

const MAX_JSON_DEPTH: usize = 64;

/// Result of attempting to resolve a `cargo --message-format=json` stream in Stage-0.
pub(crate) enum CargoJsonOutcome {
    /// Structured compiler error(s) resolved directly to `failure.v1`.
    Error {
        failure: FailureHints,
        rendered_lines: Vec<String>,
        anchor_line: usize,
        anchor_text: String,
    },
    /// Clean Cargo JSON build (zero compiler errors, optional warnings only).
    Clean,
}

/// Inspect cleaned lines for `cargo --message-format=json` diagnostics.
/// Returns `None` when the stream is not Cargo JSON or failed outside structured messages.
pub(crate) fn try_parse_cargo_json(lines: &[String]) -> Option<CargoJsonOutcome> {
    let mut saw_cargo_json = false;
    let mut build_failed = false;
    let mut primary_error: Option<(FailureHints, usize, String)> = None;
    let mut fallback_error: Option<(FailureHints, usize, String)> = None;
    let mut rendered_lines = Vec::new();
    let mut plain_non_empty = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            plain_non_empty += 1;
            continue;
        }
        let Some(JsonValue::Object(obj)) = parse_json(trimmed) else {
            plain_non_empty += 1;
            continue;
        };
        let Some(reason) = obj.get("reason").and_then(JsonValue::as_str) else {
            continue;
        };
        match reason {
            "compiler-artifact" | "build-script-executed" => saw_cargo_json = true,
            "build-finished" => {
                saw_cargo_json = true;
                if obj.get("success").and_then(JsonValue::as_bool) == Some(false) {
                    build_failed = true;
                }
            }
            "compiler-message" => {
                saw_cargo_json = true;
                let Some(msg) = obj.get("message").and_then(JsonValue::as_object) else {
                    continue;
                };
                let level = msg.get("level").and_then(JsonValue::as_str).unwrap_or("");
                if level != "error" && !level.starts_with("error:") {
                    continue;
                }
                let (hints, rendered, summary_text) = extract_compiler_message(msg);
                let is_summary_only = hints.primary_file.is_none()
                    && hints.error_code.is_none()
                    && (summary_text.starts_with("aborting due to")
                        || summary_text.starts_with("could not compile"));
                for rline in rendered.lines() {
                    let (clean, _) = clean_line(rline);
                    rendered_lines.push(clean);
                }
                if !is_summary_only && primary_error.is_none() {
                    primary_error = Some((hints, idx + 1, summary_text));
                } else if fallback_error.is_none() {
                    fallback_error = Some((hints, idx + 1, summary_text));
                }
            }
            _ => {}
        }
    }

    if !saw_cargo_json {
        return None;
    }
    if let Some((failure, anchor_line, anchor_text)) = primary_error.or(fallback_error) {
        return Some(CargoJsonOutcome::Error {
            failure,
            rendered_lines,
            anchor_line,
            anchor_text,
        });
    }
    if !build_failed && plain_non_empty == 0 {
        return Some(CargoJsonOutcome::Clean);
    }
    None
}

fn extract_compiler_message(msg: &HashMap<String, JsonValue>) -> (FailureHints, String, String) {
    let error_code = msg
        .get("code")
        .and_then(JsonValue::as_object)
        .and_then(|c| c.get("code"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let spans = msg.get("spans").and_then(JsonValue::as_array);
    let primary_span = spans.and_then(|arr| {
        arr.iter()
            .filter_map(JsonValue::as_object)
            .find(|s| s.get("is_primary").and_then(JsonValue::as_bool) == Some(true))
            .or_else(|| arr.iter().filter_map(JsonValue::as_object).next())
    });
    let primary_file = primary_span
        .and_then(|s| s.get("file_name"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| s.replace('\\', "/"));
    let line_number = primary_span
        .and_then(|s| s.get("line_start"))
        .and_then(JsonValue::as_u64);

    let rendered = msg
        .get("rendered")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_owned();
    let failing_test = extract_fn_name_from_snippet(&rendered);
    let message_text = msg
        .get("message")
        .and_then(JsonValue::as_str)
        .unwrap_or("compiler error");
    let summary_text = match &error_code {
        Some(code) => format!("error[{code}]: {message_text}"),
        None => format!("error: {message_text}"),
    };
    (
        FailureHints {
            error_code,
            primary_file,
            line_number,
            failing_test,
        },
        rendered,
        summary_text,
    )
}

pub(crate) fn extract_fn_name_from_snippet(snippet: &str) -> Option<String> {
    for line in snippet.lines() {
        let code_part = line.split_once('|').map_or(line, |(_, rhs)| rhs).trim();
        if let Some(rest) = code_part
            .strip_prefix("fn ")
            .or_else(|| code_part.strip_prefix("async fn "))
            .or_else(|| code_part.strip_prefix("pub fn "))
            .or_else(|| code_part.strip_prefix("pub(crate) fn "))
        {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() && name != "main" {
                return Some(name);
            }
        }
    }
    None
}

// --- Minimal zero-dependency RFC-8259 JSON parser ---

#[derive(Debug)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(Option<u64>),
    Str(String),
    Array(Vec<JsonValue>),
    Object(HashMap<String, JsonValue>),
}

impl JsonValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => *n,
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&HashMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(input: &str) -> Option<JsonValue> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    (parser.pos == parser.bytes.len()).then_some(value)
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Option<JsonValue> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        let byte = *self.bytes.get(self.pos)?;
        match byte {
            b'"' => self.parse_string().map(JsonValue::Str),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' => self.consume(b"true").then_some(JsonValue::Bool(true)),
            b'f' => self.consume(b"false").then_some(JsonValue::Bool(false)),
            b'n' => self.consume(b"null").then_some(JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn consume(&mut self, literal: &[u8]) -> bool {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            true
        } else {
            false
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonValue> {
        self.pos += 1;
        let mut map = HashMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return None;
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Some(JsonValue::Object(map));
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonValue> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Some(JsonValue::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        self.pos += 1;
        let mut out = String::new();
        while let Some(&byte) = self.bytes.get(self.pos) {
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                }
                0x00..=0x1F => return None,
                _ => {
                    let start = self.pos;
                    while let Some(&b) = self.bytes.get(self.pos) {
                        if b == b'"' || b == b'\\' || b < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
                    out.push_str(slice);
                }
            }
        }
        None
    }

    fn parse_escape(&mut self, out: &mut String) -> Option<()> {
        let esc = *self.bytes.get(self.pos)?;
        self.pos += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{08}'),
            b'f' => out.push('\u{0c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = self.parse_hex4()?;
                let ch = if (0xD800..=0xDBFF).contains(&code) {
                    if !self.consume(b"\\u") {
                        return None;
                    }
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return None;
                    }
                    let combined =
                        0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                    char::from_u32(combined)?
                } else {
                    char::from_u32(code as u32)?
                };
                out.push(ch);
            }
            _ => return None,
        }
        Some(())
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let hex = self.bytes.get(self.pos..self.pos + 4)?;
        let text = std::str::from_utf8(hex).ok()?;
        let val = u16::from_str_radix(text, 16).ok()?;
        self.pos += 4;
        Some(val)
    }

    fn parse_number(&mut self) -> Option<JsonValue> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return None;
        }
        let mut is_int = self.bytes[start] != b'-';
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_int = false;
            self.pos += 1;
            let frac = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == frac {
                return None;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_int = false;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == exp {
                return None;
            }
        }
        let parsed = if is_int {
            std::str::from_utf8(&self.bytes[start..self.pos])
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
        } else {
            None
        };
        Some(JsonValue::Number(parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_parser_handles_surrogate_pairs_and_rejects_deep_nesting() {
        let parsed = parse_json(r#"{"emoji":"\uD83D\uDE80","n":42}"#).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj.get("emoji").and_then(JsonValue::as_str), Some("🚀"));
        assert_eq!(obj.get("n").and_then(JsonValue::as_u64), Some(42));

        let deep = format!("{}1{}", "[".repeat(100), "]".repeat(100));
        assert!(parse_json(&deep).is_none());
    }
}
