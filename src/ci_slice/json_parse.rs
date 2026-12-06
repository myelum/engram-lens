//! Strict, depth- and node-bounded RFC-8259 JSON parser (zero external crates).

use super::ansi::has_disallowed_control;
use std::collections::HashMap;

const MAX_JSON_DEPTH: usize = 64;
const MAX_JSON_NODES: usize = 4_096;

#[derive(Debug)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Number(Option<u64>),
    Str(String),
    Array(Vec<JsonValue>),
    Object(HashMap<String, JsonValue>),
}

impl JsonValue {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => *n,
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&HashMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct ParsedJson {
    pub value: JsonValue,
    pub has_disallowed_control: bool,
}

pub(crate) fn parse_json(input: &str) -> Option<ParsedJson> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        nodes: 0,
        has_disallowed_control: false,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    (parser.pos == parser.bytes.len()).then_some(ParsedJson {
        value,
        has_disallowed_control: parser.has_disallowed_control,
    })
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    has_disallowed_control: bool,
}

impl<'a> Parser<'a> {
    fn bump_node(&mut self) -> Option<()> {
        self.nodes += 1;
        (self.nodes <= MAX_JSON_NODES).then_some(())
    }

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
        self.bump_node()?;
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
            if map.insert(key, val).is_some() {
                return None;
            }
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
                    if has_disallowed_control(&out) {
                        self.has_disallowed_control = true;
                    }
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
        if !hex.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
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
        // RFC-8259: int = zero / ( digit1-9 *DIGIT ) — forbid leading zeroes like `01`.
        match self.bytes.get(self.pos) {
            Some(&b'0') => {
                self.pos += 1;
                if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    return None;
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => return None,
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
    fn json_parser_handles_surrogates_rejects_deep_nesting_and_leading_zeros() {
        let parsed = parse_json(r#"{"emoji":"\uD83D\uDE80","n":42,"z":0,"f":0.5}"#).unwrap();
        assert!(!parsed.has_disallowed_control);
        let obj = parsed.value.as_object().unwrap();
        assert_eq!(obj.get("emoji").and_then(JsonValue::as_str), Some("🚀"));
        assert_eq!(obj.get("n").and_then(JsonValue::as_u64), Some(42));
        assert_eq!(obj.get("z").and_then(JsonValue::as_u64), Some(0));

        for invalid in [
            r#"{"n":01}"#,
            r#"{"n":-01}"#,
            r#"{"n":00}"#,
            r#"{"n":1.}"#,
            r#"{"n":1e}"#,
            r#"{"x":"\u+061"}"#,
            r#"{"x":"\u-001"}"#,
            r#"{"x":"\u00g0"}"#,
            r#"{"x":"\u 061"}"#,
            r#"{"a":1,"a":2}"#,
            r#"{"outer":{"dup":"\u0000","dup":"ok"}}"#,
        ] {
            assert!(parse_json(invalid).is_none(), "must reject {invalid}");
        }
        assert!(
            parse_json(r#"{"k":"\u0000"}"#)
                .unwrap()
                .has_disallowed_control
        );
        assert!(
            parse_json(r#"{"k\u0085":"ok"}"#)
                .unwrap()
                .has_disallowed_control
        );
        assert!(
            !parse_json(r#"{"k":"ok\t\r\n"}"#)
                .unwrap()
                .has_disallowed_control
        );
        let deep = format!("{}1{}", "[".repeat(100), "]".repeat(100));
        assert!(parse_json(&deep).is_none());
    }
}
