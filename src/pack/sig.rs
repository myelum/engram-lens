//! Lexical signature collapsing, indentation-preserving target rendering, and UTF-8 clipping.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SigStyle {
    Rust,
    Js,
    Python,
}

pub(crate) fn format_full_block(
    display_path: &str,
    start_line: usize,
    end_line: usize,
    text: &str,
) -> String {
    format!("// {display_path}:{start_line}-{end_line}\n{text}")
}

/// Emit a targeted item preserving relative inner indentation and col-0 multiline literals.
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_indented_full_block(
    src: &str,
    start_byte: usize,
    end_byte: usize,
    display_path: &str,
    start_line: usize,
    end_line: usize,
    indent: &str,
    comment_prefix: &str,
) -> String {
    let body = byte_slice(src, start_byte, end_byte);
    if indent.is_empty() {
        return format_full_block(display_path, start_line, end_line, body);
    }
    let line_start = byte_slice(src, 0, start_byte)
        .rfind('\n')
        .map_or(0, |nl| nl + 1);
    let base_prefix = byte_slice(src, line_start, start_byte);
    let base_indent = if base_prefix.bytes().all(|b| b == b' ' || b == b'\t') {
        base_prefix
    } else {
        ""
    };
    let mut out = format!("{indent}{comment_prefix} {display_path}:{start_line}-{end_line}\n");
    for (idx, line) in body.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if idx == 0 {
            if !line.is_empty() {
                out.push_str(indent);
                out.push_str(line);
            }
        } else if line.trim().is_empty() {
            // Keep blank lines clean without trailing whitespace.
        } else if let Some(rest) = line.strip_prefix(base_indent) {
            out.push_str(indent);
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
    }
    out
}

pub(crate) fn byte_slice(src: &str, start: usize, end: usize) -> &str {
    let s = start.min(src.len());
    let e = end.min(src.len());
    if s <= e && src.is_char_boundary(s) && src.is_char_boundary(e) {
        &src[s..e]
    } else {
        ""
    }
}

/// Collapse multi-line signature whitespace to one line, stripping line comments and preserving literals.
pub(crate) fn collapse_signature_for(raw: &str, style: SigStyle) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut pending_space = false;
    let mut paren_commas: Vec<usize> = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            i += 1;
            continue;
        }
        if (style != SigStyle::Python && b == b'/' && bytes.get(i + 1) == Some(&b'/'))
            || (style == SigStyle::Python && b == b'#')
        {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if style != SigStyle::Python && b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_block_comment(bytes, i, style == SigStyle::Rust);
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if style == SigStyle::Rust
            && let Some(end) = rust_raw_string_end(bytes, i)
        {
            flush_sig_space(&mut out, &mut pending_space, b);
            out.push_str(&raw[i..end]);
            i = end;
            continue;
        }
        if let Some(end) = quoted_literal_end(bytes, i, style) {
            flush_sig_space(&mut out, &mut pending_space, b);
            out.push_str(&raw[i..end]);
            i = end;
            continue;
        }
        if b == b')' {
            let commas = paren_commas.pop().unwrap_or(0);
            if pending_space && out.ends_with(',') && commas >= 2 {
                out.pop();
            }
            pending_space = false;
            out.push(')');
            i += 1;
            continue;
        }
        if matches!(b, b',' | b';' | b':') && out.ends_with(' ') {
            out.pop();
        }
        flush_sig_space(&mut out, &mut pending_space, b);
        if b == b'(' {
            paren_commas.push(0);
        } else if b == b','
            && let Some(top) = paren_commas.last_mut()
        {
            *top += 1;
        }
        let ch = raw[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out.trim().to_owned()
}

fn flush_sig_space(out: &mut String, pending_space: &mut bool, next: u8) {
    if *pending_space {
        if !out.ends_with('(') && !out.ends_with('[') && !matches!(next, b',' | b';') {
            out.push(' ');
        }
        *pending_space = false;
    }
}

fn skip_block_comment(bytes: &[u8], start: usize, nested: bool) -> usize {
    let mut i = start + 2;
    let mut depth = 1usize;
    while i + 1 < bytes.len() && depth > 0 {
        if nested && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    if depth > 0 { bytes.len() } else { i }
}

fn rust_raw_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes[start] != b'r' {
        return None;
    }
    let prev_ok = start == 0
        || !is_ident_byte(bytes[start - 1])
        || (matches!(bytes[start - 1], b'b' | b'c')
            && (start < 2 || !is_ident_byte(bytes[start - 2])));
    if !prev_ok {
        return None;
    }
    let mut j = start + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    let hashes = j - (start + 1);
    let mut k = j + 1;
    while k < bytes.len() {
        if bytes[k] == b'"'
            && k + 1 + hashes <= bytes.len()
            && bytes[k + 1..k + 1 + hashes].iter().all(|&b| b == b'#')
        {
            return Some(k + 1 + hashes);
        }
        k += 1;
    }
    Some(bytes.len())
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn quoted_literal_end(bytes: &[u8], start: usize, style: SigStyle) -> Option<usize> {
    let q = bytes[start];
    if style == SigStyle::Python
        && matches!(q, b'"' | b'\'')
        && bytes.get(start..start + 3) == Some(&[q, q, q])
    {
        let mut i = start + 3;
        let mut escaped = false;
        while i < bytes.len() {
            if escaped {
                escaped = false;
                i += 1;
            } else if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
            } else if bytes.get(i..i + 3) == Some(&[q, q, q]) {
                return Some(i + 3);
            } else {
                i += 1;
            }
        }
        return Some(bytes.len());
    }
    if style == SigStyle::Rust && q == b'\'' {
        return rust_char_literal_end(bytes, start);
    }
    if q == b'"' || (style != SigStyle::Rust && q == b'\'') || (style == SigStyle::Js && q == b'`')
    {
        let mut i = start + 1;
        let mut escaped = false;
        while i < bytes.len() {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == q {
                return Some(i + 1);
            }
            i += 1;
        }
        return Some(bytes.len());
    }
    None
}

pub(crate) fn rust_char_literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    let next = *bytes.get(start + 1)?;
    if next == b'\\' {
        let mut j = start + 2;
        while j < bytes.len() && j <= start + 12 {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        return None;
    }
    let tail = std::str::from_utf8(&bytes[start + 1..]).ok()?;
    let ch = tail.chars().next()?;
    let close = start + 1 + ch.len_utf8();
    (bytes.get(close) == Some(&b'\'')).then_some(close + 1)
}

/// Clip `text` safely on a UTF-8 char boundary to at most `max_bytes`.
pub(crate) fn clip_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapse_signature_preserves_strings_comments_raw_strings_and_one_tuples() {
        let raw = "pub unsafe extern \"C\" fn abi_transfer(\n    ptr: *const u8, // ptr comment\n    len: usize,\n) -> (\n    i32,\n)\n";
        assert_eq!(
            collapse_signature_for(raw, SigStyle::Rust),
            "pub unsafe extern \"C\" fn abi_transfer(ptr: *const u8, len: usize) -> (i32,)"
        );
        assert_eq!(
            collapse_signature_for("#[doc = r#\"a \" // b\"#]", SigStyle::Rust),
            "#[doc = r#\"a \" // b\"#]"
        );
        assert_eq!(
            collapse_signature_for(
                "def f(\n    x: str = '\"#\"', # comment\n    y: tuple = (\n        1,\n    ),\n):",
                SigStyle::Python
            ),
            "def f(x: str = '\"#\"', y: tuple = (1,)):"
        );
        assert_eq!(
            collapse_signature_for(
                "function f(\n  s = '\"//\"', // comment\n  t = 'it\\'s',\n)",
                SigStyle::Js
            ),
            "function f(s = '\"//\"', t = 'it\\'s')"
        );
        assert_eq!(clip_utf8("ab🚀cd", 4), "ab");
    }
}
