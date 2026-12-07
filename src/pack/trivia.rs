//! Shared leading trivia (doc comments, SAFETY comments, attributes/decorators) for AST folding.

use super::fold::{has_blank_line_between, node_slice};
use super::sig::{SigStyle, collapse_signature_for, rust_char_literal_end};
use std::fmt::Write as _;
use tree_sitter::Node;

/// Leading trivia accumulator for doc comments, SAFETY comments, and attributes/decorators.
#[derive(Default)]
pub(crate) struct Trivia {
    pub start_byte: Option<usize>,
    pub start_line: Option<usize>,
    pub last_end_byte: Option<usize>,
    pub doc_first: Option<String>,
    pub safety_lines: Vec<String>,
    pub tags: Vec<String>,
    pub has_cfg_test: bool,
    in_safety_block: bool,
}

impl Trivia {
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    fn record_start(&mut self, node: Node<'_>) {
        if self.start_byte.is_none() {
            self.start_byte = Some(node.start_byte());
            self.start_line = Some(node.start_position().row + 1);
        }
    }

    pub(crate) fn detach_if_blank(&mut self, node: Node<'_>, src: &str) {
        if self
            .last_end_byte
            .is_some_and(|prev| has_blank_line_between(src, prev, node.start_byte()))
        {
            self.in_safety_block = false;
            if self.tags.is_empty() {
                self.reset();
            }
        }
    }

    pub(crate) fn push_comment(&mut self, node: Node<'_>, src: &str, accept_triple_slash: bool) {
        self.detach_if_blank(node, src);
        let text = node_slice(node, src).trim();
        if text.starts_with("//!") || text.starts_with("/*!") {
            self.reset();
            return;
        }
        let is_plain_line =
            (text.starts_with("//") && !text.starts_with("///")) || text.starts_with('#');
        if is_safety_comment(text) {
            self.record_start(node);
            for line in text.lines() {
                let t = line.trim();
                if !t.is_empty() {
                    self.safety_lines.push(t.to_owned());
                }
            }
            self.in_safety_block = is_plain_line;
        } else if self.in_safety_block && is_plain_line {
            self.safety_lines.push(text.to_owned());
        } else {
            self.in_safety_block = false;
            if (accept_triple_slash && text.starts_with("///")) || text.starts_with("/**") {
                self.record_start(node);
                if self.doc_first.is_none() {
                    self.doc_first = first_doc_line(text);
                }
            }
        }
        self.last_end_byte = Some(node.end_byte());
    }

    pub(crate) fn push_tag(&mut self, node: Node<'_>, src: &str, style: SigStyle) {
        self.detach_if_blank(node, src);
        self.in_safety_block = false;
        self.record_start(node);
        let tag = collapse_signature_for(node_slice(node, src), style);
        if style == SigStyle::Rust && is_cfg_test_attr(&tag) {
            self.has_cfg_test = true;
        }
        self.tags.push(tag);
        self.last_end_byte = Some(node.end_byte());
    }

    pub(crate) fn write_header(
        &self,
        buf: &mut String,
        display_path: &str,
        item_line: usize,
        indent: &str,
        body_safety: &[String],
        comment_prefix: &str,
    ) {
        let _ = writeln!(buf, "{indent}{comment_prefix} {display_path}:{item_line}");
        if let Some(doc) = &self.doc_first {
            let _ = writeln!(buf, "{indent}{doc}");
        }
        for s in &self.safety_lines {
            let _ = writeln!(buf, "{indent}{s}");
        }
        for s in body_safety {
            if !self.safety_lines.iter().any(|existing| existing == s) {
                let _ = writeln!(buf, "{indent}{s}");
            }
        }
        for tag in &self.tags {
            let _ = writeln!(buf, "{indent}{tag}");
        }
    }
}

/// Returns true iff a Rust attribute restricts compilation to `cfg(test)` (including `cfg(all(test, ...))`).
pub(crate) fn is_cfg_test_attr(tag: &str) -> bool {
    let Some(rest) = tag.trim().strip_prefix('#') else {
        return false;
    };
    let Some(inner) = rest
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    let Some(after_cfg) = inner.trim().strip_prefix("cfg") else {
        return false;
    };
    let after_cfg = after_cfg.trim();
    let Some(args) = after_cfg
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
    else {
        return false;
    };
    cfg_expr_requires_test(args)
}

fn cfg_expr_requires_test(expr: &str) -> bool {
    let t = expr.trim();
    if t == "test" {
        return true;
    }
    let Some(after_all) = t.strip_prefix("all") else {
        return false;
    };
    let Some(inner) = after_all
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
    else {
        return false;
    };
    split_top_level_commas(inner)
        .into_iter()
        .any(cfg_expr_requires_test)
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

/// Case-insensitive ASCII check for `SAFETY:` markers in comments.
pub(crate) fn is_safety_comment(text: &str) -> bool {
    const NEEDLE: &[u8] = b"safety:";
    text.as_bytes()
        .windows(NEEDLE.len())
        .any(|w| w.eq_ignore_ascii_case(NEEDLE))
}

/// Extract standalone, multiline, and trailing `SAFETY:` comments inside a folded body.
pub(crate) fn extract_body_safety_comments(body: &str, style: SigStyle) -> Vec<String> {
    let hash_comments = style == SigStyle::Python;
    let mut out = Vec::new();
    let mut in_line_safety = false;
    let mut in_block_safety = false;

    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if in_block_safety {
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
            if trimmed.contains("*/") {
                in_block_safety = false;
            }
            continue;
        }
        let Some(pos) = find_comment_start(trimmed, hash_comments, style == SigStyle::Rust) else {
            in_line_safety = false;
            continue;
        };
        let comment = trimmed[pos..].trim();
        let is_standalone = pos == 0;
        if comment.starts_with("/*") && !hash_comments {
            in_line_safety = false;
            if is_safety_comment(comment) {
                out.push(comment.to_owned());
                if !comment.contains("*/") {
                    in_block_safety = true;
                }
            }
            continue;
        }
        let is_plain_line = (comment.starts_with("//") && !comment.starts_with("///"))
            || (hash_comments && comment.starts_with('#'));
        if is_safety_comment(comment) {
            out.push(comment.to_owned());
            in_line_safety = is_standalone && is_plain_line;
        } else if in_line_safety && is_standalone && is_plain_line {
            out.push(comment.to_owned());
        } else {
            in_line_safety = false;
        }
    }
    out
}

fn find_comment_start(line: &str, hash_comments: bool, is_rust: bool) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || (!is_rust && b == b'\'') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if is_rust
            && b == b'\''
            && let Some(end) = rust_char_literal_end(bytes, i)
        {
            i = end;
            continue;
        }
        if hash_comments {
            if b == b'#' {
                return Some(i);
            }
        } else if b == b'/' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'/' | b'*') {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Extract the first meaningful summary line from a `///` or `/** ... */` doc comment.
pub(crate) fn first_doc_line(comment: &str) -> Option<String> {
    let trimmed = comment.trim();
    if trimmed.starts_with("///") {
        let body = trimmed.trim_start_matches("///").trim();
        return (!body.is_empty()).then(|| format!("/// {body}"));
    }
    if trimmed.starts_with("/**") {
        for raw in trimmed.lines() {
            let line = raw
                .trim()
                .trim_start_matches("/**")
                .trim_end_matches("*/")
                .trim_start_matches('*')
                .trim();
            if !line.is_empty() {
                return Some(format!("/** {line} */"));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_doc_and_cfg_test_helpers_work() {
        assert!(is_safety_comment("// SAFETY: valid pointer 🚀"));
        assert!(is_safety_comment("# safety: GIL held"));
        assert!(!is_safety_comment("// regular comment"));
        assert_eq!(
            first_doc_line("/**\n * Fetches user profile.\n * Extra.\n */").as_deref(),
            Some("/** Fetches user profile. */")
        );
        assert!(is_cfg_test_attr("#[cfg(test)]"));
        assert!(is_cfg_test_attr("#[cfg(all(test, unix))]"));
        assert!(is_cfg_test_attr(
            "#[cfg(all(feature = \"a\", all(unix, test)))]"
        ));
        assert!(!is_cfg_test_attr("#[cfg(not(test))]"));
        assert!(!is_cfg_test_attr("#[cfg(any(test, unix))]"));
        assert!(!is_cfg_test_attr("#[cfg(test_utils)]"));

        let extracted = extract_body_safety_comments(
            "    let fake = \"// SAFETY: not a comment\";\n    // SAFETY: line 1\n    // line 2\n    *p = 1; // SAFETY: trailing\n",
            SigStyle::Rust,
        );
        assert_eq!(
            extracted,
            vec!["// SAFETY: line 1", "// line 2", "// SAFETY: trailing"]
        );
    }
}
