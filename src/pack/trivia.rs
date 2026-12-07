//! Shared leading trivia (doc comments, SAFETY comments, attributes/decorators) for AST folding.

use super::fold::{collapse_signature, has_blank_line_between, node_slice};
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
            && self.tags.is_empty()
        {
            self.reset();
        }
    }

    pub(crate) fn push_comment(&mut self, node: Node<'_>, src: &str, accept_triple_slash: bool) {
        self.detach_if_blank(node, src);
        let text = node_slice(node, src).trim();
        if text.starts_with("//!") || text.starts_with("/*!") {
            self.reset();
            return;
        }
        if is_safety_comment(text) {
            self.record_start(node);
            for line in text.lines() {
                let t = line.trim();
                if is_safety_comment(t) {
                    self.safety_lines.push(t.to_owned());
                }
            }
        } else if (accept_triple_slash && text.starts_with("///")) || text.starts_with("/**") {
            self.record_start(node);
            if self.doc_first.is_none() {
                self.doc_first = first_doc_line(text);
            }
        }
        self.last_end_byte = Some(node.end_byte());
    }

    pub(crate) fn push_tag(&mut self, node: Node<'_>, src: &str, check_cfg_test: bool) {
        self.detach_if_blank(node, src);
        self.record_start(node);
        let tag = collapse_signature(node_slice(node, src));
        if check_cfg_test && tag.contains("cfg(test)") {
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

/// Case-insensitive ASCII check for `SAFETY:` markers in comments.
pub(crate) fn is_safety_comment(text: &str) -> bool {
    const NEEDLE: &[u8] = b"safety:";
    text.as_bytes()
        .windows(NEEDLE.len())
        .any(|w| w.eq_ignore_ascii_case(NEEDLE))
}

/// Extract any `SAFETY:` comment lines embedded inside a folded function body.
pub(crate) fn extract_body_safety_comments(body: &str) -> Vec<String> {
    body.lines()
        .map(str::trim)
        .filter(|line| {
            (line.starts_with("//")
                || line.starts_with("/*")
                || line.starts_with('*')
                || line.starts_with('#'))
                && is_safety_comment(line)
        })
        .map(ToOwned::to_owned)
        .collect()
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
    fn safety_and_doc_helpers_work_on_utf8() {
        assert!(is_safety_comment("// SAFETY: valid pointer 🚀"));
        assert!(is_safety_comment("# safety: GIL held"));
        assert!(!is_safety_comment("// regular comment"));
        assert_eq!(
            first_doc_line("/**\n * Fetches user profile.\n * Extra.\n */").as_deref(),
            Some("/** Fetches user profile. */")
        );
    }
}
