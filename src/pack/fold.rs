//! Deterministic tree-sitter AST folding dispatcher and shared text helpers.

pub(crate) use super::trivia::{Trivia, extract_body_safety_comments};
use super::{fold_js, fold_py, fold_rust};
use std::{collections::BTreeSet, fmt::Write as _, io, path::Path, time::Instant};
use tree_sitter::{Language, Node, Parser};

const MAX_FALLBACK_LINES: usize = 24;
const MAX_FALLBACK_LINE_BYTES: usize = 160;
const MAX_AST_DEPTH: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lang {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Jsx,
    Python,
    Unsupported,
}

impl Lang {
    pub(crate) fn from_path(path: &Path) -> Self {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return Self::Unsupported;
        };
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Self::Rust,
            "ts" | "mts" | "cts" => Self::TypeScript,
            "tsx" => Self::Tsx,
            "js" | "mjs" | "cjs" => Self::JavaScript,
            "jsx" => Self::Jsx,
            "py" | "pyi" => Self::Python,
            _ => Self::Unsupported,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Jsx => "jsx",
            Self::Python => "python",
            Self::Unsupported => "text",
        }
    }

    fn ts_language(self) -> Option<Language> {
        match self {
            Self::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
            Self::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
            Self::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
            Self::JavaScript | Self::Jsx => Some(tree_sitter_javascript::LANGUAGE.into()),
            Self::Python => Some(tree_sitter_python::LANGUAGE.into()),
            Self::Unsupported => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FileMode<'a> {
    FullFile,
    TargetSymbols(&'a BTreeSet<String>),
    FoldAll,
}

#[derive(Clone, Copy)]
pub(crate) struct FoldCtx<'a> {
    pub src: &'a str,
    pub display_path: &'a str,
    pub mode: FileMode<'a>,
    pub deadline: Instant,
}

pub(crate) struct FoldedFile {
    pub language: Lang,
    pub blocks: Vec<String>,
    pub found_symbols: BTreeSet<String>,
}

/// Parse and emit either the full file, targeted full symbols + folded siblings, or all folded items.
pub(crate) fn pack_file(
    display_path: &str,
    path: &Path,
    source: &str,
    mode: FileMode<'_>,
    deadline: Instant,
) -> io::Result<FoldedFile> {
    check_deadline(deadline)?;
    let language = Lang::from_path(path);
    if matches!(mode, FileMode::FullFile) {
        let total_lines = source.lines().count().max(1);
        let block = format_full_block(display_path, 1, total_lines, source.trim_end_matches('\n'));
        return Ok(FoldedFile {
            language,
            blocks: vec![block],
            found_symbols: BTreeSet::new(),
        });
    }
    let Some(ts_lang) = language.ts_language() else {
        if let FileMode::TargetSymbols(syms) = mode
            && !syms.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{display_path}: unsupported language for symbol target extraction"),
            ));
        }
        return Ok(fallback_fold(display_path, source));
    };

    let mut parser = Parser::new();
    parser
        .set_language(&ts_lang)
        .map_err(|e| io::Error::other(format!("tree-sitter language error: {e}")))?;
    let tree = parser.parse(source, None).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{display_path}: failed to parse source"),
        )
    })?;
    check_deadline(deadline)?;

    let ctx = FoldCtx {
        src: source,
        display_path,
        mode,
        deadline,
    };
    let mut blocks = Vec::new();
    let mut found_symbols = BTreeSet::new();
    match language {
        Lang::Rust => fold_rust::fold_tree(tree.root_node(), ctx, &mut blocks, &mut found_symbols)?,
        Lang::TypeScript | Lang::Tsx | Lang::JavaScript | Lang::Jsx => {
            fold_js::fold_tree(tree.root_node(), ctx, &mut blocks, &mut found_symbols)?
        }
        Lang::Python => fold_py::fold_tree(tree.root_node(), ctx, &mut blocks, &mut found_symbols)?,
        Lang::Unsupported => unreachable!(),
    }

    if blocks.is_empty() && !source.trim().is_empty() {
        return Ok(fallback_fold(display_path, source));
    }
    Ok(FoldedFile {
        language,
        blocks,
        found_symbols,
    })
}

pub(crate) fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "pack timed out"));
    }
    Ok(())
}

pub(crate) fn within_depth(depth: usize) -> bool {
    depth <= MAX_AST_DEPTH
}

pub(crate) fn node_slice<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    byte_slice(src, node.start_byte(), node.end_byte())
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

pub(crate) fn line_count(node: Node<'_>) -> usize {
    node.end_position()
        .row
        .saturating_sub(node.start_position().row)
        + 1
}

pub(crate) fn has_blank_line_between(src: &str, prev_end: usize, next_start: usize) -> bool {
    byte_slice(src, prev_end, next_start)
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        >= 2
}

pub(crate) fn format_full_block(
    display_path: &str,
    start_line: usize,
    end_line: usize,
    text: &str,
) -> String {
    format!("// {display_path}:{start_line}-{end_line}\n{text}")
}

/// Match requested target symbols by bare name or `Parent::name`, recording matched keys.
pub(crate) fn match_target_symbol(
    mode: FileMode<'_>,
    name: &str,
    enclosing: Option<&str>,
    found: &mut BTreeSet<String>,
) -> bool {
    let FileMode::TargetSymbols(wanted) = mode else {
        return false;
    };
    let mut matched = false;
    if let Some(parent) = enclosing {
        let qualified = format!("{parent}::{name}");
        if wanted.contains(&qualified) {
            found.insert(qualified);
            matched = true;
        }
    }
    if wanted.contains(name) {
        found.insert(name.to_owned());
        matched = true;
    }
    matched
}

/// Collapse multi-line signature whitespace into a clean single line while preserving quoted strings.
pub(crate) fn collapse_signature(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut pending_space = false;

    for ch in raw.chars() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if ch == ')' {
            if pending_space && out.ends_with(',') {
                out.pop();
            }
            pending_space = false;
            out.push(ch);
            continue;
        }
        if matches!(ch, ',' | ';' | ':') && out.ends_with(' ') {
            out.pop();
        }
        if pending_space {
            if !out.ends_with('(') && !out.ends_with('[') && !matches!(ch, ',' | ';') {
                out.push(' ');
            }
            pending_space = false;
        }
        if ch == '"' {
            in_string = true;
        }
        out.push(ch);
    }
    out.trim().to_owned()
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

fn fallback_fold(display_path: &str, source: &str) -> FoldedFile {
    let all_lines: Vec<&str> = source.lines().collect();
    let total = all_lines.len();
    let kept: Vec<&str> = all_lines
        .iter()
        .take(MAX_FALLBACK_LINES)
        .map(|line| clip_utf8(line, MAX_FALLBACK_LINE_BYTES))
        .collect();
    let shown = kept.len();
    let mut block = format!("// {display_path}:1-{shown}\n{}", kept.join("\n"));
    if total > shown {
        let _ = write!(block, "\n// /* ... {} more lines */", total - shown);
    }
    FoldedFile {
        language: Lang::Unsupported,
        blocks: vec![block],
        found_symbols: BTreeSet::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapse_signature_preserves_strings_tuples_and_cleans_parens() {
        let raw = "pub unsafe extern \"C\" fn abi_transfer(\n    ptr: *const u8,\n    len: usize,\n) -> (i32,)\n";
        assert_eq!(
            collapse_signature(raw),
            "pub unsafe extern \"C\" fn abi_transfer(ptr: *const u8, len: usize) -> (i32,)"
        );
        assert_eq!(clip_utf8("ab🚀cd", 4), "ab");
    }
}
