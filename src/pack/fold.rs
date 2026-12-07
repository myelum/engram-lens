//! Deterministic tree-sitter AST folding dispatcher and shared tree helpers.

pub(crate) use super::sig::{
    SigStyle, byte_slice, clip_utf8, collapse_signature_for, format_full_block,
    format_indented_full_block,
};
pub(crate) use super::trivia::{Trivia, extract_body_safety_comments};
use super::{fold_js, fold_py, fold_rust};
use std::{
    collections::BTreeSet, fmt::Write as _, io, ops::ControlFlow, path::Path, time::Instant,
};
use tree_sitter::{Language, Node, ParseOptions, ParseState, Parser, Point, Tree};

const MAX_FALLBACK_LINES: usize = 24;
const MAX_FALLBACK_LINE_BYTES: usize = 160;
const MAX_AST_DEPTH: usize = 128;

#[derive(Clone, Debug)]
pub(crate) struct PackedBlock {
    pub text: String,
    pub is_target: bool,
}

impl PackedBlock {
    pub(crate) fn target(text: String) -> Self {
        Self {
            text,
            is_target: true,
        }
    }

    pub(crate) fn folded(text: String) -> Self {
        Self {
            text,
            is_target: false,
        }
    }
}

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
    pub blocks: Vec<PackedBlock>,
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
        let block = if source.is_empty() {
            format!("// {display_path} (empty)")
        } else {
            let total_lines = source.lines().count().max(1);
            format_full_block(display_path, 1, total_lines, source.trim_end_matches('\n'))
        };
        return Ok(FoldedFile {
            language,
            blocks: vec![PackedBlock::target(block)],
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
        return Ok(fallback_fold(display_path, language, source));
    };

    let tree = parse_with_deadline(display_path, source, &ts_lang, deadline)?;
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
        return Ok(fallback_fold(display_path, language, source));
    }
    Ok(FoldedFile {
        language,
        blocks,
        found_symbols,
    })
}

fn parse_with_deadline(
    display_path: &str,
    source: &str,
    ts_lang: &Language,
    deadline: Instant,
) -> io::Result<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(ts_lang)
        .map_err(|e| io::Error::other(format!("tree-sitter language error: {e}")))?;
    let src_bytes = source.as_bytes();
    let mut timed_out = false;
    let mut progress = |_state: &ParseState| {
        if Instant::now() >= deadline {
            timed_out = true;
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let opts = ParseOptions::new().progress_callback(&mut progress);
    let mut read_cb = |byte: usize, _pos: Point| src_bytes.get(byte..).unwrap_or(&[]);
    let tree = parser.parse_with_options(&mut read_cb, None, Some(opts));
    if timed_out {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "pack timed out"));
    }
    tree.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{display_path}: failed to parse source"),
        )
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

pub(crate) fn join_enclosing(parent: Option<&str>, child: Option<&str>) -> Option<String> {
    match (parent, child) {
        (Some(p), Some(c)) if !p.is_empty() && !c.is_empty() => Some(format!("{p}::{c}")),
        (_, Some(c)) if !c.is_empty() => Some(c.to_owned()),
        (Some(p), _) if !p.is_empty() => Some(p.to_owned()),
        _ => None,
    }
}

/// Match requested target symbols by bare name or qualified `Parent::name`, recording matched keys.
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
        if let Some(short_parent) = parent.rsplit("::").next()
            && short_parent != parent
        {
            let short_qual = format!("{short_parent}::{name}");
            if wanted.contains(&short_qual) {
                found.insert(short_qual);
                matched = true;
            }
        }
    }
    if wanted.contains(name) {
        found.insert(name.to_owned());
        matched = true;
    }
    matched
}

fn fallback_fold(display_path: &str, language: Lang, source: &str) -> FoldedFile {
    let all_lines: Vec<&str> = source.lines().collect();
    let total = all_lines.len();
    if total == 0 {
        return FoldedFile {
            language,
            blocks: Vec::new(),
            found_symbols: BTreeSet::new(),
        };
    }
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
        language,
        blocks: vec![PackedBlock::folded(block)],
        found_symbols: BTreeSet::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn parse_with_deadline_cancels_via_progress_callback() {
        let mut big = String::new();
        for i in 0..300 {
            let _ = writeln!(big, "pub fn f_{i}(x: i32) -> i32 {{ x + {i} }}");
        }
        let lang: Language = tree_sitter_rust::LANGUAGE.into();
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let err = parse_with_deadline("big.rs", &big, &lang, expired).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
