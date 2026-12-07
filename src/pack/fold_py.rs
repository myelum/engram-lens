//! Deterministic tree-sitter AST folding for Python source files.

use super::fold::{
    FoldCtx, PackedBlock, SigStyle, Trivia, byte_slice, check_deadline, collapse_signature_for,
    extract_body_safety_comments, format_indented_full_block, join_enclosing, line_count,
    match_target_symbol, node_slice, within_depth,
};
use std::{collections::BTreeSet, fmt::Write as _, io};
use tree_sitter::Node;

fn collapse(raw: &str) -> String {
    collapse_signature_for(raw, SigStyle::Python)
}

pub(crate) fn fold_tree(
    root: Node<'_>,
    ctx: FoldCtx<'_>,
    blocks: &mut Vec<PackedBlock>,
    found: &mut BTreeSet<String>,
) -> io::Result<()> {
    walk_container(root, ctx, None, "", 0, blocks, found)
}

fn walk_container(
    container: Node<'_>,
    ctx: FoldCtx<'_>,
    enclosing: Option<&str>,
    indent: &str,
    depth: usize,
    blocks: &mut Vec<PackedBlock>,
    found: &mut BTreeSet<String>,
) -> io::Result<()> {
    if !within_depth(depth) {
        return Ok(());
    }
    let mut trivia = Trivia::default();
    for i in 0..container.child_count() {
        if i % 64 == 0 {
            check_deadline(ctx.deadline)?;
        }
        let Some(node) = container.child(i) else {
            continue;
        };
        if node.kind() == "comment" {
            trivia.push_comment(node, ctx.src, false);
            continue;
        }
        if matches!(node.kind(), "import_statement" | "import_from_statement") {
            trivia.reset();
            continue;
        }
        trivia.detach_if_blank(node, ctx.src);
        let mut item_trivia = std::mem::take(&mut trivia);
        let (span_node, def_node) = if node.kind() == "decorated_definition" {
            for j in 0..node.child_count() {
                if let Some(ch) = node.child(j)
                    && ch.kind() == "decorator"
                {
                    item_trivia.push_tag(ch, ctx.src, SigStyle::Python);
                }
            }
            let Some(def) = node.child_by_field_name("definition") else {
                continue;
            };
            (node, def)
        } else {
            (node, node)
        };

        let name = def_node
            .child_by_field_name("name")
            .map(|n| node_slice(n, ctx.src).trim().to_owned())
            .filter(|s| !s.is_empty());

        if let Some(ref sym) = name
            && match_target_symbol(ctx.mode, sym, enclosing, found)
        {
            blocks.push(PackedBlock::target(emit_full(
                span_node,
                &item_trivia,
                ctx,
                indent,
            )));
            continue;
        }

        match def_node.kind() {
            "function_definition" => {
                blocks.push(PackedBlock::folded(fold_fn(
                    span_node,
                    def_node,
                    &item_trivia,
                    ctx,
                    indent,
                )));
            }
            "class_definition" => {
                let child_enc = join_enclosing(enclosing, name.as_deref());
                blocks.push(fold_class(
                    span_node,
                    def_node,
                    &item_trivia,
                    ctx,
                    child_enc.as_deref(),
                    indent,
                    depth,
                    found,
                )?);
            }
            _ => {}
        }
    }
    Ok(())
}

fn emit_full(span_node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let start_byte = trivia.start_byte.unwrap_or(span_node.start_byte());
    let start_line = trivia
        .start_line
        .unwrap_or(span_node.start_position().row + 1);
    let end_line = span_node.end_position().row + 1;
    format_indented_full_block(
        ctx.src,
        start_byte,
        span_node.end_byte(),
        ctx.display_path,
        start_line,
        end_line,
        indent,
        "#",
    )
}

fn fold_fn(
    span_node: Node<'_>,
    def_node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    let Some(body) = def_node.child_by_field_name("body") else {
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "#");
        let _ = write!(out, "{indent}{}", collapse(node_slice(def_node, ctx.src)));
        return out;
    };
    let body_safety = extract_body_safety_comments(node_slice(body, ctx.src), SigStyle::Python);
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "#");
    let mut sig = collapse(byte_slice(
        ctx.src,
        def_node.start_byte(),
        body.start_byte(),
    ));
    if !sig.ends_with(':') {
        sig.push(':');
    }
    let _ = write!(out, "{indent}{sig} ... # {} lines", line_count(body));
    out
}

#[allow(clippy::too_many_arguments)]
fn fold_class(
    span_node: Node<'_>,
    def_node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    class_name: Option<&str>,
    indent: &str,
    depth: usize,
    found: &mut BTreeSet<String>,
) -> io::Result<PackedBlock> {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "#");
    let Some(body) = def_node.child_by_field_name("body") else {
        let _ = write!(out, "{indent}{}", collapse(node_slice(def_node, ctx.src)));
        return Ok(PackedBlock::folded(out));
    };
    let mut header = collapse(byte_slice(
        ctx.src,
        def_node.start_byte(),
        body.start_byte(),
    ));
    if !header.ends_with(':') {
        header.push(':');
    }
    let child_indent = format!("{indent}  ");
    let mut inner = Vec::new();
    let before = found.len();
    walk_container(
        body,
        ctx,
        class_name,
        &child_indent,
        depth + 1,
        &mut inner,
        found,
    )?;
    let has_target = found.len() > before || inner.iter().any(|b| b.is_target);
    if has_target {
        let (targets, siblings): (Vec<_>, Vec<_>) = inner.into_iter().partition(|b| b.is_target);
        inner = targets.into_iter().chain(siblings).collect();
    }
    if inner.is_empty() {
        let _ = write!(out, "{indent}{header} ... # {} lines", line_count(body));
    } else {
        let _ = writeln!(out, "{indent}{header}");
        for (idx, block) in inner.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(&block.text);
        }
    }
    Ok(if has_target {
        PackedBlock::target(out)
    } else {
        PackedBlock::folded(out)
    })
}
