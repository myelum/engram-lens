//! Deterministic tree-sitter AST folding for TypeScript/TSX and JavaScript/JSX files.

use super::fold::{
    FoldCtx, Trivia, byte_slice, check_deadline, collapse_signature, extract_body_safety_comments,
    format_full_block, line_count, match_target_symbol, node_slice, within_depth,
};
use std::{collections::BTreeSet, fmt::Write as _, io};
use tree_sitter::Node;

pub(crate) fn fold_tree(
    root: Node<'_>,
    ctx: FoldCtx<'_>,
    blocks: &mut Vec<String>,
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
    blocks: &mut Vec<String>,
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
        match node.kind() {
            "comment" => {
                trivia.push_comment(node, ctx.src, false);
                continue;
            }
            "decorator" => {
                trivia.push_tag(node, ctx.src, false);
                continue;
            }
            "import_statement" | "{" | "}" | ";" => {
                trivia.reset();
                continue;
            }
            _ => {}
        }
        trivia.detach_if_blank(node, ctx.src);
        let item_trivia = std::mem::take(&mut trivia);
        if let Some(block) = render_item(node, &item_trivia, ctx, enclosing, indent, depth, found)?
        {
            blocks.push(block);
        }
    }
    Ok(())
}

fn render_item(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    enclosing: Option<&str>,
    indent: &str,
    depth: usize,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<String>> {
    let (span_node, decl_node, prefix) = if node.kind() == "export_statement" {
        let Some(inner) = node.child_by_field_name("declaration").or_else(|| {
            (0..node.child_count())
                .filter_map(|i| node.child(i))
                .find(|c| c.is_named() && c.kind() != "decorator")
        }) else {
            return Ok(None);
        };
        let pfx = collapse_signature(byte_slice(ctx.src, node.start_byte(), inner.start_byte()));
        (node, inner, pfx)
    } else {
        (node, node, String::new())
    };

    let name = item_name(decl_node, ctx.src);
    if let Some(ref sym) = name
        && match_target_symbol(ctx.mode, sym, enclosing, found)
    {
        return Ok(Some(emit_full(span_node, trivia, ctx, indent)));
    }

    match decl_node.kind() {
        "function_declaration" | "generator_function_declaration" | "method_definition" => Ok(
            Some(fold_fn(span_node, decl_node, &prefix, trivia, ctx, indent)),
        ),
        "lexical_declaration" | "variable_declaration" => {
            Ok(fold_var(span_node, decl_node, &prefix, trivia, ctx, indent))
        }
        "class_declaration" | "abstract_class_declaration" => fold_class(
            span_node,
            decl_node,
            &prefix,
            trivia,
            ctx,
            name.as_deref(),
            indent,
            depth,
            found,
        ),
        "interface_declaration"
        | "enum_declaration"
        | "type_alias_declaration"
        | "abstract_method_signature"
        | "method_signature"
        | "public_field_definition"
        | "field_definition" => Ok(Some(fold_compact(span_node, trivia, ctx, indent))),
        _ => Ok(None),
    }
}

fn item_name(node: Node<'_>, src: &str) -> Option<String> {
    if let Some(n) = node.child_by_field_name("name") {
        let text = node_slice(n, src).trim();
        if !text.is_empty() {
            return Some(text.to_owned());
        }
    }
    if matches!(node.kind(), "lexical_declaration" | "variable_declaration") {
        for i in 0..node.child_count() {
            if let Some(decl) = node.child(i)
                && decl.kind() == "variable_declarator"
                && let Some(n) = decl.child_by_field_name("name")
            {
                let text = node_slice(n, src).trim();
                if !text.is_empty() {
                    return Some(text.to_owned());
                }
            }
        }
    }
    None
}

fn emit_full(span_node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let start_byte = trivia.start_byte.unwrap_or(span_node.start_byte());
    let start_line = trivia
        .start_line
        .unwrap_or(span_node.start_position().row + 1);
    let end_line = span_node.end_position().row + 1;
    let raw = byte_slice(ctx.src, start_byte, span_node.end_byte());
    if indent.is_empty() {
        format_full_block(ctx.display_path, start_line, end_line, raw)
    } else {
        format!(
            "{indent}// {}:{start_line}-{end_line}\n{raw}",
            ctx.display_path
        )
    }
}

fn fold_fn(
    span_node: Node<'_>,
    decl_node: Node<'_>,
    prefix: &str,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    let Some(body) = decl_node.child_by_field_name("body") else {
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
        let _ = write!(
            out,
            "{indent}{}",
            collapse_signature(node_slice(span_node, ctx.src))
        );
        return out;
    };
    let body_safety = extract_body_safety_comments(node_slice(body, ctx.src));
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
    let sig = collapse_signature(byte_slice(
        ctx.src,
        decl_node.start_byte(),
        body.start_byte(),
    ));
    let head = join_prefix(prefix, &sig);
    let _ = write!(
        out,
        "{indent}{head} {{ /* ... {} lines */ }}",
        line_count(body)
    );
    out
}

fn fold_var(
    span_node: Node<'_>,
    decl_node: Node<'_>,
    prefix: &str,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> Option<String> {
    let line = span_node.start_position().row + 1;
    for i in 0..decl_node.child_count() {
        let Some(declarator) = decl_node.child(i) else {
            continue;
        };
        if declarator.kind() != "variable_declarator" {
            continue;
        }
        if let Some(val) = declarator.child_by_field_name("value")
            && matches!(
                val.kind(),
                "arrow_function" | "function_expression" | "generator_function"
            )
            && let Some(body) = val.child_by_field_name("body")
            && body.kind() == "statement_block"
        {
            let mut out = String::new();
            let body_safety = extract_body_safety_comments(node_slice(body, ctx.src));
            trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
            let sig = collapse_signature(byte_slice(
                ctx.src,
                decl_node.start_byte(),
                body.start_byte(),
            ));
            let head = join_prefix(prefix, &sig);
            let _ = write!(
                out,
                "{indent}{head} {{ /* ... {} lines */ }}",
                line_count(body)
            );
            return Some(out);
        }
    }
    let compact = collapse_signature(node_slice(span_node, ctx.src));
    if compact.len() <= 140 {
        let mut out = String::new();
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
        let _ = write!(out, "{indent}{compact}");
        return Some(out);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn fold_class(
    span_node: Node<'_>,
    decl_node: Node<'_>,
    prefix: &str,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    class_name: Option<&str>,
    indent: &str,
    depth: usize,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<String>> {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let Some(body) = decl_node.child_by_field_name("body") else {
        let _ = write!(
            out,
            "{indent}{}",
            collapse_signature(node_slice(span_node, ctx.src))
        );
        return Ok(Some(out));
    };
    let sig = collapse_signature(byte_slice(
        ctx.src,
        decl_node.start_byte(),
        body.start_byte(),
    ));
    let head = join_prefix(prefix, &sig);
    let child_indent = format!("{indent}  ");
    let mut inner = Vec::new();
    walk_container(
        body,
        ctx,
        class_name,
        &child_indent,
        depth + 1,
        &mut inner,
        found,
    )?;
    if inner.is_empty() {
        let _ = write!(out, "{indent}{head} {{}}");
    } else {
        let _ = writeln!(out, "{indent}{head} {{");
        for block in inner {
            let _ = writeln!(out, "{block}");
        }
        let _ = write!(out, "{indent}}}");
    }
    Ok(Some(out))
}

fn fold_compact(span_node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let compact = collapse_signature(node_slice(span_node, ctx.src));
    if compact.len() <= 180 {
        let _ = write!(out, "{indent}{compact}");
    } else if let Some(body) = span_node.child_by_field_name("body") {
        let head = collapse_signature(byte_slice(
            ctx.src,
            span_node.start_byte(),
            body.start_byte(),
        ));
        let _ = write!(
            out,
            "{indent}{head} {{ /* ... {} lines */ }}",
            line_count(body)
        );
    } else {
        let _ = write!(out, "{indent}{compact}");
    }
    out
}

fn join_prefix(prefix: &str, sig: &str) -> String {
    if prefix.is_empty() {
        sig.to_owned()
    } else {
        format!("{prefix} {sig}")
    }
}
