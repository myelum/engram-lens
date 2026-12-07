//! Deterministic tree-sitter AST folding for TypeScript/TSX and JavaScript/JSX files.

use super::fold::{
    FoldCtx, PackedBlock, SigStyle, Trivia, byte_slice, check_deadline, collapse_signature_for,
    extract_body_safety_comments, format_indented_full_block, join_enclosing, line_count,
    match_target_symbol, node_slice, within_depth,
};
use std::{collections::BTreeSet, fmt::Write as _, io};
use tree_sitter::Node;

fn collapse(raw: &str) -> String {
    collapse_signature_for(raw, SigStyle::Js)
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
        match node.kind() {
            "comment" => {
                trivia.push_comment(node, ctx.src, false);
                continue;
            }
            "decorator" => {
                trivia.push_tag(node, ctx.src, SigStyle::Js);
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

fn unwrap_modifiers<'a>(node: Node<'a>, src: &str) -> Option<(Node<'a>, Node<'a>, String)> {
    let mut decl = node;
    for _ in 0..2 {
        match decl.kind() {
            "export_statement" => {
                decl = decl.child_by_field_name("declaration").or_else(|| {
                    (0..decl.child_count())
                        .filter_map(|i| decl.child(i))
                        .find(|c| c.is_named() && c.kind() != "decorator")
                })?;
            }
            "ambient_declaration" => {
                let inner = (0..decl.child_count())
                    .filter_map(|i| decl.child(i))
                    .find(|c| {
                        c.is_named()
                            && !matches!(c.kind(), "comment" | "decorator" | "property_identifier")
                    })?;
                if inner.kind() == "statement_block" {
                    break;
                }
                decl = inner;
            }
            _ => break,
        }
    }
    let prefix = if decl.id() == node.id() {
        String::new()
    } else {
        collapse(byte_slice(src, node.start_byte(), decl.start_byte()))
    };
    Some((node, decl, prefix))
}

fn render_item(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    enclosing: Option<&str>,
    indent: &str,
    depth: usize,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let Some((span_node, decl_node, prefix)) = unwrap_modifiers(node, ctx.src) else {
        return Ok(None);
    };

    let names = item_names(decl_node, ctx.src);
    let mut matched_any = false;
    for sym in &names {
        if match_target_symbol(ctx.mode, sym, enclosing, found) {
            matched_any = true;
        }
    }
    if matched_any {
        return Ok(Some(PackedBlock::target(emit_full(
            span_node, trivia, ctx, indent,
        ))));
    }
    let primary_name = names.first().map(String::as_str);

    match decl_node.kind() {
        "function_declaration" | "generator_function_declaration" | "method_definition" => {
            Ok(Some(PackedBlock::folded(fold_fn(
                span_node, decl_node, &prefix, trivia, ctx, indent,
            ))))
        }
        "lexical_declaration" | "variable_declaration" => {
            Ok(fold_var(span_node, decl_node, &prefix, trivia, ctx, indent)
                .map(PackedBlock::folded))
        }
        "class_declaration"
        | "abstract_class_declaration"
        | "internal_module"
        | "module"
        | "ambient_declaration" => {
            let child_enc = join_enclosing(enclosing, primary_name);
            fold_container(
                span_node,
                decl_node,
                &prefix,
                trivia,
                ctx,
                child_enc.as_deref(),
                indent,
                depth,
                found,
            )
        }
        "interface_declaration"
        | "enum_declaration"
        | "type_alias_declaration"
        | "function_signature"
        | "abstract_method_signature"
        | "method_signature"
        | "public_field_definition"
        | "field_definition" => Ok(Some(PackedBlock::folded(fold_compact(
            span_node, decl_node, trivia, ctx, indent,
        )))),
        _ => Ok(None),
    }
}

fn item_names(node: Node<'_>, src: &str) -> Vec<String> {
    if let Some(n) = node.child_by_field_name("name") {
        let text = node_slice(n, src).trim();
        if !text.is_empty() {
            return vec![text.to_owned()];
        }
    }
    if matches!(node.kind(), "lexical_declaration" | "variable_declaration") {
        let mut names = Vec::new();
        for i in 0..node.child_count() {
            if let Some(decl) = node.child(i)
                && decl.kind() == "variable_declarator"
                && let Some(n) = decl.child_by_field_name("name")
            {
                let text = node_slice(n, src).trim();
                if !text.is_empty() {
                    names.push(text.to_owned());
                }
            }
        }
        return names;
    }
    if node.kind() == "ambient_declaration" {
        for i in 0..node.child_count() {
            if let Some(ch) = node.child(i)
                && ch.kind() == "property_identifier"
            {
                let text = node_slice(ch, src).trim();
                if !text.is_empty() {
                    return vec![text.to_owned()];
                }
            }
        }
    }
    Vec::new()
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
        "//",
    )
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
        let _ = write!(out, "{indent}{}", collapse(node_slice(span_node, ctx.src)));
        return out;
    };
    let body_safety = extract_body_safety_comments(node_slice(body, ctx.src), SigStyle::Js);
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
    let sig = collapse(byte_slice(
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
    let declarators: Vec<Node<'_>> = (0..decl_node.child_count())
        .filter_map(|i| decl_node.child(i))
        .filter(|c| c.kind() == "variable_declarator")
        .collect();
    if declarators.is_empty() {
        return None;
    }
    let mut body_safety = Vec::new();
    let mut rendered = Vec::with_capacity(declarators.len());
    let mut folded_any = false;
    for declarator in &declarators {
        let (piece, was_folded) = fold_declarator(*declarator, ctx.src, &mut body_safety);
        folded_any |= was_folded;
        rendered.push(piece);
    }
    if !folded_any {
        let compact = collapse(node_slice(span_node, ctx.src));
        if compact.len() <= 140 {
            let mut out = String::new();
            trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
            let _ = write!(out, "{indent}{compact}");
            return Some(out);
        }
    }
    let kw = collapse(byte_slice(
        ctx.src,
        decl_node.start_byte(),
        declarators[0].start_byte(),
    ));
    let head = join_prefix(prefix, &kw);
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
    let suffix = if declarators.len() > 1 || !rendered[0].ends_with('}') {
        ";"
    } else {
        ""
    };
    let _ = write!(out, "{indent}{head} {}{suffix}", rendered.join(", "));
    Some(out)
}

fn fold_declarator(declarator: Node<'_>, src: &str, safety: &mut Vec<String>) -> (String, bool) {
    if let Some(val) = declarator.child_by_field_name("value")
        && matches!(
            val.kind(),
            "arrow_function" | "function_expression" | "generator_function"
        )
        && let Some(body) = val.child_by_field_name("body")
    {
        safety.extend(extract_body_safety_comments(
            node_slice(body, src),
            SigStyle::Js,
        ));
        let sig = collapse(byte_slice(src, declarator.start_byte(), body.start_byte()));
        if body.kind() == "statement_block" {
            return (
                format!("{sig} {{ /* ... {} lines */ }}", line_count(body)),
                true,
            );
        }
        let compact = collapse(node_slice(declarator, src));
        if compact.len() <= 140 && line_count(body) == 1 {
            return (compact, false);
        }
        return (format!("{sig} /* ... {} lines */", line_count(body)), true);
    }
    let compact = collapse(node_slice(declarator, src));
    if compact.len() <= 100 && line_count(declarator) == 1 {
        return (compact, false);
    }
    if let Some(val) = declarator.child_by_field_name("value") {
        let lhs = collapse(byte_slice(src, declarator.start_byte(), val.start_byte()));
        return (format!("{lhs} /* ... {} lines */", line_count(val)), true);
    }
    (compact, false)
}

#[allow(clippy::too_many_arguments)]
fn fold_container(
    span_node: Node<'_>,
    decl_node: Node<'_>,
    prefix: &str,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    container_name: Option<&str>,
    indent: &str,
    depth: usize,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let body = decl_node.child_by_field_name("body").or_else(|| {
        (0..decl_node.child_count())
            .filter_map(|i| decl_node.child(i))
            .find(|c| c.kind() == "statement_block")
    });
    let Some(body) = body else {
        let _ = write!(out, "{indent}{}", collapse(node_slice(span_node, ctx.src)));
        return Ok(Some(PackedBlock::folded(out)));
    };
    let sig = collapse(byte_slice(
        ctx.src,
        decl_node.start_byte(),
        body.start_byte(),
    ));
    let head = join_prefix(prefix, &sig);
    let child_indent = format!("{indent}  ");
    let mut inner = Vec::new();
    let before = found.len();
    walk_container(
        body,
        ctx,
        container_name,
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
        let _ = write!(out, "{indent}{head} {{}}");
    } else {
        let _ = writeln!(out, "{indent}{head} {{");
        for block in inner {
            let _ = writeln!(out, "{}", block.text);
        }
        let _ = write!(out, "{indent}}}");
    }
    Ok(Some(if has_target {
        PackedBlock::target(out)
    } else {
        PackedBlock::folded(out)
    }))
}

fn fold_compact(
    span_node: Node<'_>,
    decl_node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let compact = collapse(node_slice(span_node, ctx.src));
    if compact.len() <= 180 {
        let _ = write!(out, "{indent}{compact}");
    } else if let Some(body) = decl_node.child_by_field_name("body") {
        let head = collapse(byte_slice(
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
