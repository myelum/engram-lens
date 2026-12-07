//! Deterministic tree-sitter AST folding for Rust source files.

use super::fold::{
    FoldCtx, Trivia, byte_slice, check_deadline, collapse_signature, extract_body_safety_comments,
    format_full_block, line_count, match_target_symbol, node_slice, within_depth,
};
use std::{collections::BTreeSet, fmt::Write as _, io};
use tree_sitter::Node;

const MAX_INLINE_RECORD_BYTES: usize = 160;
const MAX_INLINE_RECORD_MEMBERS: usize = 4;
const MAX_SKELETON_NAMES: usize = 8;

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
            "line_comment" | "block_comment" => {
                trivia.push_comment(node, ctx.src, true);
                continue;
            }
            "attribute_item" => {
                trivia.push_tag(node, ctx.src, true);
                continue;
            }
            "inner_attribute_item" | "use_declaration" | "extern_crate_declaration" | "{" | "}" => {
                trivia.reset();
                continue;
            }
            _ => {}
        }
        trivia.detach_if_blank(node, ctx.src);
        let item_trivia = std::mem::take(&mut trivia);
        if let Some(rendered) =
            render_item(node, &item_trivia, ctx, enclosing, indent, depth, found)?
        {
            blocks.push(rendered);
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
    let name = item_name(node, ctx.src);
    if let Some(ref sym) = name
        && match_target_symbol(ctx.mode, sym, enclosing, found)
    {
        return Ok(Some(emit_full_item(node, trivia, ctx, indent)));
    }

    match node.kind() {
        "function_item" => Ok(Some(fold_function(node, trivia, ctx, indent))),
        "function_signature_item" | "type_item" => Ok(Some(fold_simple(node, trivia, ctx, indent))),
        "struct_item" | "union_item" => Ok(Some(fold_record(
            node,
            trivia,
            ctx,
            indent,
            "field_declaration",
            "fields",
        ))),
        "enum_item" => Ok(Some(fold_record(
            node,
            trivia,
            ctx,
            indent,
            "enum_variant",
            "variants",
        ))),
        "trait_item" | "foreign_mod_item" => {
            fold_container(node, trivia, ctx, name.as_deref(), indent, depth, found)
        }
        "impl_item" => {
            let impl_type = extract_impl_type_name(node, ctx.src);
            fold_container(
                node,
                trivia,
                ctx,
                impl_type.as_deref(),
                indent,
                depth,
                found,
            )
        }
        "mod_item" => fold_mod_item(node, trivia, ctx, indent, depth, found),
        "const_item" | "static_item" => Ok(Some(fold_const(node, trivia, ctx, indent))),
        "macro_definition" => Ok(Some(fold_macro(node, trivia, ctx, indent))),
        _ => Ok(None),
    }
}

fn item_name(node: Node<'_>, src: &str) -> Option<String> {
    if node.kind() == "impl_item" {
        return extract_impl_type_name(node, src);
    }
    let text = node_slice(node.child_by_field_name("name")?, src).trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn extract_impl_type_name(node: Node<'_>, src: &str) -> Option<String> {
    let raw = node_slice(node.child_by_field_name("type")?, src).trim();
    let base = raw.split('<').next().unwrap_or(raw).trim();
    let short = base.rsplit("::").next().unwrap_or(base).trim();
    (!short.is_empty()).then(|| short.to_owned())
}

fn emit_full_item(node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let start_byte = trivia.start_byte.unwrap_or(node.start_byte());
    let start_line = trivia.start_line.unwrap_or(node.start_position().row + 1);
    let end_line = node.end_position().row + 1;
    let body = byte_slice(ctx.src, start_byte, node.end_byte());
    if indent.is_empty() {
        return format_full_block(ctx.display_path, start_line, end_line, body);
    }
    let mut out = format!("{indent}// {}:{start_line}-{end_line}\n", ctx.display_path);
    for (idx, line) in body.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if !line.trim().is_empty() {
            out.push_str(indent);
        }
        out.push_str(line.trim_start());
    }
    out
}

fn fold_function(node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    let Some(body) = node.child_by_field_name("body") else {
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
        let _ = write!(
            out,
            "{indent}{}",
            collapse_signature(node_slice(node, ctx.src))
        );
        return out;
    };
    let body_safety = extract_body_safety_comments(node_slice(body, ctx.src));
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
    let sig = collapse_signature(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
    let _ = write!(
        out,
        "{indent}{sig} {{ /* ... {} lines */ }}",
        line_count(body)
    );
    out
}

fn fold_simple(node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let _ = write!(
        out,
        "{indent}{}",
        collapse_signature(node_slice(node, ctx.src))
    );
    out
}

fn fold_const(node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let full = collapse_signature(node_slice(node, ctx.src));
    if full.len() <= 140 && line_count(node) == 1 {
        let _ = write!(out, "{indent}{full}");
        return out;
    }
    if let Some(val) = node.child_by_field_name("value") {
        let prefix = collapse_signature(byte_slice(ctx.src, node.start_byte(), val.start_byte()));
        let _ = write!(out, "{indent}{prefix} /* ... {} lines */;", line_count(val));
        return out;
    }
    let _ = write!(out, "{indent}{full}");
    out
}

fn fold_macro(node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let name = node
        .child_by_field_name("name")
        .map_or("_", |n| node_slice(n, ctx.src).trim());
    let _ = write!(
        out,
        "{indent}macro_rules! {name} {{ /* ... {} lines */ }}",
        line_count(node)
    );
    out
}

fn fold_record(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
    member_kind: &str,
    label: &str,
) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let Some(body) = node.child_by_field_name("body") else {
        let _ = write!(
            out,
            "{indent}{}",
            collapse_signature(node_slice(node, ctx.src))
        );
        return out;
    };
    let mut names = Vec::new();
    for i in 0..body.child_count() {
        if let Some(child) = body.child(i)
            && child.kind() == member_kind
            && let Some(n) = child.child_by_field_name("name")
        {
            names.push(node_slice(n, ctx.src).trim());
        }
    }
    let compact = collapse_signature(node_slice(node, ctx.src));
    if compact.len() <= MAX_INLINE_RECORD_BYTES && names.len() <= MAX_INLINE_RECORD_MEMBERS {
        let _ = write!(out, "{indent}{compact}");
        return out;
    }
    let header = collapse_signature(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
    let summary = if names.len() <= MAX_SKELETON_NAMES {
        names.join(", ")
    } else {
        format!(
            "{}, /* ... {} {label} total */",
            names[..MAX_SKELETON_NAMES].join(", "),
            names.len()
        )
    };
    let _ = write!(out, "{indent}{header} {{ {summary} }}");
    out
}

fn fold_container(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    enclosing: Option<&str>,
    indent: &str,
    depth: usize,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<String>> {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let Some(body) = node.child_by_field_name("body") else {
        let _ = write!(
            out,
            "{indent}{}",
            collapse_signature(node_slice(node, ctx.src))
        );
        return Ok(Some(out));
    };
    let header = collapse_signature(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
    let child_indent = format!("{indent}  ");
    let mut inner = Vec::new();
    walk_container(
        body,
        ctx,
        enclosing,
        &child_indent,
        depth + 1,
        &mut inner,
        found,
    )?;
    if inner.is_empty() {
        let _ = write!(out, "{indent}{header} {{}}");
    } else {
        let _ = writeln!(out, "{indent}{header} {{");
        for block in inner {
            let _ = writeln!(out, "{block}");
        }
        let _ = write!(out, "{indent}}}");
    }
    Ok(Some(out))
}

fn fold_mod_item(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
    depth: usize,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<String>> {
    let Some(body) = node.child_by_field_name("body") else {
        return Ok(Some(fold_simple(node, trivia, ctx, indent)));
    };
    if trivia.has_cfg_test {
        let before = found.len();
        let expanded = fold_container(node, trivia, ctx, None, indent, depth, found)?;
        if found.len() > before {
            return Ok(expanded);
        }
        let line = node.start_position().row + 1;
        let mut out = String::new();
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
        let header = collapse_signature(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
        let _ = write!(
            out,
            "{indent}{header} {{ /* ... {} lines */ }}",
            line_count(body)
        );
        return Ok(Some(out));
    }
    fold_container(node, trivia, ctx, None, indent, depth, found)
}
