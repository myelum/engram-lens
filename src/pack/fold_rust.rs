//! Deterministic tree-sitter AST folding for Rust source files.

use super::fold::{
    FoldCtx, PackedBlock, SigStyle, Trivia, byte_slice, check_deadline, collapse_signature_for,
    extract_body_safety_comments, format_indented_full_block, join_enclosing, line_count,
    match_target_symbol, node_slice, within_depth,
};
use std::{collections::BTreeSet, fmt::Write as _, io};
use tree_sitter::Node;

const MAX_INLINE_RECORD_BYTES: usize = 160;
const MAX_INLINE_RECORD_MEMBERS: usize = 4;
const MAX_SKELETON_NAMES: usize = 8;

#[derive(Clone, Copy)]
struct Scope<'a> {
    enclosing: Option<&'a str>,
    alt_enclosing: Option<&'a str>,
    indent: &'a str,
    depth: usize,
}

fn collapse(raw: &str) -> String {
    collapse_signature_for(raw, SigStyle::Rust)
}

pub(crate) fn fold_tree(
    root: Node<'_>,
    ctx: FoldCtx<'_>,
    blocks: &mut Vec<PackedBlock>,
    found: &mut BTreeSet<String>,
) -> io::Result<()> {
    let scope = Scope {
        enclosing: None,
        alt_enclosing: None,
        indent: "",
        depth: 0,
    };
    walk_container(root, ctx, scope, blocks, found)
}

fn walk_container(
    container: Node<'_>,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    blocks: &mut Vec<PackedBlock>,
    found: &mut BTreeSet<String>,
) -> io::Result<()> {
    if !within_depth(scope.depth) {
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
                trivia.push_tag(node, ctx.src, SigStyle::Rust);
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
        if let Some(rendered) = render_item(node, &item_trivia, ctx, scope, found)? {
            blocks.push(rendered);
        }
    }
    Ok(())
}

fn render_item(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let name = item_name(node, ctx.src);
    if let Some(ref sym) = name {
        let m1 = match_target_symbol(ctx.mode, sym, scope.enclosing, found);
        let m2 = scope
            .alt_enclosing
            .is_some_and(|alt| match_target_symbol(ctx.mode, sym, Some(alt), found));
        if m1 || m2 {
            return Ok(Some(PackedBlock::target(emit_full_item(
                node,
                trivia,
                ctx,
                scope.indent,
            ))));
        }
    }

    match node.kind() {
        "function_item" => Ok(Some(PackedBlock::folded(fold_function(
            node,
            trivia,
            ctx,
            scope.indent,
        )))),
        "function_signature_item" | "type_item" => Ok(Some(PackedBlock::folded(fold_simple(
            node,
            trivia,
            ctx,
            scope.indent,
        )))),
        "struct_item" | "union_item" => Ok(Some(PackedBlock::folded(fold_record(
            node,
            trivia,
            ctx,
            scope.indent,
            "field_declaration",
            "fields",
        )))),
        "enum_item" => Ok(Some(PackedBlock::folded(fold_record(
            node,
            trivia,
            ctx,
            scope.indent,
            "enum_variant",
            "variants",
        )))),
        "trait_item" | "foreign_mod_item" => {
            let child_enc = join_enclosing(scope.enclosing, name.as_deref());
            let next = Scope {
                enclosing: child_enc.as_deref(),
                alt_enclosing: None,
                ..scope
            };
            fold_container(node, trivia, ctx, next, found)
        }
        "impl_item" => {
            let type_name = node
                .child_by_field_name("type")
                .and_then(|n| extract_type_ident(n, ctx.src));
            let trait_name = node
                .child_by_field_name("trait")
                .and_then(|n| extract_type_ident(n, ctx.src));
            let type_enc = join_enclosing(scope.enclosing, type_name.as_deref());
            let trait_enc = trait_name
                .as_deref()
                .and_then(|t| join_enclosing(scope.enclosing, Some(t)));
            let next = Scope {
                enclosing: type_enc.as_deref(),
                alt_enclosing: trait_enc.as_deref(),
                ..scope
            };
            fold_container(node, trivia, ctx, next, found)
        }
        "mod_item" => fold_mod_item(node, trivia, ctx, scope, name.as_deref(), found),
        "const_item" | "static_item" => Ok(Some(PackedBlock::folded(fold_const(
            node,
            trivia,
            ctx,
            scope.indent,
        )))),
        "macro_definition" => Ok(Some(PackedBlock::folded(fold_macro(
            node,
            trivia,
            ctx,
            scope.indent,
        )))),
        _ => Ok(None),
    }
}

fn item_name(node: Node<'_>, src: &str) -> Option<String> {
    if node.kind() == "impl_item" {
        return node
            .child_by_field_name("type")
            .and_then(|n| extract_type_ident(n, src));
    }
    let text = node_slice(node.child_by_field_name("name")?, src).trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn extract_type_ident(node: Node<'_>, src: &str) -> Option<String> {
    match node.kind() {
        "generic_type" | "reference_type" | "pointer_type" => node
            .child_by_field_name("type")
            .and_then(|inner| extract_type_ident(inner, src)),
        "scoped_type_identifier" => node
            .child_by_field_name("name")
            .map(|n| node_slice(n, src).trim().to_owned())
            .filter(|s| !s.is_empty()),
        "parenthesized_type" => (0..node.child_count())
            .filter_map(|i| node.child(i))
            .filter(Node::is_named)
            .find_map(|child| extract_type_ident(child, src)),
        "type_identifier" | "primitive_type" => {
            let text = node_slice(node, src).trim();
            (!text.is_empty()).then(|| text.to_owned())
        }
        _ => {
            let raw = node_slice(node, src).trim();
            let base = raw.split('<').next().unwrap_or(raw).trim();
            let short = base.rsplit("::").next().unwrap_or(base).trim();
            (!short.is_empty()).then(|| short.to_owned())
        }
    }
}

fn emit_full_item(node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let start_byte = trivia.start_byte.unwrap_or(node.start_byte());
    let start_line = trivia.start_line.unwrap_or(node.start_position().row + 1);
    let end_line = node.end_position().row + 1;
    format_indented_full_block(
        ctx.src,
        start_byte,
        node.end_byte(),
        ctx.display_path,
        start_line,
        end_line,
        indent,
        "//",
    )
}

fn fold_function(node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    let Some(body) = node.child_by_field_name("body") else {
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
        let _ = write!(out, "{indent}{}", collapse(node_slice(node, ctx.src)));
        return out;
    };
    let body_safety = extract_body_safety_comments(node_slice(body, ctx.src), SigStyle::Rust);
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
    let sig = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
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
    let _ = write!(out, "{indent}{}", collapse(node_slice(node, ctx.src)));
    out
}

fn fold_const(node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let full = collapse(node_slice(node, ctx.src));
    if full.len() <= 140 && line_count(node) == 1 {
        let _ = write!(out, "{indent}{full}");
        return out;
    }
    if let Some(val) = node.child_by_field_name("value") {
        let prefix = collapse(byte_slice(ctx.src, node.start_byte(), val.start_byte()));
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
        let _ = write!(out, "{indent}{}", collapse(node_slice(node, ctx.src)));
        return out;
    };
    let compact = collapse(node_slice(node, ctx.src));
    if body.kind() == "ordered_field_declaration_list" {
        let mut cursor = body.walk();
        let field_count = body.children_by_field_name("type", &mut cursor).count();
        if compact.len() <= MAX_INLINE_RECORD_BYTES && field_count <= MAX_INLINE_RECORD_MEMBERS {
            let _ = write!(out, "{indent}{compact}");
            return out;
        }
        let header = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
        let tail = collapse(byte_slice(ctx.src, body.end_byte(), node.end_byte()));
        let tail_sep = if tail.is_empty() || tail.starts_with(';') {
            ""
        } else {
            " "
        };
        let _ = write!(
            out,
            "{indent}{header}(/* ... {field_count} fields */){tail_sep}{tail}"
        );
        return out;
    }
    let mut names = Vec::new();
    for i in 0..body.child_count() {
        if let Some(child) = body.child(i)
            && child.kind() == member_kind
            && let Some(n) = child.child_by_field_name("name")
        {
            names.push(node_slice(n, ctx.src).trim());
        }
    }
    if compact.len() <= MAX_INLINE_RECORD_BYTES && names.len() <= MAX_INLINE_RECORD_MEMBERS {
        let _ = write!(out, "{indent}{compact}");
        return out;
    }
    let header = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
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
    scope: Scope<'_>,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let line = node.start_position().row + 1;
    let indent = scope.indent;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let Some(body) = node.child_by_field_name("body") else {
        let _ = write!(out, "{indent}{}", collapse(node_slice(node, ctx.src)));
        return Ok(Some(PackedBlock::folded(out)));
    };
    let header = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
    let child_indent = format!("{indent}  ");
    let mut inner = Vec::new();
    let before = found.len();
    let child_scope = Scope {
        indent: &child_indent,
        depth: scope.depth + 1,
        ..scope
    };
    walk_container(body, ctx, child_scope, &mut inner, found)?;
    let has_target = found.len() > before || inner.iter().any(|b| b.is_target);
    if has_target {
        let (targets, siblings): (Vec<_>, Vec<_>) = inner.into_iter().partition(|b| b.is_target);
        inner = targets.into_iter().chain(siblings).collect();
    }
    if inner.is_empty() {
        let _ = write!(out, "{indent}{header} {{}}");
    } else {
        let _ = writeln!(out, "{indent}{header} {{");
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

fn fold_mod_item(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    mod_name: Option<&str>,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let Some(body) = node.child_by_field_name("body") else {
        return Ok(Some(PackedBlock::folded(fold_simple(
            node,
            trivia,
            ctx,
            scope.indent,
        ))));
    };
    let child_enc = join_enclosing(scope.enclosing, mod_name);
    let next = Scope {
        enclosing: child_enc.as_deref(),
        alt_enclosing: None,
        ..scope
    };
    if trivia.has_cfg_test {
        let before = found.len();
        let expanded = fold_container(node, trivia, ctx, next, found)?;
        if found.len() > before {
            return Ok(expanded);
        }
        let line = node.start_position().row + 1;
        let indent = scope.indent;
        let mut out = String::new();
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
        let header = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
        let _ = write!(
            out,
            "{indent}{header} {{ /* ... {} lines */ }}",
            line_count(body)
        );
        return Ok(Some(PackedBlock::folded(out)));
    }
    fold_container(node, trivia, ctx, next, found)
}
