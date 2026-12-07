//! Deterministic token budget enforcement and text/JSON rendering for `engram-lens pack`.

use super::fold::{PackedBlock, clip_utf8};
use crate::doctor::json_str;
use std::fmt::Write as _;

const TOKEN_ESTIMATOR: &str = "ceil_bytes_div_4";

pub(crate) struct PackedSection {
    pub display: String,
    pub language: &'static str,
    pub symbols: Vec<String>,
    pub raw_bytes: usize,
    pub blocks: Vec<PackedBlock>,
}

struct EmittedSection {
    display: String,
    language: &'static str,
    symbols: Vec<String>,
    raw_bytes: usize,
    content: String,
    truncated: bool,
}

pub(crate) struct PackOutcome {
    pub budget_tokens: usize,
    pub raw_tokens: usize,
    pub emitted_tokens: usize,
    pub truncated: bool,
    pub truncated_callers: usize,
    targets: Vec<EmittedSection>,
    callers: Vec<EmittedSection>,
    pub text: String,
}

/// Assemble target and caller blocks strictly within `budget_tokens` (`ceil(bytes / 4)`).
pub(crate) fn assemble_within_budget(
    targets: Vec<PackedSection>,
    callers: Vec<PackedSection>,
    raw_bytes: usize,
    budget_tokens: usize,
) -> PackOutcome {
    let budget_bytes = budget_tokens.saturating_mul(4);
    let raw_tokens = raw_bytes.div_ceil(4);

    let full_text = join_all_sections(&targets, &callers);
    if full_text.len() <= budget_bytes {
        let emitted_tokens = full_text.len().div_ceil(4);
        return PackOutcome {
            budget_tokens,
            raw_tokens,
            emitted_tokens,
            truncated: false,
            truncated_callers: 0,
            targets: targets.into_iter().map(into_full_emitted).collect(),
            callers: callers.into_iter().map(into_full_emitted).collect(),
            text: full_text,
        };
    }

    let caller_footer = format_footer(callers.len().max(1), budget_tokens, true);
    let target_footer = format_footer(0, budget_tokens, false);
    let max_footer_len = caller_footer.len().max(target_footer.len());
    let content_cap = budget_bytes.saturating_sub(max_footer_len.saturating_add(2));

    let mut text = String::with_capacity(budget_bytes.min(full_text.len()));
    let (emitted_targets, target_overflow) = pack_targets(targets, content_cap, &mut text);
    let (emitted_callers, truncated_callers) =
        pack_callers(callers, content_cap, target_overflow, &mut text);

    let footer = format_footer(truncated_callers, budget_tokens, truncated_callers > 0);
    if !text.is_empty() && text.len().saturating_add(2).saturating_add(footer.len()) <= budget_bytes
    {
        text.push_str("\n\n");
        text.push_str(&footer);
    } else if text.is_empty() && footer.len() <= budget_bytes {
        text.push_str(&footer);
    } else if !text.is_empty()
        && text.len().saturating_add(1).saturating_add(footer.len()) <= budget_bytes
    {
        text.push('\n');
        text.push_str(&footer);
    } else {
        text = clip_utf8(&footer, budget_bytes).to_owned();
    }
    if text.len() < budget_bytes && !text.ends_with('\n') {
        text.push('\n');
    }

    let emitted_tokens = text.len().div_ceil(4);
    PackOutcome {
        budget_tokens,
        raw_tokens,
        emitted_tokens,
        truncated: true,
        truncated_callers,
        targets: emitted_targets,
        callers: emitted_callers,
        text,
    }
}

/// Prioritize targeted symbol blocks (`is_target == true`) ahead of folded siblings so late
/// targeted symbols are never evicted by earlier folded siblings under a tight budget.
fn pack_targets(
    targets: Vec<PackedSection>,
    content_cap: usize,
    text: &mut String,
) -> (Vec<EmittedSection>, bool) {
    let mut kept_slots: Vec<Vec<Option<String>>> =
        targets.iter().map(|s| vec![None; s.blocks.len()]).collect();
    let mut section_clipped = vec![false; targets.len()];
    let mut used_bytes = 0usize;
    let mut target_overflow = false;

    // Phase 1: allocate all explicit target blocks first.
    'phase1: for (s_idx, section) in targets.iter().enumerate() {
        for (b_idx, block) in section.blocks.iter().enumerate() {
            if !block.is_target {
                continue;
            }
            let sep_len = if used_bytes == 0 { 0 } else { 2 };
            let next_len = used_bytes
                .saturating_add(sep_len)
                .saturating_add(block.text.len());
            if next_len <= content_cap {
                kept_slots[s_idx][b_idx] = Some(block.text.clone());
                used_bytes = next_len;
            } else {
                target_overflow = true;
                section_clipped[s_idx] = true;
                let avail = content_cap.saturating_sub(used_bytes.saturating_add(sep_len));
                let clipped = clip_utf8(&block.text, avail).trim_end().to_owned();
                if !clipped.is_empty() {
                    used_bytes = used_bytes
                        .saturating_add(sep_len)
                        .saturating_add(clipped.len());
                    kept_slots[s_idx][b_idx] = Some(clipped);
                }
                break 'phase1;
            }
        }
    }

    // Phase 2: fill remaining budget with folded siblings in source order.
    let mut sibling_overflow = false;
    if !target_overflow {
        'phase2: for (s_idx, section) in targets.iter().enumerate() {
            for (b_idx, block) in section.blocks.iter().enumerate() {
                if block.is_target {
                    continue;
                }
                let sep_len = if used_bytes == 0 { 0 } else { 2 };
                let next_len = used_bytes
                    .saturating_add(sep_len)
                    .saturating_add(block.text.len());
                if next_len <= content_cap {
                    kept_slots[s_idx][b_idx] = Some(block.text.clone());
                    used_bytes = next_len;
                } else {
                    sibling_overflow = true;
                    break 'phase2;
                }
            }
        }
    }

    let mut emitted = Vec::with_capacity(targets.len());
    for ((section, slots), clipped) in targets.into_iter().zip(kept_slots).zip(section_clipped) {
        let mut truncated = clipped;
        let mut parts = Vec::new();
        for slot in slots {
            match slot {
                Some(b) => parts.push(b),
                None => truncated = true,
            }
        }
        let content = parts.join("\n\n");
        if !content.is_empty() {
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            text.push_str(&content);
        }
        emitted.push(EmittedSection {
            display: section.display,
            language: section.language,
            symbols: section.symbols,
            raw_bytes: section.raw_bytes,
            content,
            truncated,
        });
    }
    (emitted, target_overflow || sibling_overflow)
}

fn pack_callers(
    callers: Vec<PackedSection>,
    content_cap: usize,
    initial_overflow: bool,
    text: &mut String,
) -> (Vec<EmittedSection>, usize) {
    let mut emitted_callers = Vec::with_capacity(callers.len());
    let mut truncated_callers = 0usize;
    let mut caller_overflow = initial_overflow;

    for section in callers {
        if caller_overflow {
            truncated_callers = truncated_callers.saturating_add(1);
            emitted_callers.push(EmittedSection {
                display: section.display,
                language: section.language,
                symbols: Vec::new(),
                raw_bytes: section.raw_bytes,
                content: String::new(),
                truncated: true,
            });
            continue;
        }
        let outer_sep_len = if text.is_empty() { 0 } else { 2 };
        let mut kept = String::new();
        let mut section_truncated = false;
        for block in &section.blocks {
            let inner_sep = if kept.is_empty() { "" } else { "\n\n" };
            let next_len = text
                .len()
                .saturating_add(outer_sep_len)
                .saturating_add(kept.len())
                .saturating_add(inner_sep.len())
                .saturating_add(block.text.len());
            if next_len <= content_cap {
                kept.push_str(inner_sep);
                kept.push_str(&block.text);
            } else {
                section_truncated = true;
                caller_overflow = true;
                break;
            }
        }
        if !kept.is_empty() {
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            text.push_str(&kept);
        }
        if section_truncated {
            truncated_callers = truncated_callers.saturating_add(1);
        }
        emitted_callers.push(EmittedSection {
            display: section.display,
            language: section.language,
            symbols: Vec::new(),
            raw_bytes: section.raw_bytes,
            content: kept,
            truncated: section_truncated,
        });
    }
    (emitted_callers, truncated_callers)
}

fn join_blocks(blocks: &[PackedBlock]) -> String {
    let mut out = String::new();
    for (idx, block) in blocks.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n\n");
        }
        out.push_str(&block.text);
    }
    out
}

fn join_all_sections(targets: &[PackedSection], callers: &[PackedSection]) -> String {
    let mut parts = Vec::new();
    for s in targets.iter().chain(callers.iter()) {
        if !s.blocks.is_empty() {
            parts.push(join_blocks(&s.blocks));
        }
    }
    let mut joined = parts.join("\n\n");
    if !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

fn into_full_emitted(section: PackedSection) -> EmittedSection {
    let content = join_blocks(&section.blocks);
    EmittedSection {
        display: section.display,
        language: section.language,
        symbols: section.symbols,
        raw_bytes: section.raw_bytes,
        content,
        truncated: false,
    }
}

fn format_footer(truncated_callers: usize, budget_tokens: usize, has_callers: bool) -> String {
    if has_callers {
        format!(
            "// [truncated_callers: {truncated_callers} caller(s) omitted or truncated; budget_tokens={budget_tokens}]"
        )
    } else {
        format!("// [truncated: target output clipped; budget_tokens={budget_tokens}]")
    }
}

pub(crate) fn render_json(outcome: &PackOutcome) -> String {
    let reduction_pct = if outcome.raw_tokens == 0 {
        0.0
    } else {
        ((1.0 - (outcome.emitted_tokens as f64 / outcome.raw_tokens as f64)) * 100.0)
            .clamp(0.0, 100.0)
    };
    let mut out = String::with_capacity(outcome.text.len().saturating_add(512));
    let _ = write!(
        out,
        "{{\n  \"schema\": \"engram-lens.pack.v1\",\n  \"budget_tokens\": {},\n  \"token_estimator\": {},\n  \"raw_tokens\": {},\n  \"emitted_tokens\": {},\n  \"reduction_pct\": {:.1},\n  \"truncated\": {},\n  \"truncated_callers\": {},\n  \"targets\": [\n",
        outcome.budget_tokens,
        json_str(TOKEN_ESTIMATOR),
        outcome.raw_tokens,
        outcome.emitted_tokens,
        reduction_pct,
        outcome.truncated,
        outcome.truncated_callers,
    );
    write_sections_json(&mut out, &outcome.targets, true);
    out.push_str("  ],\n  \"callers\": [\n");
    write_sections_json(&mut out, &outcome.callers, false);
    let _ = write!(out, "  ],\n  \"text\": {}\n}}\n", json_str(&outcome.text));
    out
}

fn write_sections_json(out: &mut String, sections: &[EmittedSection], include_symbols: bool) {
    for (idx, s) in sections.iter().enumerate() {
        let sep = if idx + 1 < sections.len() { "," } else { "" };
        let _ = write!(
            out,
            "    {{\n      \"path\": {},\n      \"language\": {},\n",
            json_str(&s.display),
            json_str(s.language),
        );
        if include_symbols {
            out.push_str("      \"symbols\": [");
            for (j, sym) in s.symbols.iter().enumerate() {
                if j > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_str(sym));
            }
            out.push_str("],\n");
        }
        let _ = write!(
            out,
            "      \"raw_bytes\": {},\n      \"emitted_bytes\": {},\n      \"truncated\": {},\n      \"content\": {}\n    }}{sep}\n",
            s.raw_bytes,
            s.content.len(),
            s.truncated,
            json_str(&s.content),
        );
    }
}
