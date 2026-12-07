//! Deterministic token budget enforcement and text/JSON rendering for `engram-lens pack`.

use super::fold::clip_utf8;
use crate::doctor::json_str;
use std::fmt::Write as _;

const TOKEN_ESTIMATOR: &str = "ceil_bytes_div_4";

pub(crate) struct PackedSection {
    pub display: String,
    pub language: &'static str,
    pub symbols: Vec<String>,
    pub raw_bytes: usize,
    pub blocks: Vec<String>,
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

    let max_footer = format_footer(callers.len().max(1), budget_tokens, true);
    let content_cap = budget_bytes.saturating_sub(max_footer.len() + 2);
    let mut text = String::with_capacity(budget_bytes.min(full_text.len()));
    let mut target_overflow = false;

    let mut emitted_targets = Vec::with_capacity(targets.len());
    for section in targets {
        let joined = section.blocks.join("\n\n");
        let sep = if text.is_empty() { "" } else { "\n\n" };
        if !target_overflow && text.len() + sep.len() + joined.len() <= content_cap {
            text.push_str(sep);
            text.push_str(&joined);
            emitted_targets.push(EmittedSection {
                display: section.display,
                language: section.language,
                symbols: section.symbols,
                raw_bytes: section.raw_bytes,
                content: joined,
                truncated: false,
            });
        } else if !target_overflow {
            target_overflow = true;
            let avail = content_cap.saturating_sub(text.len() + sep.len());
            let clipped = clip_utf8(&joined, avail).trim_end().to_owned();
            if !clipped.is_empty() {
                text.push_str(sep);
                text.push_str(&clipped);
            }
            emitted_targets.push(EmittedSection {
                display: section.display,
                language: section.language,
                symbols: section.symbols,
                raw_bytes: section.raw_bytes,
                content: clipped,
                truncated: true,
            });
        } else {
            emitted_targets.push(EmittedSection {
                display: section.display,
                language: section.language,
                symbols: section.symbols,
                raw_bytes: section.raw_bytes,
                content: String::new(),
                truncated: true,
            });
        }
    }

    let mut emitted_callers = Vec::with_capacity(callers.len());
    let mut truncated_callers = 0usize;
    let mut caller_overflow = target_overflow;
    for section in callers {
        if caller_overflow {
            truncated_callers += 1;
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
        let mut kept = String::new();
        let mut section_truncated = false;
        for block in &section.blocks {
            let outer_sep = if kept.is_empty() && !text.is_empty() {
                "\n\n"
            } else {
                ""
            };
            let inner_sep = if kept.is_empty() { "" } else { "\n\n" };
            let next_len =
                text.len() + outer_sep.len() + kept.len() + inner_sep.len() + block.len();
            if next_len <= content_cap {
                kept.push_str(inner_sep);
                kept.push_str(block);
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
            truncated_callers += 1;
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

    let footer = format_footer(truncated_callers, budget_tokens, truncated_callers > 0);
    if !text.is_empty() && text.len() + 2 + footer.len() <= budget_bytes {
        text.push_str("\n\n");
        text.push_str(&footer);
    } else if text.len() + footer.len() <= budget_bytes {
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

fn join_all_sections(targets: &[PackedSection], callers: &[PackedSection]) -> String {
    let mut parts = Vec::new();
    for s in targets.iter().chain(callers.iter()) {
        if !s.blocks.is_empty() {
            parts.push(s.blocks.join("\n\n"));
        }
    }
    let mut joined = parts.join("\n\n");
    if !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

fn into_full_emitted(section: PackedSection) -> EmittedSection {
    EmittedSection {
        display: section.display,
        language: section.language,
        symbols: section.symbols,
        raw_bytes: section.raw_bytes,
        content: section.blocks.join("\n\n"),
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
    let mut out = String::with_capacity(outcome.text.len() + 512);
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
