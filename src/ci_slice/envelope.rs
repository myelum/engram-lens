//! Anchor-first window budgeting and full-envelope bounded `ir.v1`/`json`/`text` rendering.

use super::{Outcome, RetainedLine, SliceResult, check_deadline};
use crate::doctor::json_str;
use std::{fmt::Write as _, io, time::Instant};

/// Truncate `text` to at most `max_bytes` on a valid UTF-8 codepoint boundary.
pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// Cap an anchor text snippet to `<= max_bytes`, appending an explicit truncation
/// marker whenever bytes are dropped so partial counts/messages never appear complete.
pub(crate) fn clip_anchor_text(text: &str, max_bytes: usize) -> (String, bool) {
    const SUFFIX: &str = " ... (truncated)";
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    if max_bytes <= SUFFIX.len() {
        let (cut, _) = truncate_utf8(text, max_bytes);
        return (cut.to_owned(), true);
    }
    let (cut, _) = truncate_utf8(text, max_bytes - SUFFIX.len());
    (format!("{}{SUFFIX}", cut.trim_end()), true)
}

/// Build an anchor-first bounded window respecting BOTH `max_lines` and `max_bytes`.
pub(crate) fn build_window(
    lines: &[RetainedLine],
    max_lines: usize,
    max_bytes: usize,
) -> (String, bool) {
    if lines.is_empty() || max_lines == 0 || max_bytes == 0 {
        return (String::new(), !lines.is_empty());
    }
    let mut truncated = false;
    let line_bounded: Vec<RetainedLine> = if lines.len() > max_lines {
        truncated = true;
        select_lines_anchor_first(lines, max_lines)
    } else {
        lines.to_vec()
    };

    let full_len: usize = line_bounded
        .iter()
        .enumerate()
        .map(|(i, l)| l.text.len() + usize::from(i > 0))
        .sum();
    if full_len <= max_bytes {
        let joined = line_bounded
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        return (joined, truncated);
    }

    // If the highest-priority anchor itself exceeds `max_bytes`, truncate that anchor directly
    // rather than skipping it and admitting lower-priority context lines instead.
    if let Some(primary_idx) = primary_anchor_index(&line_bounded)
        && line_bounded[primary_idx].text.len() > max_bytes
    {
        let (cut, _) = truncate_utf8(&line_bounded[primary_idx].text, max_bytes);
        return (cut.to_owned(), true);
    }

    let order = priority_order(&line_bounded);
    let mut chosen = vec![false; line_bounded.len()];
    let mut used = 0usize;
    let mut count = 0usize;
    for idx in order {
        let cost = line_bounded[idx].text.len() + usize::from(count > 0);
        if used + cost <= max_bytes {
            chosen[idx] = true;
            used += cost;
            count += 1;
        }
    }
    if count == 0 {
        let primary = line_bounded.last().expect("non-empty");
        let (cut, _) = truncate_utf8(&primary.text, max_bytes);
        return (cut.to_owned(), true);
    }
    let mut out = String::with_capacity(used);
    for (idx, line) in line_bounded.iter().enumerate() {
        if chosen[idx] {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&line.text);
        }
    }
    (out, true)
}

fn primary_anchor_index(lines: &[RetainedLine]) -> Option<usize> {
    let max_prio = lines.iter().map(|l| l.priority).max().unwrap_or(0);
    if max_prio == 0 {
        return None;
    }
    lines.iter().position(|l| l.priority == max_prio)
}

fn select_lines_anchor_first(lines: &[RetainedLine], max_lines: usize) -> Vec<RetainedLine> {
    if let Some(anchor_idx) = primary_anchor_index(lines) {
        let head = ((max_lines * 7) / 10).clamp(1, max_lines.saturating_sub(2).max(1));
        if max_lines <= 8 || anchor_idx >= head {
            let mut picked: Vec<usize> =
                priority_order(lines).into_iter().take(max_lines).collect();
            picked.sort_unstable();
            return picked.into_iter().map(|i| lines[i].clone()).collect();
        }
    }
    if max_lines <= 3 {
        return lines[lines.len() - max_lines..].to_vec();
    }
    let head = ((max_lines * 7) / 10).clamp(1, max_lines - 2);
    let tail = max_lines - head - 1;
    let omitted = lines.len() - head - tail;
    let mut merged = Vec::with_capacity(max_lines);
    merged.extend_from_slice(&lines[..head]);
    merged.push(RetainedLine::marker(format!(
        "... [{omitted} lines omitted] ..."
    )));
    merged.extend_from_slice(&lines[lines.len() - tail..]);
    merged
}

fn priority_order(lines: &[RetainedLine]) -> Vec<usize> {
    let mut order = Vec::with_capacity(lines.len());
    let mut seen = vec![false; lines.len()];
    let mut push = |i: usize| {
        if !seen[i] {
            seen[i] = true;
            order.push(i);
        }
    };
    let mut high_anchors = Vec::new();
    for tier in [3u8, 2, 1] {
        let tier_idxs: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| (l.priority == tier).then_some(i))
            .collect();
        if let Some(&first) = tier_idxs.first() {
            push(first);
        }
        if let Some(&last) = tier_idxs.last() {
            push(last);
        }
        for &idx in &tier_idxs {
            push(idx);
            if tier >= 2 {
                high_anchors.push(idx);
            }
        }
    }
    for &a in &high_anchors {
        for delta in 1..=6 {
            if a + delta < lines.len() {
                push(a + delta);
            }
            if let Some(prev) = a.checked_sub(delta) {
                push(prev);
            }
        }
    }
    for i in (0..lines.len()).rev() {
        push(i);
    }
    order
}

/// Render bounded plain text output with anchor-first selection under tight line/byte caps.
pub(crate) fn render_text(
    result: &SliceResult,
    window_lines: &[RetainedLine],
    max_lines: usize,
    max_bytes: usize,
) -> String {
    let sha_short = &result.stats.input_sha256[..12];
    let header = format!(
        "# ci-slice outcome={} stage0_resolved={} input_lines={} kept_lines={} sha256={sha_short}",
        result.outcome.as_str(),
        result.stage0_resolved,
        result.stats.input_lines,
        result.stats.kept_lines,
    );
    let primary_len = primary_anchor_index(window_lines).map_or(0, |i| window_lines[i].text.len());
    // P1-5: omit the metadata header whenever including it would clip the primary anchor.
    let header_crowds_anchor = primary_len > 0 && header.len() + 2 + primary_len > max_bytes;
    if !window_lines.is_empty()
        && (max_lines == 1 || header_crowds_anchor || max_bytes < header.len() + 16)
    {
        let (mut body, _) = build_window(window_lines, max_lines, max_bytes);
        if body.len() < max_bytes {
            body.push('\n');
        }
        let (capped, _) = truncate_utf8(&body, max_bytes);
        return capped.to_owned();
    }
    if window_lines.is_empty() {
        let full = format!("{header}\n");
        let (capped, _) = truncate_utf8(&full, max_bytes);
        return capped.to_owned();
    }
    let body_budget = max_bytes.saturating_sub(header.len() + 2);
    let (body, body_truncated) = build_window(window_lines, max_lines - 1, body_budget);
    // P1-4: never claim `stage0_resolved=true` on a text failure whose lines were clipped by the header.
    if result.stage0_resolved && result.outcome == Outcome::Failure && body_truncated {
        let (full_body, full_truncated) = build_window(window_lines, max_lines, max_bytes);
        if !full_truncated {
            let mut out = full_body;
            if out.len() < max_bytes {
                out.push('\n');
            }
            let (capped, _) = truncate_utf8(&out, max_bytes);
            return capped.to_owned();
        }
        let unres_header = format!(
            "# ci-slice outcome={} stage0_resolved=false input_lines={} kept_lines={} sha256={sha_short}",
            result.outcome.as_str(),
            result.stats.input_lines,
            body.lines().count(),
        );
        let unres_budget = max_bytes.saturating_sub(unres_header.len() + 2);
        let (unres_body, _) = build_window(window_lines, max_lines - 1, unres_budget);
        let full = format!("{unres_header}\n{unres_body}\n");
        let (capped, _) = truncate_utf8(&full, max_bytes);
        return capped.to_owned();
    }
    if body.is_empty() {
        let (mut fallback, _) = build_window(window_lines, max_lines, max_bytes);
        if fallback.len() < max_bytes {
            fallback.push('\n');
        }
        let (capped, _) = truncate_utf8(&fallback, max_bytes);
        return capped.to_owned();
    }
    let full = format!("{header}\n{body}\n");
    let (capped, _) = truncate_utf8(&full, max_bytes);
    capped.to_owned()
}

/// Render a valid `ir.v1` JSON envelope strictly budgeting EVERY variable field (`window`,
/// `anchors`, and `failure` strings) against `max_bytes` down to the empty-envelope floor.
pub(crate) fn render_bounded_json(
    result: &mut SliceResult,
    window_lines: &[RetainedLine],
    max_lines: usize,
    max_bytes: usize,
    pretty: bool,
    deadline: Instant,
) -> io::Result<String> {
    check_deadline(deadline)?;
    let mut rendered = render_json_once(result, pretty);
    if rendered.len() > max_bytes {
        result.stats.add_reason("envelope");
        let _ = std::mem::take(&mut result.window);
        let base_no_win = render_json_once(result, pretty).len();
        if base_no_win < max_bytes {
            let (new_win, _) = build_window(window_lines, max_lines, max_bytes - base_no_win);
            result.window = new_win;
            rebuild_window_to_fit(result, window_lines, max_lines, max_bytes, pretty);
        } else {
            while !result.anchors.is_empty() && render_json_once(result, pretty).len() > max_bytes {
                result.anchors.pop();
            }
            let base_after = render_json_once(result, pretty).len();
            if base_after < max_bytes && !window_lines.is_empty() {
                let (new_win, _) = build_window(window_lines, max_lines, max_bytes - base_after);
                result.window = new_win;
                rebuild_window_to_fit(result, window_lines, max_lines, max_bytes, pretty);
            } else {
                shrink_failure_fields_to_fit(result, max_bytes, pretty);
            }
        }
        sync_window_stats(result);
        rendered = render_json_once(result, pretty);
    }
    // P1-2: never keep `stage0_resolved: true` on a failure after envelope/window clipping.
    if result.stage0_resolved
        && result.outcome == Outcome::Failure
        && (result.stats.truncated || (result.window.is_empty() && result.anchors.is_empty()))
    {
        result.stage0_resolved = false;
        rendered = render_json_once(result, pretty);
    }
    for _ in 0..5 {
        check_deadline(deadline)?;
        let tokens = rendered.len().div_ceil(4);
        if result.stats.approx_emitted_tokens == tokens && rendered.len() <= max_bytes {
            break;
        }
        result.stats.approx_emitted_tokens = tokens;
        rendered = render_json_once(result, pretty);
        if rendered.len() > max_bytes {
            result.stats.add_reason("envelope");
            if !result.window.is_empty() {
                rebuild_window_to_fit(result, window_lines, max_lines, max_bytes, pretty);
            } else if !result.anchors.is_empty() {
                result.anchors.pop();
            } else {
                shrink_failure_fields_to_fit(result, max_bytes, pretty);
            }
            if result.stage0_resolved
                && result.outcome == Outcome::Failure
                && (result.stats.truncated
                    || (result.window.is_empty() && result.anchors.is_empty()))
            {
                result.stage0_resolved = false;
            }
            sync_window_stats(result);
            rendered = render_json_once(result, pretty);
        }
    }
    check_deadline(deadline)?;
    Ok(rendered)
}

fn shrink_failure_fields_to_fit(result: &mut SliceResult, max_bytes: usize, pretty: bool) {
    for slot in 0..3 {
        loop {
            let len = render_json_once(result, pretty).len();
            if len <= max_bytes {
                return;
            }
            let excess = len - max_bytes;
            let field = match slot {
                0 => &mut result.failure.failing_test,
                1 => &mut result.failure.primary_file,
                _ => &mut result.failure.error_code,
            };
            let Some(val) = field.as_mut() else {
                break;
            };
            if val.len() <= excess || val.len() <= 1 {
                *field = None;
                break;
            }
            let target = val.len() - excess;
            let (cut, _) = truncate_utf8(val, target);
            if cut.is_empty() {
                *field = None;
                break;
            }
            *val = cut.to_owned();
        }
    }
}

fn rebuild_window_to_fit(
    result: &mut SliceResult,
    window_lines: &[RetainedLine],
    max_lines: usize,
    max_bytes: usize,
    pretty: bool,
) {
    while !result.window.is_empty() {
        let len = render_json_once(result, pretty).len();
        if len <= max_bytes {
            break;
        }
        let excess = len - max_bytes;
        let target = result.window.len().saturating_sub(excess.max(1));
        if target == 0 {
            result.window.clear();
            break;
        }
        // P1-5: re-run anchor-first `build_window` instead of cutting from the end of `window`.
        let (rebuilt, _) = build_window(window_lines, max_lines, target);
        if rebuilt.len() >= result.window.len() {
            let (cut, _) = truncate_utf8(&result.window, target);
            result.window = cut.to_owned();
        } else {
            result.window = rebuilt;
        }
    }
}

fn sync_window_stats(result: &mut SliceResult) {
    result.stats.kept_lines = if result.window.is_empty() {
        0
    } else {
        result.window.lines().count()
    };
    result.stats.kept_bytes = result.window.len();
    result.stats.dropped_lines = result
        .stats
        .input_lines
        .saturating_sub(result.stats.kept_lines);
}

fn render_json_once(result: &SliceResult, pretty: bool) -> String {
    let (nl, i1, i2, i3, sp) = if pretty {
        ("\n", "  ", "    ", "      ", " ")
    } else {
        ("", "", "", "", "")
    };
    let f = &result.failure;
    let s = &result.stats;
    let reasons = render_str_array(&s.truncation_reasons);
    let mut out = String::with_capacity(result.window.len() + 640);
    let _ = write!(
        out,
        "{{{nl}{i1}\"schema\":{sp}\"ir.v1\",{nl}{i1}\"stage0_resolved\":{sp}{},{nl}{i1}\"outcome\":{sp}{},{nl}{i1}\"failure\":{sp}{{{nl}{i2}\"error_code\":{sp}{},{nl}{i2}\"primary_file\":{sp}{},{nl}{i2}\"line_number\":{sp}{},{nl}{i2}\"failing_test\":{sp}{}{nl}{i1}}},{nl}{i1}\"stats\":{sp}{{{nl}{i2}\"input_lines\":{sp}{},{nl}{i2}\"input_bytes\":{sp}{},{nl}{i2}\"kept_lines\":{sp}{},{nl}{i2}\"kept_bytes\":{sp}{},{nl}{i2}\"dropped_lines\":{sp}{},{nl}{i2}\"ansi_stripped\":{sp}{},{nl}{i2}\"truncated\":{sp}{},{nl}{i2}\"truncation_reasons\":{sp}{},{nl}{i2}\"approx_raw_tokens\":{sp}{},{nl}{i2}\"approx_emitted_tokens\":{sp}{},{nl}{i2}\"input_sha256\":{sp}{}{nl}{i1}}},{nl}{i1}\"anchors\":{sp}[",
        result.stage0_resolved,
        json_str(result.outcome.as_str()),
        opt_json_str(f.error_code.as_deref()),
        opt_json_str(f.primary_file.as_deref()),
        opt_json_u64(f.line_number),
        opt_json_str(f.failing_test.as_deref()),
        s.input_lines,
        s.input_bytes,
        s.kept_lines,
        s.kept_bytes,
        s.dropped_lines,
        s.ansi_stripped,
        s.truncated,
        reasons,
        s.approx_raw_tokens,
        s.approx_emitted_tokens,
        json_str(&s.input_sha256),
    );
    for (idx, anchor) in result.anchors.iter().enumerate() {
        let sep = if idx + 1 < result.anchors.len() {
            ","
        } else {
            ""
        };
        let _ = write!(
            out,
            "{nl}{i2}{{{nl}{i3}\"kind\":{sp}{},{nl}{i3}\"line\":{sp}{},{nl}{i3}\"text\":{sp}{}{nl}{i2}}}{sep}",
            json_str(anchor.kind),
            anchor.line,
            json_str(&anchor.text),
        );
    }
    if !result.anchors.is_empty() && pretty {
        out.push('\n');
        out.push_str(i1);
    }
    let _ = writeln!(
        out,
        "],{nl}{i1}\"window\":{sp}{}{nl}}}",
        json_str(&result.window),
    );
    out
}

fn render_str_array(items: &[&'static str]) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(item));
    }
    out.push(']');
    out
}

fn opt_json_str(val: Option<&str>) -> String {
    val.map_or_else(|| "null".to_owned(), json_str)
}

fn opt_json_u64(val: Option<u64>) -> String {
    val.map_or_else(|| "null".to_owned(), |n| n.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_truncation_never_splits_multibyte_codepoints() {
        let text = "a🦀b日本語c";
        for cap in 0..=text.len() + 2 {
            let (slice, cut) = truncate_utf8(text, cap);
            assert!(slice.len() <= cap);
            assert_eq!(cut, slice.len() < text.len());
            assert!(text.starts_with(slice));
        }
    }
}
