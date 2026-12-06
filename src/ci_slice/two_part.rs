//! O(1)-memory streaming matcher for embedded non-GHA two-part anchors with strict byte ordering.

use super::{
    ansi::strip_gha_timestamp,
    detect::{find_positive_count_span, is_warning_start},
    envelope::truncate_utf8,
    overflow::HarvestedAnchor,
    overflow_stream::advance_match,
};

const MAX_TWO_PART_CAPTURE: usize = 48;

const TWO_PART_PATTERNS: [&[u8]; 7] = [
    b"test ",
    b"thread '",
    b"test result:",
    b"Summary [",
    b"===",
    b"Found ",
    b"::",
];

#[derive(Default)]
struct CapturedPrefix {
    text: String,
    end_pos: u64,
}

/// O(1)-memory streaming matcher for embedded non-GHA two-part anchor starts.
/// Tracks the exact cleaned-stream UTF-8 byte offset (`stream_pos`) so every captured
/// prefix records the byte offset immediately after its match (`end_pos`).
#[derive(Default)]
pub(crate) struct TwoPartTracker {
    stream_pos: u64,
    matched: [u8; 7],
    captured: [Option<CapturedPrefix>; 7],
}

impl TwoPartTracker {
    pub(crate) fn reset(&mut self) {
        self.stream_pos = 0;
        self.matched = [0; 7];
        self.captured = Default::default();
    }

    pub(crate) fn feed_char(&mut self, ch: char) {
        self.stream_pos = self.stream_pos.saturating_add(ch.len_utf8() as u64);
        for (i, pat) in TWO_PART_PATTERNS.iter().enumerate() {
            if let Some(cap) = &mut self.captured[i] {
                if cap.text.len() + ch.len_utf8() <= MAX_TWO_PART_CAPTURE {
                    cap.text.push(ch);
                }
            } else if ch.is_ascii() {
                let next = advance_match(pat, self.matched[i] as usize, ch as u8);
                if next == pat.len() {
                    self.captured[i] = Some(CapturedPrefix {
                        text: std::str::from_utf8(pat).unwrap_or("").to_owned(),
                        end_pos: self.stream_pos,
                    });
                } else {
                    self.matched[i] = next as u8;
                }
            } else {
                self.matched[i] = 0;
            }
        }
    }

    fn captured(&self, idx: usize) -> Option<(&str, u64)> {
        self.captured[idx]
            .as_ref()
            .map(|c| (c.text.as_str(), c.end_pos))
    }
}

pub(crate) fn seg_prefix_is_warning(seg_prefix: &str) -> bool {
    is_warning_start(normalize_prefix(seg_prefix))
}

/// Harvest two-part anchors from a truncated overflow tail, enforcing strict prefix-before-suffix
/// byte ordering against `tail_start_pos` in the cleaned UTF-8 stream.
pub(crate) fn harvest_two_part_truncated(
    seg_prefix: &str,
    two_part: &TwoPartTracker,
    tail_text: &str,
    tail_start_pos: u64,
    is_segment_end: bool,
    max_len: usize,
) -> Vec<HarvestedAnchor> {
    let mut out = Vec::new();
    if is_warning_start(normalize_prefix(seg_prefix)) {
        return out;
    }
    let trimmed_start = tail_text.trim_start();
    let lead_ws = tail_text.len() - trimmed_start.len();
    let tail_t = trimmed_start.trim_end();
    if tail_t.is_empty() {
        return out;
    }
    let tail_t_start = tail_start_pos.saturating_add(lead_ws as u64);
    let mut push = |kind, text| out.push(HarvestedAnchor { kind, text });
    if is_segment_end
        && let Some((head, end_pos)) = two_part.captured(0)
        && let Some(after) = tail_after_prefix(tail_t, tail_t_start, end_pos)
        && after.ends_with(" ... FAILED")
    {
        push(
            "test_failure",
            join_bounded_parts(head, "...", " ... FAILED", max_len),
        );
    }
    if let Some((head, end_pos)) = two_part.captured(1)
        && let Some(after) = tail_after_prefix(tail_t, tail_t_start, end_pos)
        && let Some(pos) = after.find(" panicked at ")
    {
        push(
            "rust_panic",
            join_bounded_parts(head, "...'", &after[pos..], max_len),
        );
    }
    for idx in [2, 3, 4] {
        if let Some((head, end_pos)) = two_part.captured(idx)
            && let Some(after) = tail_after_prefix(tail_t, tail_t_start, end_pos)
            && let Some(span) = find_positive_count_span(after, "failed")
            && (is_segment_end || span.end < after.len())
        {
            push(
                "test_failure",
                join_bounded_parts(head, " ... ", &after[span.start..], max_len),
            );
        }
    }
    if let Some((head, end_pos)) = two_part.captured(5)
        && let Some(after) = tail_after_prefix(tail_t, tail_t_start, end_pos)
        && let Some(span) = find_positive_count_span(after, "error")
        && (is_segment_end || span.end < after.len())
    {
        push(
            "generic_error",
            join_bounded_parts(head, " ... ", &after[span.start..], max_len),
        );
    }
    if let Some((_, end_pos)) = two_part.captured(6)
        && let Some(after) = tail_after_prefix(tail_t, tail_t_start, end_pos)
        && let Some(pos) = after.find(" FAILED [")
    {
        push(
            "test_failure",
            join_bounded_parts("...::...", "", &after[pos..], max_len),
        );
    }
    out
}

fn tail_after_prefix(tail_t: &str, tail_t_start: u64, prefix_end_pos: u64) -> Option<&str> {
    let rel = prefix_end_pos.saturating_sub(tail_t_start);
    let idx = usize::try_from(rel).ok()?;
    if idx > tail_t.len() {
        return None;
    }
    tail_t.get(idx..)
}

fn normalize_prefix(raw: &str) -> &str {
    let no_bom = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    strip_gha_timestamp(no_bom).trim_start()
}

fn join_bounded_parts(head: &str, sep: &str, tail: &str, max_len: usize) -> String {
    let head_budget = 96.min(max_len.saturating_sub(sep.len() + tail.len().min(64)));
    let (h, _) = truncate_utf8(head, head_budget);
    let tail_budget = max_len.saturating_sub(h.len() + sep.len());
    let (t, _) = truncate_utf8(tail, tail_budget);
    format!("{h}{sep}{t}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_part_tracker_rejects_reversed_order_for_all_patterns() {
        for sample in [
            " 1 failed Summary [",
            " 1 failed test result:",
            " 1 failed ===",
            " panicked at src/lib.rs:1:1 thread 'worker'",
            " 2 errors Found ",
            " FAILED [100%] tests/a.py::case",
        ] {
            let mut tracker = TwoPartTracker::default();
            for ch in sample.chars() {
                tracker.feed_char(ch);
            }
            let anchors = harvest_two_part_truncated("", &tracker, sample, 0, true, 512);
            assert!(
                anchors.is_empty(),
                "must not fabricate reversed anchor for {sample:?}: {anchors:?}"
            );
        }
    }
}
