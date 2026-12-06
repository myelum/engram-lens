//! Bounded-memory overflow tracker and structured failure-anchor harvester.
//!
//! Preserves pre-classified `(kind, text)` pairs directly from overflow segments using
//! O(1)-memory streaming byte-state machines and a rolling 2–4 KiB tail window so
//! two-part anchors survive arbitrary offsets and padding without synthetic fabrication.

use super::{
    ansi::strip_gha_timestamp,
    detect::{EXCEPTIONS, classify_anchor_match_bounded},
    overflow_stream::{EscFilter, GhaExitMatcher},
    two_part::{
        TwoPartTracker, extract_anchor_snippet, harvest_two_part_truncated, seg_prefix_is_warning,
    },
};

const OVERFLOW_BOUNDARY_OVERLAP: usize = 128;
const OVERFLOW_SEG_PREFIX_BYTES: usize = 160;
const OVERFLOW_TAIL_LIMIT: usize = 4 * 1024;
const OVERFLOW_TAIL_KEEP: usize = 2 * 1024;
const MAX_OVERFLOW_ANCHORS: usize = 4;
const MAX_OVERFLOW_SNIPPET_BYTES: usize = 512;

/// Pre-classified anchor harvested from an overflowing line segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HarvestedAnchor {
    pub kind: &'static str,
    pub text: String,
}

pub(crate) struct OverflowFinish {
    pub anchors: Vec<HarvestedAnchor>,
    pub tail: Vec<u8>,
    pub had_ansi: bool,
    pub malformed_escape: bool,
    pub stripped_control: bool,
}

#[derive(Default)]
pub(crate) struct OverflowTracker {
    seg_prefix: String,
    seg_tail: Vec<u8>,
    seg_clean_tail: String,
    seg_clean_tail_start: u64,
    tail_prev_char: Option<char>,
    seg_truncated: bool,
    two_part: TwoPartTracker,
    esc: EscFilter,
    gha: GhaExitMatcher,
    anchors: Vec<HarvestedAnchor>,
    had_ansi: bool,
    malformed_escape: bool,
    stripped_control: bool,
}

impl OverflowTracker {
    /// Initialize overflow state from the 16 KiB `line_buf`, seeding streaming matchers
    /// across the entire active CR segment and retaining the boundary overlap in `seg_tail`.
    /// Returns the number of trailing raw bytes belonging to an unfinished escape or UTF-8
    /// sequence at the 16 KiB cut.
    pub(crate) fn start_from_line_buf(&mut self, line_buf: &[u8]) -> usize {
        self.reset_all();
        let active_seg = match line_buf.iter().rposition(|&b| b == b'\r') {
            Some(pos) => &line_buf[pos + 1..],
            None => line_buf,
        };
        self.feed_stream_bytes(active_seg, false);
        let pending_tail = self.esc.pending_tail_bytes();
        self.drain_clean_tail(OVERFLOW_BOUNDARY_OVERLAP);
        if active_seg.len() > OVERFLOW_BOUNDARY_OVERLAP {
            let overlap = active_seg.len() - OVERFLOW_BOUNDARY_OVERLAP;
            self.seg_tail.extend_from_slice(&active_seg[overlap..]);
            self.seg_truncated = true;
        } else {
            self.seg_tail.extend_from_slice(active_seg);
            self.seg_truncated = false;
        }
        pending_tail
    }

    /// Stream additional overflow bytes for the current line, harvesting at every `\r`
    /// boundary and whenever the rolling segment tail exceeds `OVERFLOW_TAIL_LIMIT`.
    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut parts = bytes.split(|&b| b == b'\r').peekable();
        while let Some(part) = parts.next() {
            self.append_to_segment(part);
            if parts.peek().is_some() {
                self.harvest_current_segment(true);
                self.reset_segment();
            }
        }
    }

    /// Finalize the current overflowing line and return all harvested anchors + final tail.
    pub(crate) fn finish(&mut self) -> OverflowFinish {
        self.harvest_current_segment(true);
        let out = OverflowFinish {
            anchors: std::mem::take(&mut self.anchors),
            tail: std::mem::take(&mut self.seg_tail),
            had_ansi: self.had_ansi,
            malformed_escape: self.malformed_escape,
            stripped_control: self.stripped_control,
        };
        self.reset_all();
        out
    }

    fn reset_segment(&mut self) {
        self.seg_prefix.clear();
        self.seg_tail.clear();
        self.seg_clean_tail.clear();
        self.seg_clean_tail_start = 0;
        self.tail_prev_char = None;
        self.seg_truncated = false;
        self.two_part.reset();
        self.esc.reset_segment();
        self.gha.reset();
    }

    fn reset_all(&mut self) {
        self.reset_segment();
        self.esc = EscFilter::default();
        self.anchors.clear();
        self.had_ansi = false;
        self.malformed_escape = false;
        self.stripped_control = false;
    }

    fn drain_clean_tail(&mut self, keep: usize) {
        if self.seg_clean_tail.len() <= keep {
            return;
        }
        let mut drop_len = self.seg_clean_tail.len() - keep;
        while drop_len < self.seg_clean_tail.len()
            && !self.seg_clean_tail.is_char_boundary(drop_len)
        {
            drop_len += 1;
        }
        if let Some(prev) = self.seg_clean_tail[..drop_len].chars().next_back() {
            self.tail_prev_char = Some(prev);
        }
        self.seg_clean_tail.drain(..drop_len);
        self.seg_clean_tail_start = self.seg_clean_tail_start.saturating_add(drop_len as u64);
    }

    fn feed_stream_bytes(&mut self, bytes: &[u8], emit: bool) {
        for &b in bytes {
            let seg_prefix = &mut self.seg_prefix;
            let seg_clean_tail = &mut self.seg_clean_tail;
            let two_part = &mut self.two_part;
            let gha = &mut self.gha;
            let anchors = &mut self.anchors;
            self.esc.feed_byte(b, |ch| {
                if seg_prefix.len() + ch.len_utf8() <= OVERFLOW_SEG_PREFIX_BYTES
                    && (!seg_prefix.is_empty() || !ch.is_whitespace())
                {
                    seg_prefix.push(ch);
                }
                seg_clean_tail.push(ch);
                two_part.feed_char(ch, emit);
                if let Some(text) = gha.feed_char(ch)
                    && emit
                    && !seg_prefix_is_warning(seg_prefix)
                {
                    record_overflow_anchor(
                        anchors,
                        HarvestedAnchor {
                            kind: "gha_error",
                            text,
                        },
                    );
                }
            });
        }
    }

    fn append_to_segment(&mut self, part: &[u8]) {
        if part.is_empty() {
            return;
        }
        for chunk in part.chunks(OVERFLOW_TAIL_KEEP) {
            self.feed_stream_bytes(chunk, true);
            self.seg_tail.extend_from_slice(chunk);
            if self.seg_tail.len() > OVERFLOW_TAIL_LIMIT
                || self.seg_clean_tail.len() > OVERFLOW_TAIL_LIMIT
            {
                self.harvest_current_segment(false);
                if self.seg_tail.len() > OVERFLOW_TAIL_KEEP {
                    let mut drop_len = self.seg_tail.len() - OVERFLOW_TAIL_KEEP;
                    let max_nudge = (drop_len + 3).min(self.seg_tail.len());
                    while drop_len < max_nudge
                        && (self.seg_tail[drop_len] & 0b1100_0000) == 0b1000_0000
                    {
                        drop_len += 1;
                    }
                    self.seg_tail.drain(..drop_len);
                }
                self.drain_clean_tail(OVERFLOW_TAIL_KEEP);
                self.seg_truncated = true;
            }
        }
    }

    fn harvest_current_segment(&mut self, is_segment_end: bool) {
        if is_segment_end {
            let seg_prefix = &mut self.seg_prefix;
            let seg_clean_tail = &mut self.seg_clean_tail;
            let two_part = &mut self.two_part;
            let gha = &mut self.gha;
            let anchors = &mut self.anchors;
            self.esc.finish_segment(|ch| {
                seg_clean_tail.push(ch);
                two_part.feed_char(ch, true);
                if let Some(text) = gha.feed_char(ch)
                    && !seg_prefix_is_warning(seg_prefix)
                {
                    record_overflow_anchor(
                        anchors,
                        HarvestedAnchor {
                            kind: "gha_error",
                            text,
                        },
                    );
                }
            });
            if let Some(text) = self.gha.finish()
                && !seg_prefix_is_warning(&self.seg_prefix)
            {
                record_overflow_anchor(
                    &mut self.anchors,
                    HarvestedAnchor {
                        kind: "gha_error",
                        text,
                    },
                );
            }
        }
        self.had_ansi |= self.esc.had_ansi;
        self.malformed_escape |= self.esc.malformed_escape;
        self.stripped_control |= self.esc.stripped_control;

        if self.seg_clean_tail.is_empty() {
            return;
        }
        if self.seg_truncated {
            for anchor in harvest_two_part_truncated(
                &self.seg_prefix,
                &self.two_part,
                &self.seg_clean_tail,
                self.seg_clean_tail_start,
                is_segment_end,
                MAX_OVERFLOW_SNIPPET_BYTES,
            ) {
                record_overflow_anchor(&mut self.anchors, anchor);
            }
        }
        if seg_prefix_is_warning(&self.seg_prefix) {
            return;
        }
        let harvest_text = if self.seg_clean_tail_start == 0 {
            let no_bom = self
                .seg_clean_tail
                .strip_prefix('\u{feff}')
                .unwrap_or(&self.seg_clean_tail);
            strip_gha_timestamp(no_bom)
        } else {
            self.seg_clean_tail.as_str()
        };
        let harvested = harvest_overflow_segment(
            harvest_text,
            self.tail_prev_char,
            is_segment_end,
            MAX_OVERFLOW_SNIPPET_BYTES,
        );
        if !self.seg_truncated {
            for anchor in &harvested {
                self.two_part.clear_count_matches_for_kind(anchor.kind);
            }
        }
        for anchor in harvested {
            record_overflow_anchor(&mut self.anchors, anchor);
        }
    }
}

fn record_overflow_anchor(anchors: &mut Vec<HarvestedAnchor>, candidate: HarvestedAnchor) {
    if candidate.text.trim().is_empty()
        || anchors
            .iter()
            .any(|a| a.kind == candidate.kind && a.text == candidate.text)
    {
        return;
    }
    if anchors.len() < MAX_OVERFLOW_ANCHORS {
        anchors.push(candidate);
    } else {
        anchors[MAX_OVERFLOW_ANCHORS - 2] = anchors[MAX_OVERFLOW_ANCHORS - 1].clone();
        anchors[MAX_OVERFLOW_ANCHORS - 1] = candidate;
    }
}

/// Harvest structured `(kind, snippet)` anchors from a cleaned overflow segment.
pub(crate) fn harvest_overflow_segment(
    cleaned_seg: &str,
    left_prev: Option<char>,
    is_segment_end: bool,
    max_len: usize,
) -> Vec<HarvestedAnchor> {
    let mut out = Vec::new();
    let t_open = cleaned_seg.trim_start();
    if t_open.trim_end().is_empty() {
        return out;
    }
    let init_prev_alnum =
        t_open.len() == cleaned_seg.len() && left_prev.is_some_and(|c| c.is_ascii_alphanumeric());
    let t = if is_segment_end {
        t_open.trim_end()
    } else {
        t_open
    };
    let mut offset = 0usize;
    for _ in 0..16 {
        if offset >= t.len() {
            break;
        }
        let slice = &t[offset..];
        let prev_alnum = if offset == 0 {
            init_prev_alnum
        } else {
            ends_alnum(&t[..offset])
        };
        let Some(matched) = classify_anchor_match_bounded(slice, prev_alnum, is_segment_end) else {
            harvest_embedded_starts(slice, prev_alnum, is_segment_end, max_len, &mut out);
            break;
        };
        if !is_segment_end && (matched.anchor_at_end || matched.span.end >= slice.trim().len()) {
            break;
        }
        out.push(HarvestedAnchor {
            kind: matched.kind,
            text: extract_anchor_snippet(slice, &matched, max_len),
        });
        let lead = slice.len() - slice.trim_start().len();
        let advance = (lead + matched.span.end).max(1);
        offset = next_char_boundary(t, offset.saturating_add(advance));
    }
    out
}

fn ends_alnum(s: &str) -> bool {
    s.chars()
        .next_back()
        .is_some_and(|c| c.is_ascii_alphanumeric())
}

fn harvest_embedded_starts(
    text: &str,
    init_prev_alnum: bool,
    is_segment_end: bool,
    max_len: usize,
    out: &mut Vec<HarvestedAnchor>,
) {
    let mut offset = 0usize;
    while offset < text.len() {
        let Some(rel) = find_embedded_start_offset(&text[offset..]) else {
            break;
        };
        let abs = offset + rel;
        let cand = &text[abs..];
        let prev_alnum = if abs == 0 {
            init_prev_alnum
        } else {
            ends_alnum(&text[..abs])
        };
        if let Some(matched) = classify_anchor_match_bounded(cand, prev_alnum, is_segment_end) {
            if !is_segment_end && (matched.anchor_at_end || matched.span.end >= cand.trim().len()) {
                break;
            }
            out.push(HarvestedAnchor {
                kind: matched.kind,
                text: extract_anchor_snippet(cand, &matched, max_len),
            });
            let advance = matched.span.end.max(1);
            offset = next_char_boundary(text, abs.saturating_add(advance));
        } else {
            offset = next_char_boundary(text, abs + 1);
        }
    }
}

fn find_embedded_start_offset(text: &str) -> Option<usize> {
    const START_PREFIXES: &[&str] = &[
        "error[",
        "error:",
        "##[error]",
        "::error",
        "FAIL [",
        "TIMEOUT [",
        "LEAK [",
        "FAIL ",
        "FAILED ",
        "(fail) ",
        "test result:",
        "test ",
        "Summary [",
        "===",
        "thread '",
        "Traceback (most recent call last):",
        "E       ",
        "UnhandledPromiseRejection",
        "fatal:",
        "Diff in ",
        "Found ",
    ];
    let static_min = START_PREFIXES.iter().filter_map(|p| text.find(p)).min();
    let exc_min = EXCEPTIONS
        .iter()
        .filter_map(|e| {
            let mut pos = 0;
            while let Some(rel) = text[pos..].find(e) {
                let idx = pos + rel;
                if text[idx + e.len()..].starts_with(':') {
                    return Some(idx);
                }
                pos = idx + e.len();
            }
            None
        })
        .min();
    match (static_min, exc_min) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn next_char_boundary(text: &str, mut idx: usize) -> usize {
    if idx >= text.len() {
        return text.len();
    }
    while idx < text.len() && !text.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci_slice::detect::{classify_anchor, classify_anchor_match};

    #[test]
    fn every_classifier_round_trips_through_overflow_snippet_extraction() {
        let pad = "z".repeat(600);
        let spaces = " ".repeat(600);
        let samples = vec![
            (format!("error[E0308]: {pad} tail"), "cargo_error"),
            (format!("error: {pad} tail"), "cargo_error"),
            (format!("##[error]{pad} boom"), "gha_error"),
            (format!("::error file=a.rs::{pad}"), "gha_error"),
            (
                format!("prefix {pad} Process completed with exit code 1."),
                "gha_error",
            ),
            (
                format!("Process completed with exit code {spaces}1."),
                "gha_error",
            ),
            (format!("FAIL [ 0.1s] {pad} my_test"), "test_failure"),
            (format!("TIMEOUT [ 1s] {pad} my_test"), "test_failure"),
            (format!("LEAK [ 1s] {pad} my_test"), "test_failure"),
            (format!("test my_case_{pad} ... FAILED"), "test_failure"),
            (
                format!("test result: {pad} 0 passed; 1 failed"),
                "test_failure",
            ),
            (
                format!("Summary [1s] {pad} 1 passed, 2 failed"),
                "test_failure",
            ),
            (format!("=== {pad} 1 failed in 1s ==="), "test_failure"),
            (
                format!("tests/a.py::case_{pad} FAILED [100%]"),
                "test_failure",
            ),
            (
                format!("thread 'worker_{pad}' panicked at src/lib.rs:9:1: boom"),
                "rust_panic",
            ),
            (format!("prefix {pad} fatal error LNK1104 bad"), "win_error"),
            (
                format!("prefix {pad} error LNK2019 unresolved"),
                "win_error",
            ),
            (format!("prefix {pad} error C2065 undeclared"), "win_error"),
            (format!("prefix {pad} ERROR_SHARING_VIOLATION"), "win_error"),
            (format!("prefix {pad} os error 32"), "win_error"),
            (format!("prefix {pad} error TS2322 bad type"), "ts_error"),
            (format!("AssertionError: {pad} bad"), "py_error"),
            (
                format!("prefix {pad} undefined reference to `foo`"),
                "generic_error",
            ),
            (format!("prefix {pad} ld: error: bad"), "generic_error"),
            (
                format!("prefix {pad} Segmentation fault (core dumped)"),
                "generic_error",
            ),
            (format!("prefix {pad} SIGSEGV"), "generic_error"),
            (format!("prefix {pad} exit status: 139"), "generic_error"),
            (format!("Found {pad} 2 errors in src/a.ts"), "generic_error"),
        ];
        for (line, expected_kind) in samples {
            let matched = classify_anchor_match(&line)
                .unwrap_or_else(|| panic!("failed to classify {expected_kind}: {line}"));
            assert_eq!(matched.kind, expected_kind);
            let snippet = extract_anchor_snippet(&line, &matched, 512);
            assert!(
                snippet.len() <= 512,
                "{expected_kind} snippet exceeded 512B: {}",
                snippet.len()
            );
            assert_eq!(
                classify_anchor(&snippet),
                Some(expected_kind),
                "snippet did not preserve {expected_kind}: snippet={snippet:?}"
            );
        }
    }

    #[test]
    fn overflow_tracker_preserves_long_two_part_anchors_across_rolling_drains() {
        let mut tracker = OverflowTracker::default();
        tracker.start_from_line_buf(&vec![b'x'; 16_384]);
        let mut body = Vec::new();
        body.extend_from_slice(b"\rtest ");
        body.extend_from_slice(&vec![b'x'; 6_000]);
        body.extend_from_slice(b" ... FAILED");
        tracker.feed(&body);
        let done = tracker.finish();
        assert!(
            done.anchors
                .iter()
                .any(|a| a.kind == "test_failure" && a.text.contains(" ... FAILED")),
            "anchors={:?}",
            done.anchors
        );
    }
}
