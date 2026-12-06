//! Bounded-memory overflow tracker and structured failure-anchor harvester.
//!
//! Preserves pre-classified `(kind, text)` pairs directly from overflow segments so
//! truncation or trimming never loses an already-identified anchor, and carries both
//! the bounded head (256 B) and rolling tail (2–4 KiB) of every `\r`-delimited segment
//! so two-part anchors survive arbitrarily long middle padding.

use super::{
    ansi::clean_single_segment,
    detect::{AnchorMatch, EXCEPTIONS, classify_anchor_match},
    envelope::truncate_utf8,
};

const OVERFLOW_BOUNDARY_OVERLAP: usize = 128;
const OVERFLOW_SEG_HEAD_BYTES: usize = 256;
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
}

#[derive(Default)]
pub(crate) struct OverflowTracker {
    seg_head: Vec<u8>,
    seg_tail: Vec<u8>,
    seg_truncated: bool,
    head_from_line_buf: bool,
    anchors: Vec<HarvestedAnchor>,
    had_ansi: bool,
    malformed_escape: bool,
}

impl OverflowTracker {
    /// Initialize overflow state from the 16 KiB `line_buf`, capturing the head and
    /// trailing boundary overlap of the active CR segment.
    pub(crate) fn start_from_line_buf(&mut self, line_buf: &[u8]) {
        self.reset_all();
        let active_seg = match line_buf.iter().rposition(|&b| b == b'\r') {
            Some(pos) => &line_buf[pos + 1..],
            None => line_buf,
        };
        let head_src = trim_leading_ascii_ws(active_seg);
        let head_len = head_src.len().min(OVERFLOW_SEG_HEAD_BYTES);
        self.seg_head.extend_from_slice(&head_src[..head_len]);
        self.head_from_line_buf = true;
        if active_seg.len() > OVERFLOW_BOUNDARY_OVERLAP {
            let overlap = active_seg.len() - OVERFLOW_BOUNDARY_OVERLAP;
            self.seg_tail.extend_from_slice(&active_seg[overlap..]);
            self.seg_truncated = true;
        } else {
            self.seg_tail.extend_from_slice(active_seg);
            self.seg_truncated = false;
        }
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
                self.harvest_current_segment();
                self.reset_segment();
            }
        }
    }

    /// Finalize the current overflowing line and return all harvested anchors + final tail.
    pub(crate) fn finish(&mut self) -> OverflowFinish {
        self.harvest_current_segment();
        let out = OverflowFinish {
            anchors: std::mem::take(&mut self.anchors),
            tail: std::mem::take(&mut self.seg_tail),
            had_ansi: self.had_ansi,
            malformed_escape: self.malformed_escape,
        };
        self.reset_all();
        out
    }

    fn reset_segment(&mut self) {
        self.seg_head.clear();
        self.seg_tail.clear();
        self.seg_truncated = false;
        self.head_from_line_buf = false;
    }

    fn reset_all(&mut self) {
        self.reset_segment();
        self.anchors.clear();
        self.had_ansi = false;
        self.malformed_escape = false;
    }

    fn append_to_segment(&mut self, part: &[u8]) {
        if part.is_empty() {
            return;
        }
        if self.seg_head.len() < OVERFLOW_SEG_HEAD_BYTES {
            let src = if self.seg_head.is_empty() {
                trim_leading_ascii_ws(part)
            } else {
                part
            };
            let need = OVERFLOW_SEG_HEAD_BYTES - self.seg_head.len();
            let take = need.min(src.len());
            self.seg_head.extend_from_slice(&src[..take]);
        }
        for chunk in part.chunks(OVERFLOW_TAIL_KEEP) {
            self.seg_tail.extend_from_slice(chunk);
            if self.seg_tail.len() > OVERFLOW_TAIL_LIMIT {
                self.harvest_current_segment();
                let mut drop_len = self.seg_tail.len() - OVERFLOW_TAIL_KEEP;
                let max_nudge = (drop_len + 3).min(self.seg_tail.len());
                while drop_len < max_nudge && (self.seg_tail[drop_len] & 0b1100_0000) == 0b1000_0000
                {
                    drop_len += 1;
                }
                self.seg_tail.drain(..drop_len);
                self.seg_truncated = true;
            }
        }
    }

    fn harvest_current_segment(&mut self) {
        if self.seg_tail.is_empty() {
            return;
        }
        let tail_lossy = String::from_utf8_lossy(&self.seg_tail);
        let tail_clean = clean_single_segment(&tail_lossy);
        self.had_ansi |= tail_clean.had_ansi;
        self.malformed_escape |= tail_clean.malformed_escape;

        if self.seg_truncated && !self.seg_head.is_empty() {
            let head_lossy = String::from_utf8_lossy(&self.seg_head);
            let head_clean = clean_single_segment(&head_lossy);
            self.had_ansi |= head_clean.had_ansi;
            self.malformed_escape |= head_clean.malformed_escape;
            if !self.head_from_line_buf || classify_anchor_match(&head_clean.text).is_none() {
                let combined = format!("{} {}", head_clean.text, tail_clean.text);
                for anchor in harvest_overflow_segment(&combined, MAX_OVERFLOW_SNIPPET_BYTES) {
                    record_overflow_anchor(&mut self.anchors, anchor);
                }
            }
        }

        for anchor in harvest_overflow_segment(&tail_clean.text, MAX_OVERFLOW_SNIPPET_BYTES) {
            record_overflow_anchor(&mut self.anchors, anchor);
        }
    }
}

fn trim_leading_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if matches!(b, b' ' | b'\t') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    bytes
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

/// Extract a UTF-8-safe `<= max_len` snippet from an already-classified anchor line,
/// preserving both parts of two-part/end-anchored matches.
pub(crate) fn extract_anchor_snippet(
    cleaned: &str,
    matched: &AnchorMatch,
    max_len: usize,
) -> String {
    let t = cleaned.trim();
    if t.len() <= max_len {
        return t.to_owned();
    }
    if matched.anchor_at_end {
        let suffix = &t[matched.span.start..matched.span.end];
        let sep = "...";
        let head_budget = max_len.saturating_sub(suffix.len() + sep.len());
        let (head, _) = truncate_utf8(t, head_budget.min(matched.span.start));
        return format!("{head}{sep}{suffix}");
    }
    if let Some(req) = matched.required_prefix.clone() {
        let (first, second) = if req.start <= matched.span.start {
            (req, matched.span.clone())
        } else {
            (matched.span.clone(), req)
        };
        if second.end <= first.start + max_len {
            let (slice, _) = truncate_utf8(&t[first.start..], max_len);
            return slice.trim().to_owned();
        }
        let sep = if matched.kind == "rust_panic" {
            "...'"
        } else if t[first.end..second.start].trim().is_empty() {
            if t[first.start..first.end].ends_with(' ') {
                ""
            } else {
                " "
            }
        } else {
            " ... "
        };
        let first_len = first.end - first.start;
        let second_len = second.end - second.start;
        let tail_min = second_len.min(max_len.saturating_sub(sep.len() + first_len));
        let head_max = max_len.saturating_sub(sep.len() + tail_min);
        let head_budget = first_len
            .max(64.min(max_len / 4))
            .min(head_max)
            .min(second.start - first.start);
        let (head_raw, _) = truncate_utf8(&t[first.start..], head_budget);
        let head = if head_raw.trim_end().len() >= first_len {
            head_raw.trim_end()
        } else {
            &t[first.start..first.end]
        };
        let tail_budget = max_len.saturating_sub(head.len() + sep.len());
        let (tail, _) = truncate_utf8(&t[second.start..], tail_budget);
        return format!("{head}{sep}{tail}");
    }
    let (slice, _) = truncate_utf8(&t[matched.span.start..], max_len);
    slice.trim().to_owned()
}

/// Harvest structured `(kind, snippet)` anchors from a cleaned overflow segment.
pub(crate) fn harvest_overflow_segment(cleaned_seg: &str, max_len: usize) -> Vec<HarvestedAnchor> {
    let mut out = Vec::new();
    let t = cleaned_seg.trim();
    if t.is_empty() {
        return out;
    }
    let mut offset = 0usize;
    for _ in 0..16 {
        if offset >= t.len() {
            break;
        }
        let slice = &t[offset..];
        let Some(matched) = classify_anchor_match(slice) else {
            harvest_embedded_starts(slice, max_len, &mut out);
            break;
        };
        out.push(HarvestedAnchor {
            kind: matched.kind,
            text: extract_anchor_snippet(slice, &matched, max_len),
        });
        let advance = matched.span.end.max(1);
        offset = next_char_boundary(t, offset.saturating_add(advance));
    }
    out
}

fn harvest_embedded_starts(text: &str, max_len: usize, out: &mut Vec<HarvestedAnchor>) {
    let mut offset = 0usize;
    while offset < text.len() {
        let Some(rel) = find_embedded_start_offset(&text[offset..]) else {
            break;
        };
        let abs = offset + rel;
        let cand = &text[abs..];
        if let Some(matched) = classify_anchor_match(cand) {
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
    use crate::ci_slice::detect::classify_anchor;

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
