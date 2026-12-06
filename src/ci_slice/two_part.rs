//! O(1)-memory streaming matcher for embedded non-GHA two-part anchors with strict byte ordering.

use super::{
    ansi::strip_gha_timestamp,
    detect::{AnchorMatch, is_warning_start},
    envelope::truncate_utf8,
    overflow::HarvestedAnchor,
    overflow_stream::advance_match,
};

const MAX_TWO_PART_CAPTURE: usize = 48;
const MAX_COUNT_SIG_DIGITS: usize = 16;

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

#[derive(Clone, Copy, Default)]
struct TokenRecord {
    start_pos: u64,
    is_positive_int: bool,
    sig: [u8; MAX_COUNT_SIG_DIGITS],
    sig_len: u8,
    sig_clipped: bool,
}

impl TokenRecord {
    fn format_count(&self, kw: &'static str) -> String {
        let sig = std::str::from_utf8(&self.sig[..self.sig_len as usize]).unwrap_or("1");
        if self.sig_clipped {
            format!("{sig}... {kw} (digits clipped)")
        } else {
            format!("{sig} {kw}")
        }
    }
}

#[derive(Clone)]
struct CountMatch {
    rendered: String,
}

#[derive(Default)]
struct StreamTokenState {
    in_token: bool,
    curr_start: u64,
    curr_all_digits: bool,
    curr_has_nonzero: bool,
    curr_word: [u8; 8],
    curr_word_len: u8,
    curr_total_len: u8,
    curr_sig: [u8; MAX_COUNT_SIG_DIGITS],
    curr_sig_len: u8,
    curr_sig_clipped: bool,
    prev: Option<TokenRecord>,
}

impl StreamTokenState {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn push_alnum(&mut self, byte: u8, start_pos: u64) {
        let is_digit = byte.is_ascii_digit();
        if !self.in_token {
            self.in_token = true;
            self.curr_start = start_pos;
            self.curr_all_digits = is_digit;
            self.curr_has_nonzero = is_digit && byte != b'0';
            self.curr_word[0] = byte;
            self.curr_word_len = 1;
            self.curr_total_len = 1;
            self.curr_sig_len = 0;
            self.curr_sig_clipped = false;
            if self.curr_has_nonzero {
                self.curr_sig[0] = byte;
                self.curr_sig_len = 1;
            }
            return;
        }
        self.curr_all_digits &= is_digit;
        if is_digit && byte != b'0' {
            self.curr_has_nonzero = true;
        }
        if (self.curr_word_len as usize) < self.curr_word.len() {
            self.curr_word[self.curr_word_len as usize] = byte;
            self.curr_word_len += 1;
        }
        self.curr_total_len = self.curr_total_len.saturating_add(1);
        if self.curr_all_digits && self.curr_has_nonzero {
            if (self.curr_sig_len as usize) < self.curr_sig.len() {
                self.curr_sig[self.curr_sig_len as usize] = byte;
                self.curr_sig_len += 1;
            } else {
                self.curr_sig_clipped = true;
            }
        }
    }

    fn current_keyword(&self) -> Option<&'static str> {
        if !self.in_token {
            return None;
        }
        let len = self.curr_total_len as usize;
        if len == 6 && self.curr_word[..6].eq_ignore_ascii_case(b"failed") {
            return Some("failed");
        }
        if len == 5 && self.curr_word[..5].eq_ignore_ascii_case(b"error") {
            return Some("error");
        }
        if len == 6 && self.curr_word[..6].eq_ignore_ascii_case(b"errors") {
            return Some("errors");
        }
        None
    }

    fn finish_token(&mut self) -> Option<(TokenRecord, &'static str)> {
        if !self.in_token {
            return None;
        }
        let matched = self
            .current_keyword()
            .and_then(|kw| self.prev.filter(|p| p.is_positive_int).map(|p| (p, kw)));
        self.prev = Some(TokenRecord {
            start_pos: self.curr_start,
            is_positive_int: self.curr_all_digits && self.curr_has_nonzero,
            sig: self.curr_sig,
            sig_len: self.curr_sig_len,
            sig_clipped: self.curr_sig_clipped,
        });
        self.in_token = false;
        matched
    }
}

/// O(1)-memory streaming matcher for embedded non-GHA two-part anchor starts.
/// Tracks the exact cleaned-stream UTF-8 byte offset (`stream_pos`) so every captured
/// prefix records the byte offset immediately after its match (`end_pos`), and tracks
/// preceding ASCII-alnum token integer status across rolling tail drains.
#[derive(Default)]
pub(crate) struct TwoPartTracker {
    stream_pos: u64,
    prev_non_ws: bool,
    matched: [u8; 7],
    captured: [Option<CapturedPrefix>; 7],
    tokens: StreamTokenState,
    count_matches: [Option<CountMatch>; 4],
}

impl TwoPartTracker {
    pub(crate) fn reset(&mut self) {
        self.stream_pos = 0;
        self.prev_non_ws = false;
        self.matched = [0; 7];
        self.captured = Default::default();
        self.tokens.reset();
        self.count_matches = Default::default();
    }

    pub(crate) fn clear_count_matches_for_kind(&mut self, kind: &str) {
        match kind {
            "test_failure" => {
                self.count_matches[0] = None;
                self.count_matches[1] = None;
                self.count_matches[2] = None;
            }
            "generic_error" => {
                self.count_matches[3] = None;
            }
            _ => {}
        }
    }

    pub(crate) fn feed_char(&mut self, ch: char, record_count_matches: bool) {
        let ch_start = self.stream_pos;
        self.stream_pos = self.stream_pos.saturating_add(ch.len_utf8() as u64);
        if ch.is_ascii_alphanumeric() {
            self.tokens.push_alnum(ch as u8, ch_start);
        } else if let Some((prev, kw)) = self.tokens.finish_token()
            && record_count_matches
        {
            self.record_count_match(prev, kw);
        }
        for (i, pat) in TWO_PART_PATTERNS.iter().enumerate() {
            if let Some(cap) = &mut self.captured[i] {
                if cap.text.len() + ch.len_utf8() <= MAX_TWO_PART_CAPTURE {
                    cap.text.push(ch);
                }
            } else if ch.is_ascii() {
                let next = if i == 6 {
                    advance_match(pat, self.matched[i] as usize, ch as u8)
                } else {
                    let cur = self.matched[i] as usize;
                    if cur > 0 && pat[cur] == ch as u8 {
                        cur + 1
                    } else if !self.prev_non_ws && pat[0] == ch as u8 {
                        1
                    } else {
                        0
                    }
                };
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
        if !(ch == '\u{feff}' && ch_start == 0) {
            self.prev_non_ws = !ch.is_whitespace();
        }
    }

    fn record_count_match(&mut self, prev: TokenRecord, kw: &'static str) {
        let indices: &[usize] = if kw == "failed" { &[2, 3, 4] } else { &[5] };
        for &idx in indices {
            if let Some(cap) = &self.captured[idx]
                && prev.start_pos >= cap.end_pos
                && self.count_matches[idx - 2].is_none()
            {
                self.count_matches[idx - 2] = Some(CountMatch {
                    rendered: prev.format_count(kw),
                });
            }
        }
    }

    fn count_match_for(&self, idx: usize, is_segment_end: bool) -> Option<(&str, String)> {
        let cap = self.captured[idx].as_ref()?;
        if let Some(m) = &self.count_matches[idx - 2] {
            return Some((cap.text.trim_end(), m.rendered.clone()));
        }
        if is_segment_end
            && let Some(kw) = self.tokens.current_keyword()
            && ((idx <= 4 && kw == "failed") || (idx == 5 && kw != "failed"))
            && let Some(prev) = self.tokens.prev
            && prev.is_positive_int
            && prev.start_pos >= cap.end_pos
        {
            return Some((cap.text.trim_end(), prev.format_count(kw)));
        }
        None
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
    let mut push = |kind, text| out.push(HarvestedAnchor { kind, text });
    for idx in [2, 3, 4] {
        if let Some((head, tail)) = two_part.count_match_for(idx, is_segment_end) {
            push(
                "test_failure",
                join_bounded_parts(head, " ... ", &tail, max_len),
            );
        }
    }
    if let Some((head, tail)) = two_part.count_match_for(5, is_segment_end) {
        push(
            "generic_error",
            join_bounded_parts(head, " ... ", &tail, max_len),
        );
    }
    let tail_t = tail_text.trim_end();
    if tail_t.trim().is_empty() {
        return out;
    }
    if is_segment_end
        && let Some((head, end_pos)) = two_part.captured(0)
        && let Some(after) = tail_after_prefix(tail_t, tail_start_pos, end_pos)
        && after.ends_with(" ... FAILED")
    {
        push(
            "test_failure",
            join_bounded_parts(head, "...", " ... FAILED", max_len),
        );
    }
    if let Some((head, end_pos)) = two_part.captured(1)
        && let Some(after) = tail_after_prefix(tail_t, tail_start_pos, end_pos)
        && let Some(pos) = after.find(" panicked at ")
    {
        push(
            "rust_panic",
            join_bounded_parts(head, "...'", &after[pos..], max_len),
        );
    }
    if let Some((_, end_pos)) = two_part.captured(6)
        && let Some(after) = tail_after_prefix(tail_t, tail_start_pos, end_pos)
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
                tracker.feed_char(ch, true);
            }
            let anchors = harvest_two_part_truncated("", &tracker, sample, 0, true, 512);
            assert!(
                anchors.is_empty(),
                "must not fabricate reversed anchor for {sample:?}: {anchors:?}"
            );
        }
    }

    #[test]
    fn two_part_tracker_preserves_preceding_token_status_across_drained_tails() {
        let pad_spaces = " ".repeat(6_000);
        for zero_or_non_int in [
            format!("Summary [0{pad_spaces}failed"),
            format!("Summary [1s] 0{pad_spaces}failed"),
            format!("Summary [1s] foo{pad_spaces}failed"),
            format!("1 ==={pad_spaces}failed"),
            format!("Summary [1s] {}1 failed", "a".repeat(6_000)),
            format!("Found 0{pad_spaces}errors"),
        ] {
            let mut tracker = TwoPartTracker::default();
            for ch in zero_or_non_int.chars() {
                tracker.feed_char(ch, true);
            }
            let tail = &zero_or_non_int[zero_or_non_int.len() - 2048..];
            let tail_start = (zero_or_non_int.len() - 2048) as u64;
            let anchors = harvest_two_part_truncated("", &tracker, tail, tail_start, true, 512);
            assert!(
                anchors.is_empty(),
                "must not match non-positive drained count: {anchors:?}"
            );
        }

        for (positive, expected_kind) in [
            (format!("Summary [1s] 1{pad_spaces}failed"), "test_failure"),
            (
                format!("Summary [1s] 1{} failed", "0".repeat(6_000)),
                "test_failure",
            ),
            (format!("Found 2{pad_spaces}errors"), "generic_error"),
        ] {
            let mut tracker = TwoPartTracker::default();
            for ch in positive.chars() {
                tracker.feed_char(ch, true);
            }
            let tail = &positive[positive.len() - 2048..];
            let tail_start = (positive.len() - 2048) as u64;
            let anchors = harvest_two_part_truncated("", &tracker, tail, tail_start, true, 512);
            assert_eq!(anchors.len(), 1, "anchors={anchors:?}");
            assert_eq!(anchors[0].kind, expected_kind);
        }
    }

    #[test]
    fn two_part_tracker_marks_clipped_large_counts_explicitly() {
        let pad_spaces = " ".repeat(6_000);
        for (sample, expected_kind, expected_sub, forbidden_sub) in [
            (
                format!("Summary [{pad_spaces}1234567890123456 failed"),
                "test_failure",
                "1234567890123456 failed",
                "digits clipped",
            ),
            (
                format!("Summary [{pad_spaces}123456789012345678901234567890 failed"),
                "test_failure",
                "1234567890123456... failed (digits clipped)",
                "1234567890123456 failed",
            ),
            (
                format!("Summary [{pad_spaces}12345678901234567 failed "),
                "test_failure",
                "1234567890123456... failed (digits clipped)",
                "1234567890123456 failed",
            ),
            (
                format!("Summary [{pad_spaces}0000000000000000000001 failed"),
                "test_failure",
                " 1 failed",
                "digits clipped",
            ),
            (
                format!("Found {pad_spaces}123456789012345678901234567890 errors"),
                "generic_error",
                "1234567890123456... errors (digits clipped)",
                "1234567890123456 errors",
            ),
        ] {
            let mut tracker = TwoPartTracker::default();
            for ch in sample.chars() {
                tracker.feed_char(ch, true);
            }
            let tail = &sample[sample.len() - 2048..];
            let tail_start = (sample.len() - 2048) as u64;
            let anchors = harvest_two_part_truncated("", &tracker, tail, tail_start, true, 512);
            assert_eq!(anchors.len(), 1, "anchors={anchors:?}");
            assert_eq!(anchors[0].kind, expected_kind);
            assert!(
                anchors[0].text.contains(expected_sub),
                "expected {expected_sub:?} in {:?}",
                anchors[0].text
            );
            assert!(
                !anchors[0].text.contains(forbidden_sub),
                "unexpected {forbidden_sub:?} in {:?}",
                anchors[0].text
            );
            assert_eq!(
                crate::ci_slice::detect::classify_anchor(&anchors[0].text),
                Some(expected_kind),
                "clipped anchor must round-trip: {:?}",
                anchors[0].text
            );
        }
    }
}
