//! Bounded-memory incremental line scanner with boundary-overlap overflow scanning.

use super::{
    Anchor, HARD_MAX_SLICE_LINES, RetainedLine, ScanOutput,
    ansi::{clean_line, clean_line_segments},
    cargo_json::{CargoJsonTracker, CargoLineResult},
    check_deadline,
    detect::{
        classify_anchor, extract_anchor_snippet, find_embedded_anchor_offset, is_noise_line,
        is_warning_continuation, is_warning_start,
    },
    envelope::truncate_utf8,
    green::is_green_signal,
    hints::HintExtractor,
    sha256::Sha256,
};
use std::{collections::VecDeque, io, time::Instant};

const MAX_RAW_LINE_BYTES: usize = 16 * 1024;
const MAX_RETAINED_LINE_BYTES: usize = 1024;
const OVERFLOW_BOUNDARY_OVERLAP: usize = 128;
const OVERFLOW_TAIL_LIMIT: usize = 4 * 1024;
const OVERFLOW_TAIL_KEEP: usize = 2 * 1024;
const MAX_OVERFLOW_ANCHORS: usize = 4;
const MAX_REPORTED_ANCHORS: usize = 16;
const MAX_ANCHOR_TEXT_BYTES: usize = 200;
const MAX_RETAINED_HEAD: usize = 400;
const MAX_RETAINED_TAIL: usize = 120;
const CONTEXT_BEFORE: usize = 4;
const CONTEXT_AFTER: usize = 14;

#[derive(Default)]
pub(crate) struct Scanner {
    max_stream_bytes: usize,
    sha: Sha256,
    input_bytes: usize,
    input_lines: usize,
    non_ws_lines: usize,
    line_buf: Vec<u8>,
    overflow_tail: Vec<u8>,
    overflow_anchors: Vec<String>,
    cur_line_overflow: bool,
    stream_capped: bool,
    line_capped: bool,
    retained_line_clipped: bool,
    ansi_stripped: bool,
    malformed_escape: bool,
    cargo: CargoJsonTracker,
    hints: HintExtractor,
    anchors: Vec<Anchor>,
    pre_context: VecDeque<RetainedLine>,
    retained_head: Vec<RetainedLine>,
    retained_tail: VecDeque<RetainedLine>,
    retained_dropped: usize,
    last_retained_line: usize,
    post_context_left: usize,
    green_tail: VecDeque<RetainedLine>,
    unknown_tail: VecDeque<RetainedLine>,
    completed_clean: bool,
    in_warning_block: bool,
    unexplained_lines: usize,
}

impl Scanner {
    pub(crate) fn new(max_stream_bytes: usize) -> Self {
        Self {
            max_stream_bytes,
            line_buf: Vec::with_capacity(512),
            pre_context: VecDeque::with_capacity(CONTEXT_BEFORE + 1),
            green_tail: VecDeque::with_capacity(4),
            unknown_tail: VecDeque::with_capacity(HARD_MAX_SLICE_LINES + 1),
            ..Self::default()
        }
    }

    pub(crate) fn feed_chunk(&mut self, chunk: &[u8], deadline: Instant) -> io::Result<bool> {
        let remaining = self.max_stream_bytes.saturating_sub(self.input_bytes);
        let (slice, capped) = if chunk.len() > remaining {
            (&chunk[..remaining], true)
        } else {
            (chunk, false)
        };
        self.sha.update(slice);
        self.input_bytes += slice.len();
        self.stream_capped |= capped;

        let mut start = 0usize;
        for (idx, &byte) in slice.iter().enumerate() {
            if byte == b'\n' {
                self.append_line_bytes(&slice[start..idx]);
                self.flush_line();
                if self.input_lines.is_multiple_of(1024) {
                    check_deadline(deadline)?;
                }
                start = idx + 1;
            }
        }
        if start < slice.len() {
            self.append_line_bytes(&slice[start..]);
        }
        Ok(capped)
    }

    fn append_line_bytes(&mut self, mut bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if !self.cur_line_overflow {
            let room = MAX_RAW_LINE_BYTES.saturating_sub(self.line_buf.len());
            if bytes.len() <= room {
                self.line_buf.extend_from_slice(bytes);
                return;
            }
            self.line_buf.extend_from_slice(&bytes[..room]);
            bytes = &bytes[room..];
            self.cur_line_overflow = true;
            self.line_capped = true;
            // P1-4: carry 128-byte boundary overlap so markers straddling 16 KiB are detected.
            let overlap = self
                .line_buf
                .len()
                .saturating_sub(OVERFLOW_BOUNDARY_OVERLAP);
            self.overflow_tail
                .extend_from_slice(&self.line_buf[overlap..]);
        }
        for part in bytes.chunks(OVERFLOW_TAIL_KEEP) {
            self.overflow_tail.extend_from_slice(part);
            if self.overflow_tail.len() > OVERFLOW_TAIL_LIMIT {
                self.harvest_overflow_anchors();
                let drop_len = self.overflow_tail.len() - OVERFLOW_TAIL_KEEP;
                self.overflow_tail.drain(..drop_len);
            }
        }
    }

    fn harvest_overflow_anchors(&mut self) {
        if self.overflow_tail.is_empty() {
            return;
        }
        let lossy = String::from_utf8_lossy(&self.overflow_tail);
        for cr_seg in lossy.split('\r') {
            let cleaned_seg = clean_line(cr_seg).text;
            if classify_anchor(&cleaned_seg).is_some() {
                // P1-3: center the 512B snippet on the matched marker so reclassification keeps it.
                let snippet = extract_anchor_snippet(&cleaned_seg, 512);
                record_overflow_anchor(&mut self.overflow_anchors, &snippet);
                continue;
            }
            let mut offset = 0usize;
            while offset < cr_seg.len() {
                let Some(rel) = find_embedded_anchor_offset(&cr_seg[offset..]) else {
                    break;
                };
                let abs = offset + rel;
                let (snippet, _) = truncate_utf8(&cr_seg[abs..], 512);
                record_overflow_anchor(&mut self.overflow_anchors, snippet.trim());
                offset = abs + cr_seg[abs..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }

    fn flush_line(&mut self) {
        self.input_lines += 1;
        let line_no = self.input_lines;
        let had_overflow = self.cur_line_overflow;
        self.cur_line_overflow = false;
        if had_overflow {
            self.harvest_overflow_anchors();
        }
        let overflow_tail = std::mem::take(&mut self.overflow_tail);
        let overflow_anchors = std::mem::take(&mut self.overflow_anchors);

        if self.line_buf.is_empty() && !had_overflow {
            self.handle_blank_line(line_no);
            return;
        }

        let cargo_res = if !had_overflow {
            self.cargo.feed_raw_line(line_no, &self.line_buf)
        } else if self
            .line_buf
            .iter()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\r'))
            == Some(&b'{')
        {
            self.cargo.feed_raw_line(line_no, b"{")
        } else {
            CargoLineResult::PlainText
        };

        let cleaned = {
            let raw = String::from_utf8_lossy(&self.line_buf);
            clean_line_segments(&raw)
        };
        self.line_buf.clear();
        self.ansi_stripped |= cleaned.had_ansi;
        self.malformed_escape |= cleaned.malformed_escape;

        if self.handle_cargo_result(line_no, cargo_res, &cleaned.segments) {
            self.process_overflow_segments(line_no, &overflow_anchors, &overflow_tail);
            return;
        }
        for seg in cleaned.segments {
            self.process_plain_segment(line_no, seg);
        }
        self.process_overflow_segments(line_no, &overflow_anchors, &overflow_tail);
    }

    fn process_overflow_segments(&mut self, line_no: usize, anchors: &[String], tail: &[u8]) {
        for raw_anchor in anchors {
            let cleaned = clean_line_segments(raw_anchor);
            self.ansi_stripped |= cleaned.had_ansi;
            self.malformed_escape |= cleaned.malformed_escape;
            for seg in cleaned.segments {
                self.process_plain_segment(line_no, seg);
            }
        }
        if anchors.is_empty() && !tail.is_empty() {
            let lossy = String::from_utf8_lossy(tail);
            let cleaned = clean_line_segments(&lossy);
            self.ansi_stripped |= cleaned.had_ansi;
            self.malformed_escape |= cleaned.malformed_escape;
            for seg in cleaned.segments {
                let (capped, _) = truncate_utf8(&seg, 512);
                if !capped.trim().is_empty() {
                    self.process_plain_segment(line_no, capped.to_owned());
                }
            }
        }
    }

    fn handle_blank_line(&mut self, line_no: usize) {
        if self.post_context_left > 0 {
            self.post_context_left -= 1;
            if self
                .retained_head
                .last()
                .is_some_and(|l| !l.text.is_empty())
            {
                self.push_retained(RetainedLine::plain(line_no, String::new()));
            }
        }
    }

    fn handle_cargo_result(
        &mut self,
        line_no: usize,
        res: CargoLineResult,
        segments: &[String],
    ) -> bool {
        match res {
            CargoLineResult::PlainText => false,
            CargoLineResult::BenignJson => {
                self.non_ws_lines += 1;
                true
            }
            CargoLineResult::FailureJson {
                rendered_lines,
                anchor_text,
                priority,
            } => {
                self.non_ws_lines += 1;
                self.completed_clean = false;
                self.push_anchor("cargo_json_error", line_no, &anchor_text);
                for (i, rline) in rendered_lines.into_iter().enumerate() {
                    let capped = self.cap_retained(rline);
                    self.push_retained(RetainedLine {
                        line_no,
                        text: capped,
                        priority: if i == 0 { priority } else { 0 },
                    });
                }
                true
            }
            CargoLineResult::UnknownOrMalformedJson => {
                self.non_ws_lines += 1;
                self.completed_clean = false;
                self.unexplained_lines += 1;
                let text = self.cap_retained(segments.first().cloned().unwrap_or_default());
                let item = RetainedLine {
                    line_no,
                    text,
                    priority: 2,
                };
                self.push_retained(item.clone());
                push_ring(&mut self.unknown_tail, item.clone(), HARD_MAX_SLICE_LINES);
                push_ring(&mut self.pre_context, item, CONTEXT_BEFORE);
                true
            }
        }
    }

    fn process_plain_segment(&mut self, line_no: usize, text: String) {
        if text.trim().is_empty() {
            self.handle_blank_line(line_no);
            return;
        }
        self.non_ws_lines += 1;
        if let Some(kind) = classify_anchor(&text) {
            self.handle_anchor_line(kind, line_no, text);
            return;
        }
        if self.post_context_left > 0 {
            self.post_context_left -= 1;
            self.hints.feed_line(&text);
            if !is_noise_line(&text) {
                let capped = self.cap_retained(text.clone());
                self.push_retained(RetainedLine::plain(line_no, capped));
            }
        }
        self.classify_non_anchor(line_no, text);
    }

    fn handle_anchor_line(&mut self, kind: &'static str, line_no: usize, text: String) {
        self.in_warning_block = false;
        self.completed_clean = false;
        self.push_anchor(kind, line_no, text.trim());
        let pending: Vec<RetainedLine> = self.pre_context.drain(..).collect();
        for prev in pending {
            if prev.line_no > self.last_retained_line {
                self.hints.feed_line(&prev.text);
                self.push_retained(prev);
            }
        }
        self.hints.feed_line(&text);
        let capped = self.cap_retained(text);
        self.push_retained(RetainedLine {
            line_no,
            text: capped,
            priority: 3,
        });
        self.post_context_left = CONTEXT_AFTER;
    }

    /// P0-1: classify the FULL bounded line BEFORE shortening it to 1 KiB for retention.
    fn classify_non_anchor(&mut self, line_no: usize, text: String) {
        if is_warning_start(&text) {
            self.in_warning_block = true;
            self.completed_clean = false;
            let item = RetainedLine::plain(line_no, self.cap_retained(text));
            push_ring(&mut self.unknown_tail, item, HARD_MAX_SLICE_LINES);
        } else if is_green_signal(&text) {
            self.in_warning_block = false;
            self.completed_clean = true;
            let item = RetainedLine::plain(line_no, self.cap_retained(text));
            push_ring(&mut self.green_tail, item.clone(), 3);
            push_ring(&mut self.unknown_tail, item, HARD_MAX_SLICE_LINES);
        } else if is_noise_line(&text) {
            self.in_warning_block = false;
            self.completed_clean = false;
        } else if self.in_warning_block && is_warning_continuation(&text) {
            let item = RetainedLine::plain(line_no, self.cap_retained(text));
            push_ring(&mut self.unknown_tail, item, HARD_MAX_SLICE_LINES);
        } else {
            self.in_warning_block = false;
            self.completed_clean = false;
            self.unexplained_lines += 1;
            let item = RetainedLine::plain(line_no, self.cap_retained(text));
            push_ring(&mut self.unknown_tail, item.clone(), HARD_MAX_SLICE_LINES);
            push_ring(&mut self.pre_context, item, CONTEXT_BEFORE);
        }
    }

    fn cap_retained(&mut self, text: String) -> String {
        let (out, clipped) = clip_retained_line(text);
        self.retained_line_clipped |= clipped;
        out
    }

    fn push_anchor(&mut self, kind: &'static str, line: usize, text: &str) {
        if self.anchors.len() < MAX_REPORTED_ANCHORS {
            let (snippet, _) = truncate_utf8(text, MAX_ANCHOR_TEXT_BYTES);
            self.anchors.push(Anchor {
                kind,
                line,
                text: snippet.to_owned(),
            });
        }
    }

    fn push_retained(&mut self, item: RetainedLine) {
        let gap = if self.last_retained_line > 0 && item.line_no > self.last_retained_line + 1 {
            Some(item.line_no - self.last_retained_line - 1)
        } else {
            None
        };
        if item.line_no > 0 {
            self.last_retained_line = item.line_no;
        }
        if self.retained_head.len() < MAX_RETAINED_HEAD {
            if let Some(skipped) = gap {
                self.retained_head.push(RetainedLine::marker(format!(
                    "... [{skipped} lines omitted] ..."
                )));
            }
            self.retained_head.push(item);
        } else {
            if self.retained_tail.len() >= MAX_RETAINED_TAIL {
                self.retained_tail.pop_front();
                self.retained_dropped += 1;
            }
            self.retained_tail.push_back(item);
        }
    }

    pub(crate) fn into_output(mut self) -> ScanOutput {
        if !self.line_buf.is_empty() || self.cur_line_overflow {
            self.flush_line();
        }
        let input_truncated = self.stream_capped || self.line_capped;
        let retained = collect_retained(
            &self.retained_head,
            &self.retained_tail,
            self.retained_dropped,
        );
        ScanOutput {
            input_lines: self.input_lines,
            input_bytes: self.input_bytes,
            non_ws_lines: self.non_ws_lines,
            stream_capped: self.stream_capped,
            line_capped: self.line_capped,
            retained_line_clipped: self.retained_line_clipped,
            ansi_stripped: self.ansi_stripped,
            malformed_escape: self.malformed_escape,
            completed_clean: self.completed_clean,
            unexplained_lines: self.unexplained_lines,
            input_sha256: self.sha.finish(),
            cargo_final: self.cargo.finalize(input_truncated, self.malformed_escape),
            plain_hints: self.hints.finish(),
            anchors: self.anchors,
            retained,
            green_tail: self.green_tail.into_iter().collect(),
            unknown_tail: self.unknown_tail.into_iter().collect(),
        }
    }
}

fn record_overflow_anchor(anchors: &mut Vec<String>, trimmed: &str) {
    if trimmed.is_empty() || anchors.last().map(String::as_str) == Some(trimmed) {
        return;
    }
    if anchors.len() < MAX_OVERFLOW_ANCHORS {
        anchors.push(trimmed.to_owned());
    } else {
        anchors[MAX_OVERFLOW_ANCHORS - 2] = anchors[MAX_OVERFLOW_ANCHORS - 1].clone();
        anchors[MAX_OVERFLOW_ANCHORS - 1] = trimmed.to_owned();
    }
}

pub(crate) fn clip_retained_line(text: String) -> (String, bool) {
    if text.len() <= MAX_RETAINED_LINE_BYTES {
        return (text, false);
    }
    let (cut, _) = truncate_utf8(&text, MAX_RETAINED_LINE_BYTES - 3);
    (format!("{cut}..."), true)
}

fn collect_retained(
    head: &[RetainedLine],
    tail: &VecDeque<RetainedLine>,
    dropped: usize,
) -> (Vec<RetainedLine>, bool) {
    let mut out = head.to_vec();
    let overflowed = !tail.is_empty();
    if dropped > 0 {
        out.push(RetainedLine::marker(format!(
            "... [{dropped} lines omitted] ..."
        )));
    }
    out.extend(tail.iter().cloned());
    (out, overflowed)
}

fn push_ring<T>(ring: &mut VecDeque<T>, item: T, cap: usize) {
    if ring.len() >= cap {
        ring.pop_front();
    }
    ring.push_back(item);
}
