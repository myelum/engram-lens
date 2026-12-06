//! Bounded-memory incremental line scanner for `engram-lens ci-slice`.

use super::{
    Anchor, FailureHints, HARD_MAX_SLICE_LINES, Outcome, RetainedLine, SliceResult, SliceStats,
    cargo_json::{CargoFinal, CargoJsonTracker, CargoLineResult},
    check_deadline,
    detect::{
        classify_anchor, clean_line, is_green_signal, is_noise_line, is_warning_continuation,
        is_warning_start,
    },
    envelope::{Sha256, build_window, truncate_utf8},
    hints::HintExtractor,
};
use std::{collections::VecDeque, io, time::Instant};

const MAX_RAW_LINE_BYTES: usize = 16 * 1024;
const MAX_REPORTED_ANCHORS: usize = 16;
const MAX_ANCHOR_TEXT_BYTES: usize = 200;
const MAX_RETAINED_HEAD: usize = 400;
const MAX_RETAINED_TAIL: usize = 120;
const CONTEXT_BEFORE: usize = 4;
const CONTEXT_AFTER: usize = 14;

pub(crate) struct Scanner {
    max_stream_bytes: usize,
    sha: Sha256,
    input_bytes: usize,
    input_lines: usize,
    non_ws_lines: usize,
    line_buf: Vec<u8>,
    cur_line_overflow: bool,
    input_truncated: bool,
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
    saw_green_signal: bool,
    in_warning_block: bool,
    unexplained_lines: usize,
}

impl Scanner {
    pub(crate) fn new(max_stream_bytes: usize) -> Self {
        Self {
            max_stream_bytes,
            sha: Sha256::new(),
            input_bytes: 0,
            input_lines: 0,
            non_ws_lines: 0,
            line_buf: Vec::with_capacity(512),
            cur_line_overflow: false,
            input_truncated: false,
            ansi_stripped: false,
            malformed_escape: false,
            cargo: CargoJsonTracker::default(),
            hints: HintExtractor::default(),
            anchors: Vec::new(),
            pre_context: VecDeque::with_capacity(CONTEXT_BEFORE + 1),
            retained_head: Vec::new(),
            retained_tail: VecDeque::new(),
            retained_dropped: 0,
            last_retained_line: 0,
            post_context_left: 0,
            green_tail: VecDeque::with_capacity(4),
            unknown_tail: VecDeque::with_capacity(HARD_MAX_SLICE_LINES + 1),
            saw_green_signal: false,
            in_warning_block: false,
            unexplained_lines: 0,
        }
    }

    /// Returns `true` when `max_stream_bytes` is reached and scanning should stop.
    pub(crate) fn feed_chunk(&mut self, chunk: &[u8], deadline: Instant) -> io::Result<bool> {
        let remaining = self.max_stream_bytes.saturating_sub(self.input_bytes);
        let (slice, capped) = if chunk.len() > remaining {
            (&chunk[..remaining], true)
        } else {
            (chunk, false)
        };
        self.sha.update(slice);
        self.input_bytes += slice.len();
        self.input_truncated |= capped;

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

    fn append_line_bytes(&mut self, bytes: &[u8]) {
        if self.cur_line_overflow || bytes.is_empty() {
            return;
        }
        let room = MAX_RAW_LINE_BYTES.saturating_sub(self.line_buf.len());
        if bytes.len() > room {
            self.line_buf.extend_from_slice(&bytes[..room]);
            self.cur_line_overflow = true;
            self.input_truncated = true;
        } else {
            self.line_buf.extend_from_slice(bytes);
        }
    }

    fn flush_line(&mut self) {
        self.input_lines += 1;
        let line_no = self.input_lines;
        self.cur_line_overflow = false;
        if self.line_buf.is_empty() {
            self.handle_blank_line(line_no);
            return;
        }
        let cleaned = {
            let raw = String::from_utf8_lossy(&self.line_buf);
            clean_line(&raw)
        };
        self.line_buf.clear();
        self.ansi_stripped |= cleaned.had_ansi;
        self.malformed_escape |= cleaned.malformed_escape;

        if cleaned.text.trim().is_empty() {
            self.handle_blank_line(line_no);
            return;
        }
        self.non_ws_lines += 1;

        if self.handle_cargo_line(line_no, &cleaned.text) {
            return;
        }
        if let Some(kind) = classify_anchor(&cleaned.text) {
            self.handle_anchor_line(kind, line_no, cleaned.text);
            return;
        }
        if self.post_context_left > 0 {
            self.post_context_left -= 1;
            self.hints.feed_line(&cleaned.text);
            if !is_noise_line(&cleaned.text) {
                self.push_retained(RetainedLine::plain(line_no, cleaned.text.clone()));
            }
        }
        self.classify_non_anchor(line_no, cleaned.text);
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

    fn handle_cargo_line(&mut self, line_no: usize, text: &str) -> bool {
        match self.cargo.feed_line(line_no, text) {
            CargoLineResult::BenignJson => true,
            CargoLineResult::FailureJson {
                rendered_lines,
                anchor_text,
            } => {
                self.push_anchor("cargo_json_error", line_no, &anchor_text);
                for (i, rline) in rendered_lines.into_iter().enumerate() {
                    self.push_retained(RetainedLine {
                        line_no,
                        text: rline,
                        is_anchor: i == 0,
                    });
                }
                true
            }
            CargoLineResult::UnknownOrMalformedJson => {
                self.unexplained_lines += 1;
                let item = RetainedLine::plain(line_no, text.to_owned());
                if self.post_context_left > 0 {
                    self.post_context_left -= 1;
                    self.push_retained(item.clone());
                }
                push_ring(&mut self.unknown_tail, item.clone(), HARD_MAX_SLICE_LINES);
                push_ring(&mut self.pre_context, item, CONTEXT_BEFORE);
                true
            }
            CargoLineResult::PlainText => false,
        }
    }

    fn handle_anchor_line(&mut self, kind: &'static str, line_no: usize, text: String) {
        self.in_warning_block = false;
        self.push_anchor(kind, line_no, text.trim());
        let pending: Vec<RetainedLine> = self.pre_context.drain(..).collect();
        for prev in pending {
            if prev.line_no > self.last_retained_line {
                self.hints.feed_line(&prev.text);
                self.push_retained(prev);
            }
        }
        self.hints.feed_line(&text);
        self.push_retained(RetainedLine {
            line_no,
            text,
            is_anchor: true,
        });
        self.post_context_left = CONTEXT_AFTER;
    }

    fn classify_non_anchor(&mut self, line_no: usize, text: String) {
        if is_warning_start(&text) {
            self.in_warning_block = true;
            push_ring(
                &mut self.unknown_tail,
                RetainedLine::plain(line_no, text),
                HARD_MAX_SLICE_LINES,
            );
        } else if is_green_signal(&text) {
            self.in_warning_block = false;
            self.saw_green_signal = true;
            let item = RetainedLine::plain(line_no, text);
            push_ring(&mut self.green_tail, item.clone(), 3);
            push_ring(&mut self.unknown_tail, item, HARD_MAX_SLICE_LINES);
        } else if is_noise_line(&text) {
            self.in_warning_block = false;
        } else if self.in_warning_block && is_warning_continuation(&text) {
            push_ring(
                &mut self.unknown_tail,
                RetainedLine::plain(line_no, text),
                HARD_MAX_SLICE_LINES,
            );
        } else {
            self.in_warning_block = false;
            self.unexplained_lines += 1;
            let item = RetainedLine::plain(line_no, text);
            push_ring(&mut self.unknown_tail, item.clone(), HARD_MAX_SLICE_LINES);
            push_ring(&mut self.pre_context, item, CONTEXT_BEFORE);
        }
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

    pub(crate) fn finish(
        mut self,
        max_lines: usize,
        max_bytes: usize,
    ) -> io::Result<(SliceResult, Vec<RetainedLine>)> {
        if !self.line_buf.is_empty() || self.cur_line_overflow {
            self.flush_line();
        }
        let retained = collect_retained(
            &self.retained_head,
            &self.retained_tail,
            self.retained_dropped,
        );
        let input_sha256 = self.sha.finish();
        let cargo_final = self
            .cargo
            .finalize(self.input_truncated, self.malformed_escape);
        let plain_hints = self.hints.finish();

        let (stage0_resolved, outcome, failure, anchors, window_lines, extra_trunc) =
            match cargo_final {
                CargoFinal::ResolvedClean => no_failure(true, Outcome::Clean, Vec::new(), false),
                CargoFinal::ResolvedError {
                    failure,
                    rendered_lines,
                    anchor_line,
                    anchor_text,
                } => {
                    let lines = rendered_lines
                        .into_iter()
                        .enumerate()
                        .map(|(i, text)| RetainedLine {
                            line_no: anchor_line,
                            text,
                            is_anchor: i == 0,
                        })
                        .collect();
                    let anchor = Anchor {
                        kind: "cargo_json_error",
                        line: anchor_line,
                        text: anchor_text,
                    };
                    (true, Outcome::Failure, failure, vec![anchor], lines, false)
                }
                CargoFinal::Unresolved {
                    has_failure,
                    fallback_failure,
                } => {
                    let (mut lines, overflowed) = retained;
                    if lines.is_empty() {
                        lines = self.unknown_tail.into_iter().collect();
                    }
                    let outcome = if has_failure || !self.anchors.is_empty() {
                        Outcome::Failure
                    } else {
                        Outcome::Unknown
                    };
                    let hints = merge_hints(fallback_failure, plain_hints);
                    (false, outcome, hints, self.anchors, lines, overflowed)
                }
                CargoFinal::NotCargo => {
                    let clean_ok = !self.input_truncated && !self.malformed_escape;
                    if self.non_ws_lines == 0 && clean_ok {
                        no_failure(true, Outcome::Empty, Vec::new(), false)
                    } else if !self.anchors.is_empty() {
                        (
                            false,
                            Outcome::Failure,
                            plain_hints,
                            self.anchors,
                            retained.0,
                            retained.1,
                        )
                    } else if self.saw_green_signal && self.unexplained_lines == 0 && clean_ok {
                        no_failure(
                            true,
                            Outcome::Clean,
                            self.green_tail.into_iter().collect(),
                            false,
                        )
                    } else {
                        let lines: Vec<RetainedLine> = self.unknown_tail.into_iter().collect();
                        let clipped = self.non_ws_lines > lines.len();
                        no_failure(false, Outcome::Unknown, lines, clipped)
                    }
                }
            };

        let (window, win_trunc) = build_window(&window_lines, max_lines, max_bytes);
        let kept_lines = if window.is_empty() {
            0
        } else {
            window.lines().count()
        };
        let kept_bytes = window.len();
        let result = SliceResult {
            stage0_resolved,
            outcome,
            failure,
            stats: SliceStats {
                input_lines: self.input_lines,
                input_bytes: self.input_bytes,
                kept_lines,
                kept_bytes,
                dropped_lines: self.input_lines.saturating_sub(kept_lines),
                ansi_stripped: self.ansi_stripped,
                truncated: self.input_truncated || extra_trunc || win_trunc,
                approx_raw_tokens: self.input_bytes.div_ceil(4),
                approx_emitted_tokens: kept_bytes.div_ceil(4),
                input_sha256,
            },
            anchors,
            window,
        };
        Ok((result, window_lines))
    }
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

fn merge_hints(primary: FailureHints, fallback: FailureHints) -> FailureHints {
    FailureHints {
        error_code: primary.error_code.or(fallback.error_code),
        primary_file: primary.primary_file.or(fallback.primary_file),
        line_number: primary.line_number.or(fallback.line_number),
        failing_test: primary.failing_test.or(fallback.failing_test),
    }
}

type OutcomeTuple = (
    bool,
    Outcome,
    FailureHints,
    Vec<Anchor>,
    Vec<RetainedLine>,
    bool,
);

fn no_failure(
    resolved: bool,
    outcome: Outcome,
    lines: Vec<RetainedLine>,
    extra_trunc: bool,
) -> OutcomeTuple {
    (
        resolved,
        outcome,
        FailureHints::default(),
        Vec::new(),
        lines,
        extra_trunc,
    )
}

fn push_ring<T>(ring: &mut VecDeque<T>, item: T, cap: usize) {
    if ring.len() >= cap {
        ring.pop_front();
    }
    ring.push_back(item);
}
