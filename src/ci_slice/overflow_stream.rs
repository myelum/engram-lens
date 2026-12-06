//! O(1)-memory streaming byte-state machines for overflow line scanning.
//!
//! Filters ANSI/OSC escapes and raw control bytes on the fly and matches two-part
//! anchors (such as `Process completed with exit code <spaces><code>`) across
//! arbitrary offsets and rolling tail drains without synthetic head+tail guessing.

use super::{
    ansi::strip_gha_timestamp,
    detect::{find_positive_count_span, is_warning_start},
    envelope::truncate_utf8,
    overflow::HarvestedAnchor,
};

const GHA_PREFIX: &[u8] = b"Process completed with exit code ";

#[derive(Clone, Copy, Default)]
enum EscState {
    #[default]
    Normal,
    Esc,
    Csi(u8),
    Osc(u16),
    OscEsc,
    Charset,
}

#[derive(Default)]
pub(crate) struct EscFilter {
    state: EscState,
    pub had_ansi: bool,
    pub malformed_escape: bool,
    pub stripped_control: bool,
}

impl EscFilter {
    pub(crate) fn reset_segment(&mut self) {
        self.state = EscState::Normal;
    }

    pub(crate) fn finish_segment(&mut self) {
        if !matches!(self.state, EscState::Normal) {
            self.malformed_escape = true;
            self.state = EscState::Normal;
        }
    }

    pub(crate) fn feed_byte(&mut self, b: u8, mut on_clean: impl FnMut(u8)) {
        for _ in 0..2 {
            match self.state {
                EscState::Normal => {
                    if b == 0x1b {
                        self.had_ansi = true;
                        self.state = EscState::Esc;
                    } else if (b < 0x20 && b != b'\t') || b == 0x7f {
                        self.stripped_control = true;
                    } else {
                        on_clean(b);
                    }
                    return;
                }
                EscState::Esc => match b {
                    b'[' => {
                        self.state = EscState::Csi(0);
                        return;
                    }
                    b']' => {
                        self.state = EscState::Osc(0);
                        return;
                    }
                    b'(' | b')' => {
                        self.state = EscState::Charset;
                        return;
                    }
                    c if (0x40..=0x5f).contains(&c) || matches!(c, b'=' | b'>' | b'7' | b'8') => {
                        self.state = EscState::Normal;
                        return;
                    }
                    _ => {
                        self.malformed_escape = true;
                        self.state = EscState::Normal;
                    }
                },
                EscState::Csi(len) => {
                    if is_csi_final(b) {
                        self.state = EscState::Normal;
                        return;
                    }
                    if (0x20..=0x3f).contains(&b) && len < 62 {
                        self.state = EscState::Csi(len + 1);
                        return;
                    }
                    self.malformed_escape = true;
                    self.state = EscState::Normal;
                }
                EscState::Osc(len) => {
                    if b == 0x07 {
                        self.state = EscState::Normal;
                        return;
                    }
                    if b == 0x1b {
                        self.state = EscState::OscEsc;
                        return;
                    }
                    if b < 0x20 || b == 0x7f || len >= 510 {
                        self.malformed_escape = true;
                        self.state = EscState::Normal;
                    } else {
                        self.state = EscState::Osc(len + 1);
                        return;
                    }
                }
                EscState::OscEsc => {
                    if b == b'\\' {
                        self.state = EscState::Normal;
                        return;
                    }
                    self.malformed_escape = true;
                    self.state = EscState::Normal;
                }
                EscState::Charset => {
                    if (0x20..=0x7e).contains(&b) {
                        self.state = EscState::Normal;
                        return;
                    }
                    self.malformed_escape = true;
                    self.state = EscState::Normal;
                }
            }
        }
    }
}

fn is_csi_final(b: u8) -> bool {
    matches!(
        b,
        b'm' | b'K' | b'J' | b'H' | b'f' | b'A'
            ..=b'G'
                | b'S'
                | b'T'
                | b'h'
                | b'l'
                | b's'
                | b'u'
                | b'n'
                | b'r'
                | b'q'
                | b'c'
                | b'd'
                | b'P'
                | b'X'
                | b'@'
                | b'L'
                | b'M'
    )
}

#[derive(Clone, Copy)]
enum GhaState {
    Searching(usize),
    AfterPrefix,
    InDigits {
        negative: bool,
        nonzero: bool,
        digits: [u8; 24],
        len: u8,
    },
}

impl Default for GhaState {
    fn default() -> Self {
        Self::Searching(0)
    }
}

/// Exact streaming matcher for `Process completed with exit code <ws>[-]<nonzero>[.]`.
#[derive(Default)]
pub(crate) struct GhaExitMatcher {
    state: GhaState,
}

impl GhaExitMatcher {
    pub(crate) fn reset(&mut self) {
        self.state = GhaState::Searching(0);
    }

    pub(crate) fn feed_byte(&mut self, b: u8) -> Option<String> {
        match self.state {
            GhaState::Searching(m) => {
                if b == GHA_PREFIX[m] {
                    self.state = if m + 1 == GHA_PREFIX.len() {
                        GhaState::AfterPrefix
                    } else {
                        GhaState::Searching(m + 1)
                    };
                } else {
                    self.state = GhaState::Searching(usize::from(b == GHA_PREFIX[0]));
                }
                None
            }
            GhaState::AfterPrefix => match b {
                b' ' | b'\t' => None,
                b'-' => {
                    self.state = GhaState::InDigits {
                        negative: true,
                        nonzero: false,
                        digits: [0; 24],
                        len: 0,
                    };
                    None
                }
                b'0'..=b'9' => {
                    let mut digits = [0; 24];
                    digits[0] = b;
                    self.state = GhaState::InDigits {
                        negative: false,
                        nonzero: b != b'0',
                        digits,
                        len: 1,
                    };
                    None
                }
                _ => {
                    self.state = GhaState::Searching(usize::from(b == GHA_PREFIX[0]));
                    None
                }
            },
            GhaState::InDigits {
                negative,
                mut nonzero,
                mut digits,
                mut len,
            } => {
                if b.is_ascii_digit() {
                    nonzero |= b != b'0';
                    if (len as usize) < digits.len() {
                        digits[len as usize] = b;
                        len += 1;
                    }
                    self.state = GhaState::InDigits {
                        negative,
                        nonzero,
                        digits,
                        len,
                    };
                    None
                } else if b == b'.' {
                    self.state = GhaState::Searching(0);
                    (len > 0 && (negative || nonzero))
                        .then(|| format_gha_code(negative, &digits[..len as usize], true))
                } else {
                    self.state = GhaState::Searching(usize::from(b == GHA_PREFIX[0]));
                    (len > 0 && (negative || nonzero))
                        .then(|| format_gha_code(negative, &digits[..len as usize], false))
                }
            }
        }
    }

    pub(crate) fn finish(&mut self) -> Option<String> {
        let prev = std::mem::take(&mut self.state);
        match prev {
            GhaState::InDigits {
                negative,
                nonzero,
                digits,
                len,
            } if len > 0 && (negative || nonzero) => {
                Some(format_gha_code(negative, &digits[..len as usize], false))
            }
            _ => None,
        }
    }
}

fn format_gha_code(negative: bool, digits: &[u8], dot: bool) -> String {
    let sign = if negative { "-" } else { "" };
    let num = std::str::from_utf8(digits).unwrap_or("");
    let suffix = if dot { "." } else { "" };
    format!("Process completed with exit code {sign}{num}{suffix}")
}

pub(crate) fn seg_prefix_is_warning(seg_prefix: &[u8]) -> bool {
    let lossy = String::from_utf8_lossy(seg_prefix);
    is_warning_start(normalize_prefix(&lossy))
}

pub(crate) fn harvest_two_part_truncated(
    seg_prefix: &[u8],
    saw_double_colon: bool,
    tail_text: &str,
    is_segment_end: bool,
    max_len: usize,
) -> Vec<HarvestedAnchor> {
    let mut out = Vec::new();
    let prefix_lossy = String::from_utf8_lossy(seg_prefix);
    let prefix = normalize_prefix(&prefix_lossy);
    if is_warning_start(prefix) {
        return out;
    }
    let tail_t = tail_text.trim();
    if tail_t.is_empty() {
        return out;
    }
    if is_segment_end && prefix.starts_with("test ") && tail_t.ends_with(" ... FAILED") {
        out.push(HarvestedAnchor {
            kind: "test_failure",
            text: join_bounded_parts(prefix, "...", " ... FAILED", max_len),
        });
    }
    if prefix.starts_with("thread '")
        && let Some(pos) = tail_t.find(" panicked at ")
    {
        out.push(HarvestedAnchor {
            kind: "rust_panic",
            text: join_bounded_parts(prefix, "...'", &tail_t[pos..], max_len),
        });
    }
    for p in ["test result:", "Summary [", "==="] {
        if prefix.starts_with(p)
            && let Some(span) = find_positive_count_span(tail_t, "failed")
        {
            out.push(HarvestedAnchor {
                kind: "test_failure",
                text: join_bounded_parts(prefix, " ... ", &tail_t[span.start..], max_len),
            });
        }
    }
    if prefix.starts_with("Found ")
        && let Some(span) = find_positive_count_span(tail_t, "error")
    {
        out.push(HarvestedAnchor {
            kind: "generic_error",
            text: join_bounded_parts(prefix, " ... ", &tail_t[span.start..], max_len),
        });
    }
    if saw_double_colon && let Some(pos) = tail_t.find(" FAILED [") {
        out.push(HarvestedAnchor {
            kind: "test_failure",
            text: join_bounded_parts("...::...", "", &tail_t[pos..], max_len),
        });
    }
    out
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

    fn run_gha(bytes: &[u8]) -> Vec<String> {
        let mut esc = EscFilter::default();
        let mut gha = GhaExitMatcher::default();
        let mut out = Vec::new();
        for &b in bytes {
            esc.feed_byte(b, |clean| {
                if let Some(hit) = gha.feed_byte(clean) {
                    out.push(hit);
                }
            });
        }
        esc.finish_segment();
        if let Some(hit) = gha.finish() {
            out.push(hit);
        }
        out
    }

    #[test]
    fn gha_streaming_matcher_handles_ansi_zero_negative_and_no_fabrication() {
        assert_eq!(
            run_gha(b"Process completed with exit code 0."),
            Vec::<String>::new()
        );
        assert_eq!(
            run_gha(b"Process completed with exit code   -1."),
            vec!["Process completed with exit code -1."]
        );
        assert_eq!(
            run_gha(b"\x1b[31mProcess completed with exit code \x1b[0m   127"),
            vec!["Process completed with exit code 127"]
        );
        let mut fake = b"Process completed with exit code ".to_vec();
        fake.extend_from_slice(&vec![b' '; 300]);
        fake.extend_from_slice(b"NOT_A_CODE");
        fake.extend_from_slice(&vec![b' '; 6000]);
        fake.extend_from_slice(b"1.");
        assert!(run_gha(&fake).is_empty());
        assert_eq!(
            run_gha(b"Process completed with exit code Process completed with exit code 2."),
            vec!["Process completed with exit code 2."]
        );
    }
}
