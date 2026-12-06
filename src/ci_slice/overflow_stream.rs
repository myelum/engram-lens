//! O(1)-memory streaming byte-state machines for overflow line scanning.
//!
//! Filters ANSI/OSC escapes and Unicode control chars on the fly, decodes UTF-8 scalar values,
//! and matches two-part anchors (such as `Process completed with exit code <ws><code>` and
//! `test <name> ... FAILED`) across arbitrary offsets and rolling tail drains.

use super::ansi::is_csi_final;

const GHA_PREFIX: &[u8] = b"Process completed with exit code ";
const MAX_STORED_CODE_DIGITS: usize = 32;

#[derive(Clone, Copy, Default)]
enum EscState {
    #[default]
    Normal,
    Esc,
    Csi(u8),
    Osc(u16, bool),
    OscEsc,
    Charset,
}

#[derive(Default)]
pub(crate) struct EscFilter {
    state: EscState,
    esc_bytes: usize,
    utf8_buf: [u8; 4],
    utf8_len: u8,
    utf8_exp: u8,
    pub had_ansi: bool,
    pub malformed_escape: bool,
    pub stripped_control: bool,
}

impl EscFilter {
    pub(crate) fn reset_segment(&mut self) {
        self.state = EscState::Normal;
        self.esc_bytes = 0;
        self.utf8_len = 0;
        self.utf8_exp = 0;
    }

    /// Number of trailing raw bytes belonging to an unfinished escape or UTF-8 sequence.
    pub(crate) fn pending_tail_bytes(&self) -> usize {
        if self.esc_bytes > 0 {
            self.esc_bytes
        } else {
            self.utf8_len as usize
        }
    }

    pub(crate) fn finish_segment(&mut self, mut on_char: impl FnMut(char)) {
        self.flush_incomplete_utf8(&mut on_char);
        if !matches!(self.state, EscState::Normal) {
            self.malformed_escape = true;
            self.state = EscState::Normal;
            self.esc_bytes = 0;
        }
    }

    fn flush_incomplete_utf8(&mut self, on_char: &mut impl FnMut(char)) {
        if self.utf8_len > 0 {
            self.utf8_len = 0;
            self.utf8_exp = 0;
            on_char('\u{FFFD}');
        }
    }

    fn emit_decoded(&mut self, ch: char, on_char: &mut impl FnMut(char)) {
        if ch.is_control() && ch != '\t' {
            self.stripped_control = true;
        } else {
            on_char(ch);
        }
    }

    fn push_utf8_byte(&mut self, b: u8, on_char: &mut impl FnMut(char)) {
        for _ in 0..2 {
            if self.utf8_exp == 0 {
                let exp = match b {
                    0x00..=0x7f => {
                        self.emit_decoded(b as char, on_char);
                        return;
                    }
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF4 => 4,
                    _ => {
                        on_char('\u{FFFD}');
                        return;
                    }
                };
                self.utf8_buf[0] = b;
                self.utf8_len = 1;
                self.utf8_exp = exp;
                return;
            }
            if (b & 0b1100_0000) == 0b1000_0000 {
                self.utf8_buf[self.utf8_len as usize] = b;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_exp {
                    let len = self.utf8_len as usize;
                    (self.utf8_len, self.utf8_exp) = (0, 0);
                    let ch = std::str::from_utf8(&self.utf8_buf[..len])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .unwrap_or('\u{FFFD}');
                    self.emit_decoded(ch, on_char);
                }
                return;
            }
            self.flush_incomplete_utf8(on_char);
        }
    }

    pub(crate) fn feed_byte(&mut self, b: u8, mut on_char: impl FnMut(char)) {
        for _ in 0..2 {
            match self.state {
                EscState::Normal => {
                    if b == 0x1b {
                        self.flush_incomplete_utf8(&mut on_char);
                        self.had_ansi = true;
                        self.state = EscState::Esc;
                        self.esc_bytes = 1;
                    } else if (b < 0x20 && b != b'\t') || b == 0x7f {
                        self.flush_incomplete_utf8(&mut on_char);
                        self.stripped_control = true;
                    } else {
                        self.push_utf8_byte(b, &mut on_char);
                    }
                    return;
                }
                EscState::Esc => {
                    self.state = match b {
                        b'[' => {
                            self.esc_bytes += 1;
                            EscState::Csi(0)
                        }
                        b']' => {
                            self.esc_bytes += 1;
                            EscState::Osc(0, false)
                        }
                        b'(' | b')' => {
                            self.esc_bytes += 1;
                            EscState::Charset
                        }
                        c if (0x40..=0x5f).contains(&c)
                            || matches!(c, b'=' | b'>' | b'7' | b'8') =>
                        {
                            self.esc_bytes = 0;
                            EscState::Normal
                        }
                        _ => {
                            self.malformed_escape = true;
                            self.state = EscState::Normal;
                            self.esc_bytes = 0;
                            continue;
                        }
                    };
                    return;
                }
                EscState::Csi(len) => {
                    if is_csi_final(b) {
                        self.state = EscState::Normal;
                        self.esc_bytes = 0;
                        return;
                    }
                    if (0x20..=0x3f).contains(&b) && len < 62 {
                        self.state = EscState::Csi(len + 1);
                        self.esc_bytes += 1;
                        return;
                    }
                    self.malformed_escape = true;
                    self.state = EscState::Normal;
                    self.esc_bytes = 0;
                }
                EscState::Osc(len, prev_c2) => {
                    if b == 0x07 {
                        self.state = EscState::Normal;
                        self.esc_bytes = 0;
                        return;
                    }
                    if b == 0x1b {
                        self.state = EscState::OscEsc;
                        self.esc_bytes += 1;
                        return;
                    }
                    let is_c1 = prev_c2 && (0x80..=0x9f).contains(&b);
                    if b < 0x20 || b == 0x7f || is_c1 || len >= 510 {
                        self.malformed_escape = true;
                        self.state = EscState::Normal;
                        self.esc_bytes = 0;
                        if is_c1 {
                            self.stripped_control = true;
                            return;
                        }
                    } else {
                        self.state = EscState::Osc(len + 1, b == 0xC2);
                        self.esc_bytes += 1;
                        return;
                    }
                }
                EscState::OscEsc => {
                    self.state = EscState::Normal;
                    self.esc_bytes = 0;
                    if b == b'\\' {
                        return;
                    }
                    self.malformed_escape = true;
                }
                EscState::Charset => {
                    self.state = EscState::Normal;
                    self.esc_bytes = 0;
                    if (0x20..=0x7e).contains(&b) {
                        return;
                    }
                    self.malformed_escape = true;
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct GhaCodeBuf {
    sign: Option<u8>,
    saw_digit: bool,
    saw_nonzero: bool,
    digits: [u8; MAX_STORED_CODE_DIGITS],
    len: u8,
    digits_clipped: bool,
    sig: [u8; 16],
    sig_len: u8,
    sig_clipped: bool,
}

impl GhaCodeBuf {
    fn new(sign: Option<u8>) -> Self {
        Self {
            sign,
            saw_digit: false,
            saw_nonzero: false,
            digits: [0; MAX_STORED_CODE_DIGITS],
            len: 0,
            digits_clipped: false,
            sig: [0; 16],
            sig_len: 0,
            sig_clipped: false,
        }
    }

    fn push_digit(&mut self, b: u8) {
        self.saw_digit = true;
        if b != b'0' {
            self.saw_nonzero = true;
        }
        if (self.len as usize) < self.digits.len() {
            self.digits[self.len as usize] = b;
            self.len += 1;
        } else {
            self.digits_clipped = true;
        }
        if self.saw_nonzero {
            if (self.sig_len as usize) < self.sig.len() {
                self.sig[self.sig_len as usize] = b;
                self.sig_len += 1;
            } else {
                self.sig_clipped = true;
            }
        }
    }

    fn format_if_nonzero(self, dot: bool) -> Option<String> {
        if !self.saw_digit || !self.saw_nonzero {
            return None;
        }
        let sign = match self.sign {
            Some(b'-') => "-",
            Some(b'+') => "+",
            _ => "",
        };
        let suffix = if dot { "." } else { "" };
        if !self.digits_clipped {
            let num = std::str::from_utf8(&self.digits[..self.len as usize]).unwrap_or("");
            return Some(format!(
                "Process completed with exit code {sign}{num}{suffix}"
            ));
        }
        let sig = std::str::from_utf8(&self.sig[..self.sig_len as usize]).unwrap_or("");
        if self.sig_clipped {
            Some(format!(
                "Process completed with exit code {sign}{sig} (digits clipped)"
            ))
        } else {
            Some(format!(
                "Process completed with exit code {sign}{sig}{suffix} (leading zeros omitted)"
            ))
        }
    }
}

#[derive(Clone, Copy)]
enum GhaState {
    Searching(usize),
    AfterPrefix,
    InDigits(GhaCodeBuf),
    AfterDot(GhaCodeBuf),
}

impl Default for GhaState {
    fn default() -> Self {
        Self::Searching(0)
    }
}

/// Exact streaming matcher for `Process completed with exit code <ws>[+-]<nonzero>[.]<ws|EOF>`.
#[derive(Default)]
pub(crate) struct GhaExitMatcher {
    state: GhaState,
}

impl GhaExitMatcher {
    pub(crate) fn reset(&mut self) {
        self.state = GhaState::Searching(0);
    }

    pub(crate) fn feed_char(&mut self, ch: char) -> Option<String> {
        let mut hit = None;
        self.state = match self.state {
            GhaState::Searching(m) if ch.is_ascii() => {
                let next = advance_match(GHA_PREFIX, m, ch as u8);
                if next == GHA_PREFIX.len() {
                    GhaState::AfterPrefix
                } else {
                    GhaState::Searching(next)
                }
            }
            GhaState::Searching(_) => GhaState::Searching(0),
            GhaState::AfterPrefix if ch.is_whitespace() => GhaState::AfterPrefix,
            GhaState::AfterPrefix if matches!(ch, '-' | '+') => {
                GhaState::InDigits(GhaCodeBuf::new(Some(ch as u8)))
            }
            GhaState::AfterPrefix if ch.is_ascii_digit() => {
                let mut buf = GhaCodeBuf::new(None);
                buf.push_digit(ch as u8);
                GhaState::InDigits(buf)
            }
            GhaState::InDigits(mut buf) if ch.is_ascii_digit() => {
                buf.push_digit(ch as u8);
                GhaState::InDigits(buf)
            }
            GhaState::InDigits(buf) if ch == '.' && buf.saw_digit => GhaState::AfterDot(buf),
            GhaState::InDigits(buf) if ch.is_whitespace() && buf.saw_digit => {
                hit = buf.format_if_nonzero(false);
                GhaState::Searching(0)
            }
            GhaState::AfterDot(buf) if ch.is_whitespace() => {
                hit = buf.format_if_nonzero(true);
                GhaState::Searching(0)
            }
            GhaState::AfterPrefix | GhaState::InDigits(_) | GhaState::AfterDot(_) => {
                GhaState::Searching(usize::from(ch == 'P'))
            }
        };
        hit
    }

    pub(crate) fn finish(&mut self) -> Option<String> {
        match std::mem::take(&mut self.state) {
            GhaState::InDigits(buf) => buf.format_if_nonzero(false),
            GhaState::AfterDot(buf) => buf.format_if_nonzero(true),
            _ => None,
        }
    }
}

pub(super) fn advance_match(pat: &[u8], matched: usize, b: u8) -> usize {
    if matched < pat.len() && pat[matched] == b {
        return matched + 1;
    }
    for next in (1..=matched).rev() {
        if pat[next - 1] == b && pat[..next - 1] == pat[matched - (next - 1)..matched] {
            return next;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_gha(bytes: &[u8]) -> Vec<String> {
        let mut esc = EscFilter::default();
        let mut gha = GhaExitMatcher::default();
        let mut out = Vec::new();
        for &b in bytes {
            esc.feed_byte(b, |ch| {
                if let Some(hit) = gha.feed_char(ch) {
                    out.push(hit);
                }
            });
        }
        esc.finish_segment(|ch| {
            if let Some(hit) = gha.feed_char(ch) {
                out.push(hit);
            }
        });
        if let Some(hit) = gha.finish() {
            out.push(hit);
        }
        out
    }

    #[test]
    fn gha_streaming_matcher_handles_ansi_unicode_ws_zero_and_no_fabrication() {
        for benign in [
            b"Process completed with exit code 0.".as_slice(),
            b"Process completed with exit code -0.",
            b"Process completed with exit code +0.",
            b"Process completed with exit code -000",
            b"Process completed with exit code 1BAD",
            b"Process completed with exit code 1foo",
            b"Process completed with exit code 1.BAD",
            b"Process completed with exit code 1.2",
        ] {
            assert_eq!(run_gha(benign), Vec::<String>::new(), "{benign:?}");
        }
        assert_eq!(
            run_gha(b"Process completed with exit code   -1."),
            vec!["Process completed with exit code -1."]
        );
        assert_eq!(
            run_gha(b"\x1b[31mProcess completed with exit code \x1b[0m   127"),
            vec!["Process completed with exit code 127"]
        );
        assert_eq!(
            run_gha("Process completed with exit code \u{00a0}1.".as_bytes()),
            vec!["Process completed with exit code 1."]
        );
        assert_eq!(
            run_gha(b"Process completed with exit code 0000000000000000000000001."),
            vec!["Process completed with exit code 0000000000000000000000001."]
        );
        assert_eq!(
            run_gha(format!("Process completed with exit code {}1.", "0".repeat(40)).as_bytes()),
            vec!["Process completed with exit code 1. (leading zeros omitted)"]
        );
        assert_eq!(
            run_gha(format!("Process completed with exit code 1{}.", "0".repeat(40)).as_bytes()),
            vec!["Process completed with exit code 1000000000000000 (digits clipped)"]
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
