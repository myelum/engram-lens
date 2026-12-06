//! Conservative ANSI/OSC escape stripping, CR segment preservation, and GHA timestamp trimming.

use super::{detect::classify_anchor_bounded, noise::is_noise_line};

const MAX_CR_ANCHOR_SEGMENTS: usize = 8;
const MAX_CR_NON_NOISE_SEGMENTS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CleanSegment {
    pub text: String,
    pub malformed_escape: bool,
    pub stripped_control: bool,
    pub is_complete: bool,
}

pub(crate) struct CleanLine {
    pub text: String,
    pub had_ansi: bool,
    pub malformed_escape: bool,
    pub stripped_control: bool,
}

pub(crate) struct CleanLines {
    pub segments: Vec<CleanSegment>,
    pub had_ansi: bool,
    pub malformed_escape: bool,
    pub stripped_control: bool,
    pub cr_segments_clipped: bool,
}

/// Strip valid ANSI/OSC escapes, CR overwrites, control bytes, and GHA timestamps.
/// Retains ALL anchor-bearing AND unexplained (non-noise) CR segments in exact original order
/// up to bounded caps, signaling `cr_segments_clipped` if any non-noise or anchor segment had
/// to be omitted. Only verified benign progress/noise segments (`is_noise_line`) without
/// control-byte or escape anomalies before a later segment are dropped.
pub(crate) fn clean_line_segments(raw: &str) -> CleanLines {
    clean_line_segments_bounded(raw, true)
}

/// Like [`clean_line_segments`], but marks the final segment `is_complete: false` when
/// `final_complete` is `false` (an overflow-truncated head buffer without a trailing `\r`).
pub(crate) fn clean_line_segments_bounded(raw: &str, final_complete: bool) -> CleanLines {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let trimmed_cr = if final_complete {
        raw.trim_end_matches('\r')
    } else {
        raw
    };
    if !trimmed_cr.contains('\r') {
        let single = clean_segment(trimmed_cr);
        return CleanLines {
            segments: vec![CleanSegment {
                text: single.text,
                malformed_escape: single.malformed_escape,
                stripped_control: single.stripped_control,
                is_complete: final_complete,
            }],
            had_ansi: single.had_ansi,
            malformed_escape: single.malformed_escape,
            stripped_control: single.stripped_control,
            cr_segments_clipped: false,
        };
    }
    let mut had_ansi = false;
    let mut malformed_escape = false;
    let mut stripped_control = false;
    let mut cr_segments_clipped = false;
    let mut kept: Vec<CleanSegment> = Vec::new();
    let mut anchor_count = 0usize;
    let mut non_noise_count = 0usize;
    let mut last_non_empty: Option<(CleanSegment, bool)> = None;
    let mut parts = trimmed_cr.split('\r').peekable();
    while let Some(part) = parts.next() {
        let is_complete = final_complete || parts.peek().is_some();
        if part.is_empty() {
            continue;
        }
        let cleaned = clean_segment(part);
        had_ansi |= cleaned.had_ansi;
        malformed_escape |= cleaned.malformed_escape;
        stripped_control |= cleaned.stripped_control;
        if cleaned.text.trim().is_empty() {
            continue;
        }
        let seg = CleanSegment {
            text: cleaned.text,
            malformed_escape: cleaned.malformed_escape,
            stripped_control: cleaned.stripped_control,
            is_complete,
        };
        let is_anchor = classify_anchor_bounded(&seg.text, is_complete).is_some();
        let ignorable_noise = is_complete
            && !is_anchor
            && !seg.stripped_control
            && !seg.malformed_escape
            && is_noise_line(&seg.text);
        if !ignorable_noise {
            if is_anchor {
                if anchor_count < MAX_CR_ANCHOR_SEGMENTS {
                    anchor_count += 1;
                    kept.push(seg.clone());
                } else {
                    cr_segments_clipped = true;
                }
            } else if non_noise_count < MAX_CR_NON_NOISE_SEGMENTS {
                non_noise_count += 1;
                kept.push(seg.clone());
            } else {
                cr_segments_clipped = true;
            }
            last_non_empty = Some((seg, false));
        } else {
            last_non_empty = Some((seg, true));
        }
    }
    if let Some((last, was_ignorable_noise)) = last_non_empty {
        if was_ignorable_noise {
            kept.push(last);
        }
    } else {
        kept.push(CleanSegment {
            text: String::new(),
            malformed_escape: false,
            stripped_control: false,
            is_complete: final_complete,
        });
    }
    CleanLines {
        segments: kept,
        had_ansi,
        malformed_escape,
        stripped_control,
        cr_segments_clipped,
    }
}

/// Clean a single segment that has already been split on `\r`.
pub(crate) fn clean_single_segment(raw: &str) -> CleanLine {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    clean_segment(raw)
}

/// Return true if `s` contains any Unicode control char (C0, DEL, or C1) other than `\t`, `\r`, `\n`.
pub(crate) fn has_disallowed_control(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
}

fn clean_segment(segment: &str) -> CleanLine {
    let bytes = segment.as_bytes();
    let mut out = String::with_capacity(segment.len());
    let mut had_ansi = false;
    let mut malformed_escape = false;
    let mut stripped_control = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            had_ansi = true;
            let (next_i, malformed) = skip_escape(bytes, i);
            malformed_escape |= malformed;
            i = next_i;
            continue;
        }
        let Some(ch) = segment[i..].chars().next() else {
            break;
        };
        if ch.is_control() && ch != '\t' {
            stripped_control = true;
            i += ch.len_utf8();
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    let no_ts = strip_gha_timestamp(&out);
    CleanLine {
        text: no_ts.to_owned(),
        had_ansi,
        malformed_escape,
        stripped_control,
    }
}

fn skip_escape(bytes: &[u8], start: usize) -> (usize, bool) {
    let Some(&next) = bytes.get(start + 1) else {
        return (start + 1, true);
    };
    match next {
        b'[' => skip_csi(bytes, start),
        b']' => skip_osc(bytes, start),
        b'(' | b')' => match bytes.get(start + 2) {
            Some(&b) if (0x20..=0x7E).contains(&b) => (start + 3, false),
            _ => (start + 2, true),
        },
        b if (0x40..=0x5F).contains(&b) || matches!(b, b'=' | b'>' | b'7' | b'8') => {
            (start + 2, false)
        }
        _ => (start + 1, true),
    }
}

pub(crate) fn is_csi_final(b: u8) -> bool {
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

fn skip_csi(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut j = start + 2;
    let limit = (start + 64).min(bytes.len());
    while j < limit {
        let b = bytes[j];
        if is_csi_final(b) {
            return (j + 1, false);
        }
        if !(0x20..=0x3F).contains(&b) {
            return (start + 2, true);
        }
        j += 1;
    }
    (start + 2, true)
}

fn skip_osc(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut j = start + 2;
    let limit = (start + 512).min(bytes.len());
    while j < limit {
        if bytes[j] == 0x07 {
            return (j + 1, false);
        }
        if bytes[j] == 0x1b && bytes.get(j + 1) == Some(&b'\\') {
            return (j + 2, false);
        }
        if bytes[j] < 0x20
            || bytes[j] == 0x7f
            || (bytes[j] == 0xC2
                && bytes
                    .get(j + 1)
                    .is_some_and(|&n| (0x80..=0x9F).contains(&n)))
        {
            return (start + 2, true);
        }
        j += 1;
    }
    (start + 2, true)
}

fn parse_2_digits(bytes: &[u8]) -> Option<u8> {
    if bytes.len() == 2 && bytes[0].is_ascii_digit() && bytes[1].is_ascii_digit() {
        Some((bytes[0] - b'0') * 10 + (bytes[1] - b'0'))
    } else {
        None
    }
}

fn parse_4_digits(bytes: &[u8]) -> Option<u16> {
    if bytes.len() == 4 && bytes.iter().all(u8::is_ascii_digit) {
        Some(
            u16::from(bytes[0] - b'0') * 1000
                + u16::from(bytes[1] - b'0') * 100
                + u16::from(bytes[2] - b'0') * 10
                + u16::from(bytes[3] - b'0'),
        )
    } else {
        None
    }
}

fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Strip a leading GitHub Actions RFC 3339 UTC timestamp prefix of the exact form
/// `YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z<sp|tab>`. Enforces proleptic Gregorian calendar
/// bounds (including real leap-year rules for Feb 29) and `00..=59` seconds; leap
/// seconds (`:60`), non-UTC offsets, and >9 fractional digits are left unstripped.
pub(crate) fn strip_gha_timestamp(line: &str) -> &str {
    let bytes = line.as_bytes();
    if bytes.len() < 21
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return line;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(min), Some(sec)) = (
        parse_4_digits(&bytes[0..4]),
        parse_2_digits(&bytes[5..7]),
        parse_2_digits(&bytes[8..10]),
        parse_2_digits(&bytes[11..13]),
        parse_2_digits(&bytes[14..16]),
        parse_2_digits(&bytes[17..19]),
    ) else {
        return line;
    };
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return line,
    };
    if !(1..=max_day).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return line;
    }
    let after_z = if bytes[19] == b'Z' {
        20
    } else if bytes[19] == b'.' {
        let frac = bytes[20..]
            .iter()
            .take(10)
            .take_while(|b| b.is_ascii_digit())
            .count();
        if !(1..=9).contains(&frac) || bytes.get(20 + frac) != Some(&b'Z') {
            return line;
        }
        20 + frac + 1
    } else {
        return line;
    };
    if matches!(bytes.get(after_z), Some(b' ' | b'\t')) {
        &line[after_z + 1..]
    } else {
        line
    }
}

#[cfg(test)]
pub(crate) fn clean_line(raw: &str) -> CleanLine {
    let mut cleaned = clean_line_segments(raw);
    let seg = cleaned.segments.pop().unwrap_or(CleanSegment {
        text: String::new(),
        malformed_escape: false,
        stripped_control: false,
        is_complete: true,
    });
    CleanLine {
        text: seg.text,
        had_ansi: cleaned.had_ansi,
        malformed_escape: cleaned.malformed_escape,
        stripped_control: cleaned.stripped_control,
    }
}
