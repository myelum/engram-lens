//! Conservative ANSI/OSC escape stripping, CR segment preservation, and GHA timestamp trimming.

use super::{detect::classify_anchor, noise::is_noise_line};

const MAX_CR_ANCHOR_SEGMENTS: usize = 8;
const MAX_CR_NON_NOISE_SEGMENTS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CleanSegment {
    pub text: String,
    pub malformed_escape: bool,
    pub stripped_control: bool,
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
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let trimmed_cr = raw.trim_end_matches('\r');
    if !trimmed_cr.contains('\r') {
        let single = clean_segment(trimmed_cr);
        return CleanLines {
            segments: vec![CleanSegment {
                text: single.text,
                malformed_escape: single.malformed_escape,
                stripped_control: single.stripped_control,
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
    for part in trimmed_cr.split('\r') {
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
        };
        let is_anchor = classify_anchor(&seg.text).is_some();
        let ignorable_noise = !is_anchor
            && !seg.stripped_control
            && !seg.malformed_escape
            && is_noise_line(&seg.text);
        if !ignorable_noise {
            if kept.last() != Some(&seg) {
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
            }
            last_non_empty = Some((seg, false));
        } else {
            last_non_empty = Some((seg, true));
        }
    }
    if let Some((last, was_ignorable_noise)) = last_non_empty {
        if was_ignorable_noise && kept.last() != Some(&last) {
            kept.push(last);
        }
    } else {
        kept.push(CleanSegment {
            text: String::new(),
            malformed_escape: false,
            stripped_control: false,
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

fn clean_segment(segment: &str) -> CleanLine {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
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
        let b = bytes[i];
        if (b < 0x20 && b != b'\t') || b == 0x7f {
            stripped_control = true;
            i += 1;
            continue;
        }
        out.push(b);
        i += 1;
    }
    let stripped = String::from_utf8_lossy(&out);
    let no_ts = strip_gha_timestamp(&stripped);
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

fn skip_csi(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut j = start + 2;
    let limit = (start + 64).min(bytes.len());
    while j < limit {
        let b = bytes[j];
        if matches!(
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
        ) {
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
        if bytes[j] < 0x20 || bytes[j] == 0x7f {
            return (start + 2, true);
        }
        j += 1;
    }
    (start + 2, true)
}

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
    let Some(z_pos) = bytes[19..bytes.len().min(36)]
        .iter()
        .position(|&b| b == b'Z')
    else {
        return line;
    };
    let after_z = 19 + z_pos + 1;
    if bytes.get(after_z) == Some(&b' ') {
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
    });
    CleanLine {
        text: seg.text,
        had_ansi: cleaned.had_ansi,
        malformed_escape: cleaned.malformed_escape,
        stripped_control: cleaned.stripped_control,
    }
}
