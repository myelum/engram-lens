//! Conservative ANSI/OSC escape stripping, CR segment preservation, and GHA timestamp trimming.

use super::{detect::classify_anchor, noise::is_noise_line};

const MAX_CR_ANCHOR_SEGMENTS: usize = 8;
const MAX_CR_NON_NOISE_SEGMENTS: usize = 8;

pub(crate) struct CleanLine {
    pub text: String,
    pub had_ansi: bool,
    pub malformed_escape: bool,
    pub cr_segments_clipped: bool,
}

pub(crate) struct CleanLines {
    pub segments: Vec<String>,
    pub had_ansi: bool,
    pub malformed_escape: bool,
    pub cr_segments_clipped: bool,
}

/// Strip valid ANSI/OSC escapes, CR overwrites, control bytes, and GHA timestamps.
/// Retains ALL anchor-bearing AND unexplained (non-noise) CR segments up to bounded caps,
/// signaling `cr_segments_clipped` if any non-noise or anchor segment had to be omitted.
/// Only verified benign progress/noise segments (`is_noise_line`) before a later segment are dropped.
pub(crate) fn clean_line_segments(raw: &str) -> CleanLines {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let trimmed_cr = raw.trim_end_matches('\r');
    if !trimmed_cr.contains('\r') {
        let single = clean_segment(trimmed_cr);
        return CleanLines {
            segments: vec![single.text],
            had_ansi: single.had_ansi,
            malformed_escape: single.malformed_escape,
            cr_segments_clipped: false,
        };
    }
    let mut had_ansi = false;
    let mut malformed_escape = false;
    let mut cr_segments_clipped = false;
    let mut anchors: Vec<String> = Vec::new();
    let mut non_noise: Vec<String> = Vec::new();
    let mut last_non_empty: Option<String> = None;
    for part in trimmed_cr.split('\r') {
        if part.is_empty() {
            continue;
        }
        let cleaned = clean_segment(part);
        had_ansi |= cleaned.had_ansi;
        malformed_escape |= cleaned.malformed_escape;
        if cleaned.text.trim().is_empty() {
            continue;
        }
        if classify_anchor(&cleaned.text).is_some() {
            if anchors.last().map(String::as_str) != Some(cleaned.text.as_str()) {
                if anchors.len() < MAX_CR_ANCHOR_SEGMENTS {
                    anchors.push(cleaned.text.clone());
                } else {
                    cr_segments_clipped = true;
                }
            }
        } else if !is_noise_line(&cleaned.text)
            && non_noise.last().map(String::as_str) != Some(cleaned.text.as_str())
        {
            if non_noise.len() < MAX_CR_NON_NOISE_SEGMENTS {
                non_noise.push(cleaned.text.clone());
            } else {
                cr_segments_clipped = true;
            }
        }
        last_non_empty = Some(cleaned.text);
    }
    let segments = if !anchors.is_empty() {
        let mut combined = non_noise;
        combined.extend(anchors);
        combined
    } else if !non_noise.is_empty() {
        if let Some(last) = last_non_empty
            && non_noise.last().map(String::as_str) != Some(last.as_str())
        {
            non_noise.push(last);
        }
        non_noise
    } else if let Some(last) = last_non_empty {
        vec![last]
    } else {
        vec![String::new()]
    };
    CleanLines {
        segments,
        had_ansi,
        malformed_escape,
        cr_segments_clipped,
    }
}

/// Single-line cleaner that preserves the primary cleaned segment (including CR overwrites).
pub(crate) fn clean_line(raw: &str) -> CleanLine {
    let mut cleaned = clean_line_segments(raw);
    let text = cleaned.segments.pop().unwrap_or_default();
    CleanLine {
        text,
        had_ansi: cleaned.had_ansi,
        malformed_escape: cleaned.malformed_escape,
        cr_segments_clipped: cleaned.cr_segments_clipped,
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
        if b < 0x20 && b != b'\t' {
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
        cr_segments_clipped: false,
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
        j += 1;
    }
    (start + 2, true)
}

fn strip_gha_timestamp(line: &str) -> &str {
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
