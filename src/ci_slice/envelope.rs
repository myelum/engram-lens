//! Streaming SHA-256, anchor-first window budgeting, and bounded `ir.v1`/`json`/`text` rendering.

use super::{RetainedLine, SliceResult};
use crate::doctor::json_str;
use std::fmt::Write as _;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher (O(1) memory, zero external crates).
pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    pub(crate) fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + need].copy_from_slice(&data[..need]);
            self.buf_len += need;
            data = &data[need..];
            if self.buf_len == 64 {
                compress_block(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for block in chunks {
            compress_block(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub(crate) fn finish(mut self) -> String {
        let bit_len = self.total_bytes.wrapping_mul(8);
        let mut pad = [0u8; 128];
        pad[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        pad[self.buf_len] = 0x80;
        let total_len = if self.buf_len + 9 <= 64 { 64 } else { 128 };
        pad[total_len - 8..total_len].copy_from_slice(&bit_len.to_be_bytes());
        let (blocks, _) = pad[..total_len].as_chunks::<64>();
        for block in blocks {
            compress_block(&mut self.state, block);
        }
        let mut hex = String::with_capacity(64);
        for word in self.state {
            let _ = write!(hex, "{word:08x}");
        }
        hex
    }
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let (words, _) = block.as_chunks::<4>();
    for (idx, chunk) in words.iter().enumerate() {
        w[idx] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(delta);
    }
}

/// Truncate `text` to at most `max_bytes` on a valid UTF-8 codepoint boundary.
pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// Build an anchor-first bounded window within `max_lines` and `max_bytes`.
pub(crate) fn build_window(
    lines: &[RetainedLine],
    max_lines: usize,
    max_bytes: usize,
) -> (String, bool) {
    if lines.is_empty() || max_lines == 0 || max_bytes == 0 {
        return (String::new(), !lines.is_empty());
    }
    let mut truncated = false;
    let line_bounded: Vec<RetainedLine> = if lines.len() > max_lines {
        truncated = true;
        if max_lines <= 3 {
            lines[..max_lines].to_vec()
        } else {
            let head = ((max_lines * 7) / 10).clamp(1, max_lines - 2);
            let tail = max_lines - head - 1;
            let omitted = lines.len() - head - tail;
            let mut merged = Vec::with_capacity(max_lines);
            merged.extend_from_slice(&lines[..head]);
            merged.push(RetainedLine::marker(format!(
                "... [{omitted} lines omitted] ..."
            )));
            merged.extend_from_slice(&lines[lines.len() - tail..]);
            merged
        }
    } else {
        lines.to_vec()
    };

    let full_len: usize = line_bounded
        .iter()
        .enumerate()
        .map(|(i, l)| l.text.len() + usize::from(i > 0))
        .sum();
    if full_len <= max_bytes {
        let joined = line_bounded
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        return (joined, truncated);
    }

    // Byte pressure: budget failure anchors FIRST, then nearest context & tail.
    let order = priority_order(&line_bounded);
    let mut chosen = vec![false; line_bounded.len()];
    let mut used = 0usize;
    let mut count = 0usize;
    for idx in order {
        let cost = line_bounded[idx].text.len() + usize::from(count > 0);
        if used + cost <= max_bytes {
            chosen[idx] = true;
            used += cost;
            count += 1;
        }
    }
    if count == 0 {
        let primary = line_bounded
            .iter()
            .find(|l| l.is_anchor)
            .or_else(|| line_bounded.last())
            .expect("non-empty");
        let (cut, _) = truncate_utf8(&primary.text, max_bytes);
        return (cut.to_owned(), true);
    }
    let mut out = String::with_capacity(used);
    for (idx, line) in line_bounded.iter().enumerate() {
        if chosen[idx] {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&line.text);
        }
    }
    (out, true)
}

fn priority_order(lines: &[RetainedLine]) -> Vec<usize> {
    let anchors: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| l.is_anchor.then_some(i))
        .collect();
    let mut order = Vec::with_capacity(lines.len());
    let mut seen = vec![false; lines.len()];
    let mut push = |i: usize| {
        if !seen[i] {
            seen[i] = true;
            order.push(i);
        }
    };
    if let Some(&first) = anchors.first() {
        push(first);
    }
    if let Some(&last) = anchors.last() {
        push(last);
    }
    for &a in &anchors {
        push(a);
    }
    for &a in &anchors {
        for delta in 1..=6 {
            if a + delta < lines.len() {
                push(a + delta);
            }
            if let Some(prev) = a.checked_sub(delta) {
                push(prev);
            }
        }
    }
    for i in (0..lines.len()).rev() {
        push(i);
    }
    order
}

/// Render bounded plain text output with anchor preservation under tight `--max-bytes`.
pub(crate) fn render_text(result: &SliceResult, max_lines: usize, max_bytes: usize) -> String {
    let sha_short = &result.stats.input_sha256[..12];
    let header = format!(
        "# ci-slice outcome={} stage0_resolved={} input_lines={} kept_lines={} sha256={sha_short}",
        result.outcome.as_str(),
        result.stage0_resolved,
        result.stats.input_lines,
        result.stats.kept_lines,
    );
    if !result.window.is_empty() && max_bytes < header.len() + 16 {
        let mut body = result.window.clone();
        if body.len() < max_bytes {
            body.push('\n');
        }
        let (capped, _) = truncate_utf8(&body, max_bytes);
        return capped.to_owned();
    }
    let mut full = header;
    if !result.window.is_empty() && max_lines > 1 {
        for line in result.window.lines().take(max_lines - 1) {
            if full.len() + 1 + line.len() + 1 > max_bytes {
                break;
            }
            full.push('\n');
            full.push_str(line);
        }
    }
    full.push('\n');
    let (capped, _) = truncate_utf8(&full, max_bytes);
    capped.to_owned()
}

/// Render a valid `ir.v1` JSON envelope strictly enforcing `max_bytes` (down to the minimum
/// valid JSON envelope floor) and computing `approx_emitted_tokens` from actual emitted bytes.
pub(crate) fn render_bounded_json(
    result: &mut SliceResult,
    window_lines: &[RetainedLine],
    max_lines: usize,
    max_bytes: usize,
    pretty: bool,
) -> String {
    let mut rendered = render_json_once(result, pretty);
    if rendered.len() > max_bytes {
        result.stats.truncated = true;
        // Shrink window first using anchor-first budgeting to fit within total envelope budget.
        let saved_window = std::mem::take(&mut result.window);
        let base_no_win = render_json_once(result, pretty).len();
        if base_no_win < max_bytes {
            let avail = max_bytes - base_no_win;
            let (new_win, _) = build_window(window_lines, max_lines, avail);
            result.window = new_win;
            trim_window_for_json_escape(result, max_bytes, pretty);
        } else {
            // Even without window, envelope + anchors exceeds max_bytes: drop anchors first.
            let _ = saved_window;
            while !result.anchors.is_empty() && render_json_once(result, pretty).len() > max_bytes {
                result.anchors.pop();
            }
        }
        sync_window_stats(result);
        rendered = render_json_once(result, pretty);
    }
    // Fixed-point convergence so `approx_emitted_tokens` reflects actual serialized bytes.
    for _ in 0..3 {
        let tokens = rendered.len().div_ceil(4);
        if result.stats.approx_emitted_tokens == tokens && rendered.len() <= max_bytes {
            break;
        }
        result.stats.approx_emitted_tokens = tokens;
        rendered = render_json_once(result, pretty);
        if rendered.len() > max_bytes && !result.window.is_empty() {
            result.stats.truncated = true;
            trim_window_for_json_escape(result, max_bytes, pretty);
            sync_window_stats(result);
            rendered = render_json_once(result, pretty);
        }
    }
    rendered
}

fn trim_window_for_json_escape(result: &mut SliceResult, max_bytes: usize, pretty: bool) {
    while !result.window.is_empty() {
        let len = render_json_once(result, pretty).len();
        if len <= max_bytes {
            break;
        }
        let excess = len - max_bytes;
        let target = result.window.len().saturating_sub(excess.max(1));
        let (cut, _) = truncate_utf8(&result.window, target);
        result.window = cut.to_owned();
    }
}

fn sync_window_stats(result: &mut SliceResult) {
    result.stats.kept_lines = if result.window.is_empty() {
        0
    } else {
        result.window.lines().count()
    };
    result.stats.kept_bytes = result.window.len();
    result.stats.dropped_lines = result
        .stats
        .input_lines
        .saturating_sub(result.stats.kept_lines);
}

fn render_json_once(result: &SliceResult, pretty: bool) -> String {
    let (nl, i1, i2, i3, sp) = if pretty {
        ("\n", "  ", "    ", "      ", " ")
    } else {
        ("", "", "", "", "")
    };
    let f = &result.failure;
    let s = &result.stats;
    let mut out = String::with_capacity(result.window.len() + 512);
    let _ = write!(
        out,
        "{{{nl}{i1}\"schema\":{sp}\"ir.v1\",{nl}{i1}\"stage0_resolved\":{sp}{},{nl}{i1}\"outcome\":{sp}{},{nl}{i1}\"failure\":{sp}{{{nl}{i2}\"error_code\":{sp}{},{nl}{i2}\"primary_file\":{sp}{},{nl}{i2}\"line_number\":{sp}{},{nl}{i2}\"failing_test\":{sp}{}{nl}{i1}}},{nl}{i1}\"stats\":{sp}{{{nl}{i2}\"input_lines\":{sp}{},{nl}{i2}\"input_bytes\":{sp}{},{nl}{i2}\"kept_lines\":{sp}{},{nl}{i2}\"kept_bytes\":{sp}{},{nl}{i2}\"dropped_lines\":{sp}{},{nl}{i2}\"ansi_stripped\":{sp}{},{nl}{i2}\"truncated\":{sp}{},{nl}{i2}\"approx_raw_tokens\":{sp}{},{nl}{i2}\"approx_emitted_tokens\":{sp}{},{nl}{i2}\"input_sha256\":{sp}{}{nl}{i1}}},{nl}{i1}\"anchors\":{sp}[",
        result.stage0_resolved,
        json_str(result.outcome.as_str()),
        opt_json_str(f.error_code.as_deref()),
        opt_json_str(f.primary_file.as_deref()),
        opt_json_u64(f.line_number),
        opt_json_str(f.failing_test.as_deref()),
        s.input_lines,
        s.input_bytes,
        s.kept_lines,
        s.kept_bytes,
        s.dropped_lines,
        s.ansi_stripped,
        s.truncated,
        s.approx_raw_tokens,
        s.approx_emitted_tokens,
        json_str(&s.input_sha256),
    );
    for (idx, anchor) in result.anchors.iter().enumerate() {
        let sep = if idx + 1 < result.anchors.len() {
            ","
        } else {
            ""
        };
        let _ = write!(
            out,
            "{nl}{i2}{{{nl}{i3}\"kind\":{sp}{},{nl}{i3}\"line\":{sp}{},{nl}{i3}\"text\":{sp}{}{nl}{i2}}}{sep}",
            json_str(anchor.kind),
            anchor.line,
            json_str(&anchor.text),
        );
    }
    if !result.anchors.is_empty() && pretty {
        out.push('\n');
        out.push_str(i1);
    }
    let _ = writeln!(
        out,
        "],{nl}{i1}\"window\":{sp}{}{nl}}}",
        json_str(&result.window),
    );
    out
}

fn opt_json_str(val: Option<&str>) -> String {
    val.map_or_else(|| "null".to_owned(), json_str)
}

fn opt_json_u64(val: Option<u64>) -> String {
    val.map_or_else(|| "null".to_owned(), |n| n.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_sha256_matches_nist_vectors_across_chunk_sizes() {
        for (input, expected) in [
            (
                b"".as_slice(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc".as_slice(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice(),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            for chunk_size in [1, 7, 64, 128] {
                let mut h = Sha256::new();
                for chunk in input.chunks(chunk_size) {
                    h.update(chunk);
                }
                assert_eq!(h.finish(), expected);
            }
        }
    }

    #[test]
    fn utf8_truncation_never_splits_multibyte_codepoints() {
        let text = "a🦀b日本語c";
        for cap in 0..=text.len() + 2 {
            let (slice, cut) = truncate_utf8(text, cap);
            assert!(slice.len() <= cap);
            assert_eq!(cut, slice.len() < text.len());
            assert!(text.starts_with(slice));
        }
    }
}
