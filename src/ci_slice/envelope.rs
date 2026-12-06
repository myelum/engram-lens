//! Deterministic SHA-256 input digest and `ir.v1` / `json` / `text` envelope renderers.

use super::SliceResult;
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

/// Compute a lowercase 64-hex-char FIPS 180-4 SHA-256 digest without external crates.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let (chunks, rem) = data.as_chunks::<64>();
    for block in chunks {
        compress_block(&mut state, block);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_len = if rem.len() + 9 <= 64 { 64 } else { 128 };
    pad[total_len - 8..total_len].copy_from_slice(&bit_len.to_be_bytes());
    let (pad_blocks, _) = pad[..total_len].as_chunks::<64>();
    for block in pad_blocks {
        compress_block(&mut state, block);
    }
    let mut hex = String::with_capacity(64);
    for word in state {
        let _ = write!(hex, "{word:08x}");
    }
    hex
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

/// Render bounded plain text output with a 1-line deterministic metadata header.
pub(crate) fn render_text(result: &SliceResult, max_lines: usize, max_bytes: usize) -> String {
    let sha_short = &result.stats.input_sha256[..12];
    let mut full = format!(
        "# ci-slice outcome={} stage0_resolved={} input_lines={} kept_lines={} sha256={sha_short}",
        result.outcome.as_str(),
        result.stage0_resolved,
        result.stats.input_lines,
        result.stats.kept_lines,
    );
    if !result.window.is_empty() && max_lines > 1 {
        for line in result.window.lines().take(max_lines - 1) {
            full.push('\n');
            full.push_str(line);
        }
    }
    full.push('\n');
    let (capped, _) = truncate_utf8(&full, max_bytes);
    capped.to_owned()
}

/// Render the `ir.v1` JSON envelope (compact for `--format ir`, indented for `--format json`).
pub(crate) fn render_json(result: &SliceResult, pretty: bool) -> String {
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
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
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
