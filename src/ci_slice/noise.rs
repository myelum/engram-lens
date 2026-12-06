//! Strict full-line benign build/progress/passing-test noise classifiers.
//!
//! Every rule validates a complete line shape so arbitrary unexplained suffixes
//! (e.g., `Starting disk crashed`) never match noise and can never be masked by
//! a subsequent completion marker.

use super::green::{contains_suspicious_word, is_valid_duration, is_valid_ident, parse_ascii_u64};

/// Returns `true` ONLY for strictly validated build/progress/passing-test noise lines.
pub(crate) fn is_noise_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() || contains_suspicious_word(t) {
        return false;
    }
    is_exact_static_noise(t)
        || is_cargo_crate_progress(t)
        || is_nextest_starting(t)
        || is_nextest_pass_skip(t)
        || is_cargo_building_bar(t)
        || is_cargo_running(t)
        || is_cargo_doctests(t)
        || is_libtest_running(t)
        || is_libtest_pass_line(t)
        || is_pytest_pass_line(t)
        || is_bun_install(t)
        || is_runner_or_cache_meta(t)
}

fn is_exact_static_noise(t: &str) -> bool {
    const EXACT: &[&str] = &[
        "Updating crates.io index",
        "##[endgroup]",
        "Post job cleanup",
        "Post job cleanup.",
        "Resolving dependencies",
        "Resolving dependencies...",
        "Saved lockfile",
    ];
    if EXACT.contains(&t) {
        return true;
    }
    const LOCK_TARGETS: &[&str] = &[
        "package cache",
        "build directory",
        "artifact directory",
        "the crate index",
        "the registry index",
        "cargo home",
        "staging directory",
    ];
    t.strip_prefix("Blocking waiting for file lock on ")
        .is_some_and(|rest| LOCK_TARGETS.contains(&rest))
}

/// Strictly match Cargo's `Verb <crate> v<semver> [(<path_or_url>)]` or `Verb <N> crates/packages`.
fn is_cargo_crate_progress(t: &str) -> bool {
    const CARGO_VERBS: &[&str] = &[
        "Compiling ",
        "Checking ",
        "Downloading ",
        "Downloaded ",
        "Locking ",
        "Adding ",
        "Removing ",
        "Fresh ",
        "Dirty ",
        "Packaging ",
        "Archiving ",
        "Uploading ",
        "Documenting ",
        "Fetching ",
        "Unpacking ",
    ];
    let Some(rest) = CARGO_VERBS.iter().find_map(|v| t.strip_prefix(v)) else {
        return false;
    };
    let mut parts = rest.splitn(3, ' ');
    let (Some(first), Some(second)) = (parts.next(), parts.next()) else {
        return false;
    };
    let tail = parts.next().map(str::trim).unwrap_or("");
    if is_valid_ident(first)
        && is_valid_v_semver(second)
        && (tail.is_empty() || is_valid_paren_path(tail))
    {
        return true;
    }
    parse_ascii_u64(first).is_some()
        && matches!(second, "crate" | "crates" | "package" | "packages")
        && (tail.is_empty()
            || tail == "to latest compatible versions"
            || is_valid_download_tail(tail))
}

/// Strictly match nextest `Starting <N> test(s) across <M> binar(y|ies)` with optional metadata.
fn is_nextest_starting(t: &str) -> bool {
    let Some(rest) = t.strip_prefix("Starting ") else {
        return false;
    };
    let mut toks = rest.split_whitespace();
    let (Some(n), Some(tw), Some(across), Some(m), Some(bw)) = (
        toks.next(),
        toks.next(),
        toks.next(),
        toks.next(),
        toks.next(),
    ) else {
        return false;
    };
    let Some(n_val) = parse_ascii_u64(n) else {
        return false;
    };
    let Some(m_val) = parse_ascii_u64(m) else {
        return false;
    };
    let expected_tw = if n_val == 1 { "test" } else { "tests" };
    let expected_bw = if m_val == 1 { "binary" } else { "binaries" };
    if tw != expected_tw || across != "across" || bw != expected_bw {
        return false;
    }
    let tail = rest.split_once(bw).map_or("", |(_, after)| after.trim());
    is_valid_nextest_starting_tail(tail)
}

fn is_valid_nextest_starting_tail(mut tail: &str) -> bool {
    let (mut seen_skipped, mut seen_run_id) = (false, false);
    while !tail.is_empty() {
        let Some((inner, after)) = tail.strip_prefix('(').and_then(|s| s.split_once(')')) else {
            return false;
        };
        if let Some(num) = inner.strip_suffix(" skipped") {
            if seen_skipped || parse_ascii_u64(num).is_none() {
                return false;
            }
            seen_skipped = true;
        } else if let Some(id_rest) = inner.strip_prefix("run ID: ") {
            let ok = match id_rest.split_once(", nextest profile: ") {
                Some((id, prof)) => is_valid_ident(id.trim()) && is_valid_ident(prof.trim()),
                None => is_valid_ident(id_rest.trim()),
            };
            if seen_run_id || !ok {
                return false;
            }
            seen_run_id = true;
        } else {
            return false;
        }
        tail = after.trim();
    }
    true
}

/// Strictly match nextest `PASS [0.012s] [(1/10)] <bin> <test>` or `SKIP [...]`.
fn is_nextest_pass_skip(t: &str) -> bool {
    let Some(rest) = t
        .strip_prefix("PASS [")
        .or_else(|| t.strip_prefix("SKIP ["))
    else {
        return false;
    };
    let Some((dur, after)) = rest.split_once(']') else {
        return false;
    };
    if !is_valid_duration(dur.trim()) {
        return false;
    }
    let mut toks = after.split_whitespace().peekable();
    if toks
        .peek()
        .is_some_and(|tok| strip_parens(tok).is_some_and(is_slash_ratio))
    {
        let _ = toks.next();
    }
    let (Some(bin_tok), Some(test_tok), None) = (toks.next(), toks.next(), toks.next()) else {
        return false;
    };
    (bin_tok.contains("::") || test_tok.contains("::"))
        && is_valid_test_token(bin_tok)
        && is_valid_test_token(test_tok)
}

/// Strictly match Cargo `Building [===>  ] 12/45[: crate_a, crate_b(bin)]`.
fn is_cargo_building_bar(t: &str) -> bool {
    let Some((bar, after)) = t.strip_prefix("Building [").and_then(|r| r.split_once(']')) else {
        return false;
    };
    if bar.is_empty() || !bar.bytes().all(|b| matches!(b, b'=' | b'>' | b' ')) {
        return false;
    }
    let after = after.trim();
    let (ratio, list) = match after.split_once(':') {
        Some((r, l)) => (r.trim(), Some(l.trim())),
        None => (after, None),
    };
    if !is_slash_ratio(ratio) {
        return false;
    }
    list.is_none_or(|items| {
        !items.is_empty() && items.split(',').map(str::trim).all(is_building_crate_item)
    })
}

fn is_building_crate_item(item: &str) -> bool {
    const KINDS: &[&str] = &[
        "lib",
        "bin",
        "test",
        "bench",
        "example",
        "build",
        "proc-macro",
        "build script",
        "custom-build",
    ];
    match item.split_once('(') {
        Some((name, rest)) => rest
            .strip_suffix(')')
            .is_some_and(|k| is_valid_ident(name.trim()) && KINDS.contains(&k)),
        None => is_valid_ident(item),
    }
}

/// Strictly match Cargo `Running unittests <src.rs> [(<bin>)]` or `Running (tests|benches)/<src.rs>`.
fn is_cargo_running(t: &str) -> bool {
    let Some(rest) = t.strip_prefix("Running ") else {
        return false;
    };
    let rest = if let Some(after) = rest.strip_prefix("unittests ") {
        after.trim()
    } else if rest.starts_with("tests/") || rest.starts_with("benches/") {
        rest.trim()
    } else {
        return false;
    };
    let mut toks = rest.split_whitespace();
    let Some(src_path) = toks.next() else {
        return false;
    };
    if !is_valid_path_token(src_path) || !src_path.ends_with(".rs") {
        return false;
    }
    match (toks.next(), toks.next()) {
        (None, None) => true,
        (Some(bin_paren), None) => strip_parens(bin_paren)
            .is_some_and(|p| is_valid_path_token(p) && (p.contains('/') || p.contains('\\'))),
        _ => false,
    }
}

fn is_cargo_doctests(t: &str) -> bool {
    t.strip_prefix("Doc-tests ")
        .is_some_and(|name| is_valid_ident(name.trim()) && !name.contains(' '))
}

fn is_libtest_running(t: &str) -> bool {
    let Some(rest) = t.strip_prefix("running ") else {
        return false;
    };
    let mut toks = rest.split_whitespace();
    let Some(n) = toks.next().and_then(parse_ascii_u64) else {
        return false;
    };
    let expected = if n == 1 { "test" } else { "tests" };
    (toks.next(), toks.next()) == (Some(expected), None)
}

fn is_libtest_pass_line(t: &str) -> bool {
    let Some(mid) = t.strip_prefix("test ").and_then(|r| {
        r.strip_suffix(" ... ok")
            .or_else(|| r.strip_suffix(" ... ignored"))
    }) else {
        return false;
    };
    if is_valid_test_token(mid) {
        return true;
    }
    let mid = mid.strip_suffix(" - compile").unwrap_or(mid);
    let Some((file, rest)) = mid.split_once(" - ") else {
        return false;
    };
    let Some((sym, line_part)) = rest.split_once(" (line ") else {
        return false;
    };
    line_part.strip_suffix(')').is_some_and(|num| {
        is_valid_path_token(file)
            && file.ends_with(".rs")
            && is_valid_test_token(sym)
            && parse_ascii_u64(num).is_some()
    })
}

fn is_pytest_pass_line(t: &str) -> bool {
    let Some((node, tail)) = t.split_once(" PASSED") else {
        return false;
    };
    if !node.contains(".py::") || !is_valid_test_token(node) {
        return false;
    }
    tail.is_empty()
        || tail
            .strip_prefix(" [")
            .and_then(|s| s.strip_suffix("%]"))
            .and_then(parse_ascii_u64)
            .is_some_and(|pct| pct <= 100)
}

fn is_bun_install(t: &str) -> bool {
    if t == "bun install" {
        return true;
    }
    let Some(rest) = t.strip_prefix("bun install ") else {
        return false;
    };
    let mut toks = rest.split_whitespace();
    if !toks.next().is_some_and(is_valid_v_semver) {
        return false;
    }
    match (toks.next(), toks.next()) {
        (None, None) => true,
        (Some(rev), None) => strip_parens(rev)
            .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())),
        _ => false,
    }
}

fn is_runner_or_cache_meta(t: &str) -> bool {
    if let Some(rest) = t.strip_prefix("Current runner version:") {
        return rest
            .trim()
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .is_some_and(is_valid_semver);
    }
    if let Some(rest) = t
        .strip_prefix("Cache restored from key:")
        .or_else(|| t.strip_prefix("Cache restored from key "))
        .or_else(|| t.strip_prefix("cachedir:"))
        .or_else(|| t.strip_prefix("rootdir:"))
    {
        return is_valid_path_token(rest.trim());
    }
    if let Some(rest) = t.strip_prefix("Using cached ") {
        let mut parts = rest.trim().splitn(2, ' ');
        let Some(pkg) = parts.next() else {
            return false;
        };
        let tail = parts.next().map(str::trim).unwrap_or("");
        let tail_ok = tail.is_empty() || strip_parens(tail).is_some_and(is_valid_byte_size);
        return is_valid_path_token(pkg) && (pkg.contains('.') || pkg.contains('-')) && tail_ok;
    }
    if let Some(rest) = t
        .strip_prefix("Installing collected packages:")
        .or_else(|| t.strip_prefix("plugins:"))
    {
        let items = rest.trim();
        return !items.is_empty() && items.split(',').map(str::trim).all(is_valid_test_token);
    }
    false
}

fn strip_parens(s: &str) -> Option<&str> {
    s.strip_prefix('(')?.strip_suffix(')')
}

fn is_valid_v_semver(tok: &str) -> bool {
    tok.strip_prefix('v').is_some_and(is_valid_semver)
}

fn is_valid_semver(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

fn is_valid_paren_path(tail: &str) -> bool {
    let Some(inner) = strip_parens(tail) else {
        return false;
    };
    if inner.is_empty()
        || inner.contains(char::is_whitespace)
        || !inner.bytes().all(is_valid_paren_path_byte)
    {
        return false;
    }
    if let Some(rest) = inner
        .strip_prefix("https://")
        .or_else(|| inner.strip_prefix("http://"))
        .or_else(|| inner.strip_prefix("file://"))
        .or_else(|| inner.strip_prefix("git+"))
    {
        return !rest.is_empty();
    }
    let win_drive = inner.len() >= 3
        && inner.as_bytes()[0].is_ascii_alphabetic()
        && inner.as_bytes()[1] == b':'
        && matches!(inner.as_bytes()[2], b'/' | b'\\');
    if win_drive {
        return inner.len() > 3;
    }
    const PREFIXES: &[&str] = &["/", "./", "../", "~/", "\\\\"];
    PREFIXES.iter().any(|p| inner.starts_with(p)) || inner.contains('/') || inner.contains('\\')
}

fn is_valid_paren_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'/' | b'\\'
                | b'.'
                | b'_'
                | b'-'
                | b':'
                | b'+'
                | b'@'
                | b'~'
                | b'#'
                | b'?'
                | b'='
                | b'&'
                | b'%'
        )
}

fn is_valid_download_tail(tail: &str) -> bool {
    tail.rsplit_once(" in ").is_some_and(|(size_part, dur)| {
        strip_parens(size_part.trim()).is_some_and(is_valid_byte_size)
            && is_valid_duration(dur.trim())
    })
}

fn is_valid_byte_size(text: &str) -> bool {
    const UNITS: &[&str] = &[
        "B", "kB", "KB", "MB", "GB", "TB", "KiB", "MiB", "GiB", "TiB",
    ];
    let mut parts = text.split_whitespace();
    let (Some(num), Some(unit), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let valid_num = match num.split_once('.') {
        Some((a, b)) => !a.is_empty() && !b.is_empty() && all_digits(a) && all_digits(b),
        None => !num.is_empty() && all_digits(num),
    };
    valid_num && UNITS.contains(&unit)
}

fn all_digits(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit())
}

fn is_slash_ratio(tok: &str) -> bool {
    tok.split_once('/')
        .is_some_and(|(a, b)| parse_ascii_u64(a).is_some() && parse_ascii_u64(b).is_some())
}

fn is_valid_test_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'-' | b':' | b'.' | b'/' | b'\\' | b'$' | b'[' | b']' | b'<' | b'>'
                )
        })
}

fn is_valid_path_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'-' | b'.' | b'/' | b'\\' | b':' | b'@' | b'+')
        })
}
