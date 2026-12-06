//! Strict full-line completion marker and Cargo progress grammar validators.

/// Returns `true` ONLY for strictly validated overall clean completion signals.
/// Rejects malformed durations, duplicate counts, inconsistent nextest totals, and junk suffixes.
pub(crate) fn is_green_signal(line: &str) -> bool {
    let t = line.trim();
    if t == "EXIT_CODE=0" {
        return true;
    }
    if let Some(rest) = t.strip_prefix("Finished ") {
        return is_valid_cargo_finished(rest);
    }
    if let Some(rest) = t.strip_prefix("test result: ok.") {
        return is_valid_libtest_ok(rest);
    }
    if let Some(rest) = t.strip_prefix("Summary [") {
        return is_valid_nextest_ok(rest);
    }
    if t.starts_with("===") && t.ends_with("===") {
        return is_valid_pytest_ok(t);
    }
    false
}

/// Strictly match Cargo's `Finished <profile> [[opts]] [target(s)] in <duration>`.
fn is_valid_cargo_finished(rest: &str) -> bool {
    let Some((before_in, dur_part)) = rest.split_once(" in ") else {
        return false;
    };
    if !is_valid_duration(dur_part.trim()) {
        return false;
    }
    let mut head = before_in.trim();
    if let Some(stripped) = head.strip_suffix(" target(s)") {
        head = stripped.trim();
    }
    if let Some(open) = head.find('[') {
        if !head.ends_with(']') {
            return false;
        }
        let opts = &head[open + 1..head.len() - 1];
        if opts.is_empty()
            || !opts
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'+' | b'-' | b'_' | b','))
            || contains_suspicious_word(opts)
        {
            return false;
        }
        head = head[..open].trim();
    }
    if let Some(prof) = head.strip_suffix(" profile") {
        let name = prof
            .strip_prefix('`')
            .and_then(|s| s.strip_suffix('`'))
            .unwrap_or(prof);
        return is_valid_ident(name) && !contains_suspicious_word(name);
    }
    matches!(head, "dev" | "release" | "test" | "bench")
}

fn is_valid_libtest_ok(rest: &str) -> bool {
    let (mut passed, mut failed, mut ignored, mut measured, mut filtered, mut finished) =
        (false, false, false, false, false, false);
    for clause in rest.split(';').map(str::trim).filter(|c| !c.is_empty()) {
        if let Some(dur) = clause.strip_prefix("finished in ") {
            if finished || !is_valid_duration(dur.trim()) {
                return false;
            }
            finished = true;
            continue;
        }
        if let Some(num) = clause.strip_suffix(" filtered out") {
            if filtered || parse_ascii_u64(num).is_none() {
                return false;
            }
            filtered = true;
            continue;
        }
        let Some((n, label)) = parse_count_label(clause) else {
            return false;
        };
        let slot = match label {
            "passed" => &mut passed,
            "failed" if n == 0 => &mut failed,
            "ignored" => &mut ignored,
            "measured" => &mut measured,
            _ => return false,
        };
        if *slot {
            return false;
        }
        *slot = true;
    }
    passed && failed
}

fn is_valid_nextest_ok(rest: &str) -> bool {
    let Some((dur_part, after_bracket)) = rest.split_once(']') else {
        return false;
    };
    if !is_valid_duration(dur_part.trim()) {
        return false;
    }
    let Some((run_part, clauses)) = after_bracket.split_once(':') else {
        return false;
    };
    let mut rt = run_part.split_whitespace();
    let Some(total_run) = rt.next().and_then(parse_ascii_u64) else {
        return false;
    };
    if !matches!(
        (rt.next(), rt.next(), rt.next()),
        (Some("test" | "tests"), Some("run"), None)
    ) || clauses.contains(';')
    {
        return false;
    }
    let (mut passed_val, mut skipped_val) = (None::<u64>, None::<u64>);
    let (mut seen_failed, mut seen_timed, mut seen_leaked) = (false, false, false);
    for clause in clauses.split(',').map(str::trim) {
        if let Some(num) = clause.strip_suffix(" timed out") {
            if seen_timed || parse_ascii_u64(num) != Some(0) {
                return false;
            }
            seen_timed = true;
            continue;
        }
        let Some((n, label)) = parse_count_label(clause) else {
            return false;
        };
        match label {
            "passed" if passed_val.is_none() => passed_val = Some(n),
            "skipped" if skipped_val.is_none() => skipped_val = Some(n),
            "failed" if n == 0 && !seen_failed => seen_failed = true,
            "leaked" if n == 0 && !seen_leaked => seen_leaked = true,
            _ => return false,
        }
    }
    let Some(passed) = passed_val else {
        return false;
    };
    passed.checked_add(skipped_val.unwrap_or(0)) == Some(total_run)
}

fn is_valid_pytest_ok(line: &str) -> bool {
    let Some((counts, dur)) = line.trim_matches('=').trim().rsplit_once(" in ") else {
        return false;
    };
    if !is_valid_duration(dur.trim()) {
        return false;
    }
    let (mut passed, mut failed, mut err, mut skip, mut desel, mut xfail, mut warn) =
        (false, false, false, false, false, false, false);
    for clause in counts.split(',').map(str::trim) {
        let Some((n, label)) = parse_count_label(clause) else {
            return false;
        };
        let slot = match label {
            "passed" => &mut passed,
            "failed" if n == 0 => &mut failed,
            "error" | "errors" if n == 0 => &mut err,
            "skipped" => &mut skip,
            "deselected" => &mut desel,
            "xfailed" => &mut xfail,
            "warning" | "warnings" => &mut warn,
            _ => return false,
        };
        if *slot {
            return false;
        }
        *slot = true;
    }
    passed
}

/// Strictly validate a single duration (`1.24s`, `250ms`, `1m`, `1m 02s`, `1h 02m 03s`).
/// Rejects multiple dots (`1..2s`), leading/trailing dots (`.5s`, `1.s`), or trailing text.
pub(crate) fn is_valid_duration(text: &str) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        [single] => is_valid_dur_token(single).is_some(),
        [a, b] => matches!(
            (is_valid_dur_token(a), is_valid_dur_token(b)),
            (Some('m'), Some('s')) | (Some('h'), Some('m'))
        ),
        _ => false,
    }
}

fn is_valid_dur_token(tok: &str) -> Option<char> {
    let (num, unit) = if let Some(n) = tok.strip_suffix("ms") {
        (n, 'x')
    } else if let Some(n) = tok.strip_suffix('s') {
        (n, 's')
    } else if let Some(n) = tok.strip_suffix('m') {
        (n, 'm')
    } else {
        (tok.strip_suffix('h')?, 'h')
    };
    let valid_num = match num.split_once('.') {
        Some((int_part, frac_part)) => {
            !int_part.is_empty()
                && !frac_part.is_empty()
                && int_part.bytes().all(|b| b.is_ascii_digit())
                && frac_part.bytes().all(|b| b.is_ascii_digit())
        }
        None => !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()),
    };
    valid_num.then_some(unit)
}

pub(crate) fn contains_suspicious_word(t: &str) -> bool {
    t.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| matches!(w.len(), 5..=8))
        .any(|w| {
            w.eq_ignore_ascii_case("failed")
                || w.eq_ignore_ascii_case("error")
                || w.eq_ignore_ascii_case("errors")
                || w.eq_ignore_ascii_case("panic")
                || w.eq_ignore_ascii_case("panicked")
                || w.eq_ignore_ascii_case("fatal")
                || w.eq_ignore_ascii_case("aborted")
                || w.eq_ignore_ascii_case("segfault")
        })
}

pub(crate) fn parse_ascii_u64(tok: &str) -> Option<u64> {
    let t = tok.trim();
    (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        .then(|| t.parse::<u64>().ok())
        .flatten()
}

fn parse_count_label(clause: &str) -> Option<(u64, &str)> {
    let mut parts = clause.split_whitespace();
    let n = parse_ascii_u64(parts.next()?)?;
    let label = parts.next()?;
    parts.next().is_none().then_some((n, label))
}

fn is_valid_ident(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
