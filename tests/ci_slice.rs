//! End-to-end CLI tests for `engram-lens ci-slice` (ELR v2.0 Stage-0 log pre-filter).

use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

fn engram_lens() -> Command {
    Command::new(env!("CARGO_BIN_EXE_engram-lens"))
}

fn run_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = engram_lens()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn jq_eval(json: &str, filter: &str) -> String {
    let mut child = engram_lens()
        .args(["json", "-r", filter])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(json.as_bytes())
        .unwrap();
    let parsed = child.wait_with_output().unwrap();
    assert!(
        parsed.status.success(),
        "invalid JSON or jq filter failed: {}\ninput:\n{}",
        String::from_utf8_lossy(&parsed.stderr),
        json
    );
    String::from_utf8(parsed.stdout).unwrap().trim().to_owned()
}

#[test]
fn ci_slice_archetype_1_noisy_ansi_cargo_e0308() {
    let mut log = String::new();
    for i in 0..60 {
        log.push_str(&format!(
            "\x1b[1;32m   Compiling\x1b[0m dep_crate_{i} v0.{i}.0 (/workspace/deps/dep_{i})\n"
        ));
    }
    log.push_str(
        "\x1b[1;31merror[E0308]\x1b[0m: mismatched types\n\
         \x1b[1;34m  --> \x1b[0mcrates/navo-fs/src/durable_replace_unix.rs:142:21\n\
         \x1b[1;34m   |\x1b[0m\n\
         \x1b[1;34m140 |\x1b[0m     #[test]\n\
         \x1b[1;34m141 |\x1b[0m     fn unix_stage_dir_cleanup() {\n\
         \x1b[1;34m142 |\x1b[0m         let fd: i32 = \"not_an_fd\";\n\
         \x1b[1;34m    |\x1b[0m                       \x1b[1;31m^^^^^^^^^^^ expected `i32`, found `&str`\x1b[0m\n\
         \n\
         \x1b[1;31merror\x1b[0m: could not compile `navo-fs` (lib test) due to 1 previous error\n",
    );

    let out = run_stdin(&["ci-slice", "--format", "ir"], log.as_bytes());
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        !stdout.contains('\x1b'),
        "ANSI escapes must be stripped from ir output"
    );
    assert_eq!(jq_eval(&stdout, ".schema"), "ir.v1");
    assert_eq!(jq_eval(&stdout, ".stage0_resolved"), "false");
    assert_eq!(jq_eval(&stdout, ".outcome"), "failure");
    assert_eq!(jq_eval(&stdout, ".failure.error_code"), "E0308");
    assert_eq!(
        jq_eval(&stdout, ".failure.primary_file"),
        "crates/navo-fs/src/durable_replace_unix.rs"
    );
    assert_eq!(jq_eval(&stdout, ".failure.line_number"), "142");
    assert_eq!(jq_eval(&stdout, ".failure.failing_test"), "null");
    assert_eq!(jq_eval(&stdout, ".stats.ansi_stripped"), "true");
    let window = jq_eval(&stdout, ".window");
    assert!(window.contains("error[E0308]: mismatched types"));
    assert!(
        !window.contains("Compiling dep_crate_0"),
        "build noise should be filtered out"
    );
}

#[test]
fn ci_slice_archetype_2_winvm_error_sharing_violation() {
    let mut log = String::new();
    for i in 0..40 {
        log.push_str(&format!(
            "2026-12-06T18:10:{i:02}.1234567Z     PASS [   0.012s] navo-store::drafts test_ok_{i}\r\n"
        ));
    }
    log.push_str(
        "2026-12-06T18:10:45.0012345Z     FAIL [   0.044s] navo-store::drafts windows_draft_guard_substitution\r\n\
         2026-12-06T18:10:45.0012346Z --- STDERR: navo-store::drafts windows_draft_guard_substitution ---\r\n\
         2026-12-06T18:10:45.0012347Z thread 'drafts::tests::windows_draft_guard_substitution' panicked at crates/navo-store/src/drafts/mod.rs:442:9:\r\n\
         2026-12-06T18:10:45.0012348Z called `Result::unwrap()` on an `Err` value: Os { code: 32, kind: Uncategorized, message: \"ERROR_SHARING_VIOLATION (os error 32)\" }\r\n\
         2026-12-06T18:10:45.0012349Z Summary [   1.420s] 41 tests run: 40 passed, 1 failed, 0 skipped\r\n",
    );

    let out = run_stdin(&["ci-slice", "--format", "json"], log.as_bytes());
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&stdout, ".schema"), "ir.v1");
    assert_eq!(jq_eval(&stdout, ".stage0_resolved"), "false");
    assert_eq!(jq_eval(&stdout, ".outcome"), "failure");
    assert_eq!(
        jq_eval(&stdout, ".failure.error_code"),
        "ERROR_SHARING_VIOLATION"
    );
    assert_eq!(
        jq_eval(&stdout, ".failure.primary_file"),
        "crates/navo-store/src/drafts/mod.rs"
    );
    assert_eq!(jq_eval(&stdout, ".failure.line_number"), "442");
    assert_eq!(
        jq_eval(&stdout, ".failure.failing_test"),
        "windows_draft_guard_substitution"
    );
    let window = jq_eval(&stdout, ".window");
    assert!(window.contains("ERROR_SHARING_VIOLATION"));
    assert!(!window.contains("test_ok_0"));
}

#[test]
fn ci_slice_archetype_3_warning_defers_to_stage1_and_warning_free_green_is_clean() {
    let warn_log = "\
\x1b[1;32m   Compiling\x1b[0m engram-lens v0.4.0 (/workspace/engram-lens)\n\
\x1b[1;33mwarning\x1b[0m: unused variable: `error_count`\n\
  --> src/read.rs:88:9\n\
   |\n\
88 |     let error_count = 0;\n\
   |         ^^^^^^^^^^^ help: if this is intentional, prefix it with an underscore: `_error_count`\n\
   |\n\
   = note: `#[warn(unused_variables)]` on by default\n\
\n\
warning: `engram-lens` (bin \"engram-lens\") generated 1 warning\n\
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.24s\n\
     Running unittests src/main.rs\n\
running 12 tests\n\
test capture::tests::prefix_ok ... ok\n\
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s\n\
     Summary [   0.250s] 80 tests run: 80 passed, 0 failed, 0 skipped\n";

    let out = run_stdin(&["ci-slice", "--format", "ir"], warn_log.as_bytes());
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    // Plain-text warnings & source gutters contain arbitrary unvalidated text and must never
    // short-circuit clean in Stage 0; they defer cleanly to Stage 1 with all-null failure hints.
    assert_eq!(jq_eval(&stdout, ".stage0_resolved"), "false");
    assert_eq!(jq_eval(&stdout, ".outcome"), "unknown");
    assert_eq!(jq_eval(&stdout, ".failure.error_code"), "null");
    assert_eq!(jq_eval(&stdout, ".failure.primary_file"), "null");
    assert_eq!(jq_eval(&stdout, ".failure.line_number"), "null");
    assert_eq!(jq_eval(&stdout, ".failure.failing_test"), "null");
    assert!(jq_eval(&stdout, ".window").contains("unused variable"));

    let clean_log = "\
\x1b[1;32m   Compiling\x1b[0m engram-lens v0.4.0 (/workspace/engram-lens)\n\
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.24s\n\
     Running unittests src/main.rs\n\
running 12 tests\n\
test capture::tests::prefix_ok ... ok\n\
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s\n\
     Summary [   0.250s] 80 tests run: 80 passed, 0 failed, 0 skipped\n";
    let clean_out = run_stdin(&["ci-slice", "--format", "ir"], clean_log.as_bytes());
    assert!(clean_out.status.success());
    let clean_s = String::from_utf8(clean_out.stdout).unwrap();
    assert_eq!(jq_eval(&clean_s, ".stage0_resolved"), "true");
    assert_eq!(jq_eval(&clean_s, ".outcome"), "clean");
    assert_eq!(jq_eval(&clean_s, ".failure.error_code"), "null");
    assert_eq!(jq_eval(&clean_s, ".failure.primary_file"), "null");
    assert_eq!(jq_eval(&clean_s, ".failure.line_number"), "null");
    assert_eq!(jq_eval(&clean_s, ".failure.failing_test"), "null");
}

#[test]
fn ci_slice_archetype_4_cargo_message_format_json_short_circuits() {
    let cargo_json = r#"{"reason":"compiler-artifact","package_id":"path+file:///w#demo@0.1.0","target":{"name":"demo"}}
{"reason":"compiler-message","package_id":"path+file:///w#demo@0.1.0","target":{"name":"demo"},"message":{"rendered":"warning: unused variable: `x`\n --> src/lib.rs:5:9\n","code":{"code":"unused_variables","explanation":null},"level":"warning","message":"unused variable: `x`","spans":[{"file_name":"src/lib.rs","line_start":5,"line_end":5,"column_start":9,"column_end":10,"is_primary":true}]}}
{"reason":"compiler-message","package_id":"path+file:///w#demo@0.1.0","target":{"name":"demo"},"message":{"rendered":"error[E0308]: mismatched types\n --> crates/navo-fs/src/durable_replace_unix.rs:142:21\n  |\n140 | #[test]\n141 | fn unix_stage_dir_cleanup() {\n142 |     let fd: i32 = \"bad\";\n  |                   ^^^^^ expected `i32`, found `&str`\n","code":{"code":"E0308","explanation":"Expected type did not match."},"level":"error","message":"mismatched types","spans":[{"file_name":"crates/navo-fs/src/durable_replace_unix.rs","line_start":142,"line_end":142,"column_start":21,"column_end":26,"is_primary":true}]}}
{"reason":"compiler-message","package_id":"path+file:///w#demo@0.1.0","target":{"name":"demo"},"message":{"rendered":"error: aborting due to 1 previous error\n","code":null,"level":"error","message":"aborting due to 1 previous error","spans":[]}}
{"reason":"build-finished","success":false}
"#;

    let out = run_stdin(&["ci-slice", "--format", "ir"], cargo_json.as_bytes());
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&stdout, ".stage0_resolved"), "true");
    assert_eq!(jq_eval(&stdout, ".outcome"), "failure");
    assert_eq!(jq_eval(&stdout, ".failure.error_code"), "E0308");
    assert_eq!(
        jq_eval(&stdout, ".failure.primary_file"),
        "crates/navo-fs/src/durable_replace_unix.rs"
    );
    assert_eq!(jq_eval(&stdout, ".failure.line_number"), "142");
    assert_eq!(jq_eval(&stdout, ".failure.failing_test"), "null");
}

#[test]
fn ci_slice_huge_10k_line_log_shrinks_within_cap_and_is_deterministic() {
    let mut log = String::with_capacity(700_000);
    for i in 0..9_950 {
        log.push_str(&format!(
            "   Compiling workspace-dep-{i:04} v0.1.0 (/workspace/crates/dep-{i:04})\n"
        ));
    }
    for i in 0..40 {
        log.push_str(&format!(
            "        PASS [   0.004s] core::unit_tests case_{i:03}\n"
        ));
    }
    log.push_str(
        "        FAIL [   0.019s] core::ledger verify_budget_packing\n\
         thread 'ledger::tests::verify_budget_packing' panicked at src/core/ledger.rs:219:5:\n\
         assertion `left == right` failed\n\
           left: 1024\n\
          right: 512\n\
         Summary [   4.112s] 41 tests run: 40 passed, 1 failed, 0 skipped\n",
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("huge.log");
    fs::write(&path, &log).unwrap();

    let from_file = engram_lens()
        .args(["ci-slice", "--format", "ir"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        from_file.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&from_file.stderr)
    );
    let from_stdin = run_stdin(&["ci-slice", "--format", "ir", "-"], log.as_bytes());
    assert!(from_stdin.status.success());
    assert_eq!(
        from_file.stdout, from_stdin.stdout,
        "file and stdin runs must be byte-for-byte identical"
    );

    let stdout = String::from_utf8(from_file.stdout).unwrap();
    let kept_lines: usize = jq_eval(&stdout, ".stats.kept_lines").parse().unwrap();
    let input_lines: usize = jq_eval(&stdout, ".stats.input_lines").parse().unwrap();
    let raw_tok: usize = jq_eval(&stdout, ".stats.approx_raw_tokens")
        .parse()
        .unwrap();
    let emit_tok: usize = jq_eval(&stdout, ".stats.approx_emitted_tokens")
        .parse()
        .unwrap();
    assert!(input_lines >= 9_990);
    assert!(kept_lines <= 250, "kept_lines={kept_lines} exceeded 250");
    assert!(
        emit_tok * 100 <= raw_tok * 15,
        "expected >=85% token reduction: raw={raw_tok}, emitted={emit_tok}"
    );
    assert_eq!(
        jq_eval(&stdout, ".failure.primary_file"),
        "src/core/ledger.rs"
    );
    assert_eq!(jq_eval(&stdout, ".failure.line_number"), "219");
    assert_eq!(
        jq_eval(&stdout, ".failure.failing_test"),
        "verify_budget_packing"
    );
    let sha = jq_eval(&stdout, ".stats.input_sha256");
    assert_eq!(sha.len(), 64);
}

#[test]
fn ci_slice_handles_empty_input_and_text_format_and_utf8_boundaries() {
    let empty = run_stdin(&["ci-slice", "--format", "ir"], b"");
    assert!(empty.status.success());
    let empty_out = String::from_utf8(empty.stdout).unwrap();
    assert_eq!(jq_eval(&empty_out, ".stage0_resolved"), "true");
    assert_eq!(jq_eval(&empty_out, ".outcome"), "empty");
    assert_eq!(jq_eval(&empty_out, ".failure.error_code"), "null");

    // UTF-8 multi-byte characters under a tiny --max-bytes cap must remain valid UTF-8.
    let utf8_log = "error: café 🚀 日本語 — failure in src/lib.rs:10:1 with lots of trailing 🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀\n";
    let capped = run_stdin(
        &["--max-bytes", "35", "ci-slice", "--format", "text"],
        utf8_log.as_bytes(),
    );
    assert!(
        capped.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&capped.stderr)
    );
    let text = String::from_utf8(capped.stdout).expect("output must be valid UTF-8");
    assert!(text.len() <= 35, "text format must obey --max-bytes");
}

#[test]
fn ci_slice_extracts_ts_python_and_gha_anchors() {
    let ts_log = "\
bun install v1.2.0\n\
Saved lockfile\n\
src/routes/auth.ts(77,12): error TS2322: Type 'number' is not assignable to type 'string'.\n\
Found 1 error in src/routes/auth.ts:77\n";
    let ts = run_stdin(&["ci-slice", "--format", "ir"], ts_log.as_bytes());
    assert!(ts.status.success());
    let ts_out = String::from_utf8(ts.stdout).unwrap();
    assert_eq!(jq_eval(&ts_out, ".outcome"), "failure");
    assert_eq!(jq_eval(&ts_out, ".failure.error_code"), "TS2322");
    assert_eq!(
        jq_eval(&ts_out, ".failure.primary_file"),
        "src/routes/auth.ts"
    );
    assert_eq!(jq_eval(&ts_out, ".failure.line_number"), "77");

    let py_log = "\
tests/test_ok.py::test_one PASSED [ 50%]\n\
tests/test_auth.py::test_token_expiry FAILED [100%]\n\
=== FAILURES ===\n\
Traceback (most recent call last):\n\
  File \"app/auth.py\", line 93, in verify_token\n\
    assert exp > now\n\
AssertionError: token expired\n\
=== 1 failed, 1 passed in 0.12s ===\n";
    let py = run_stdin(&["ci-slice", "--format", "ir"], py_log.as_bytes());
    assert!(py.status.success());
    let py_out = String::from_utf8(py.stdout).unwrap();
    assert_eq!(jq_eval(&py_out, ".outcome"), "failure");
    assert_eq!(jq_eval(&py_out, ".failure.error_code"), "AssertionError");
    assert_eq!(jq_eval(&py_out, ".failure.primary_file"), "app/auth.py");
    assert_eq!(jq_eval(&py_out, ".failure.line_number"), "93");
    assert_eq!(
        jq_eval(&py_out, ".failure.failing_test"),
        "test_token_expiry"
    );

    let gha_log = "\
2026-12-06T18:00:01.0000000Z ##[group]Run checks\n\
2026-12-06T18:00:02.0000000Z ##[endgroup]\n\
2026-12-06T18:00:03.0000000Z ::error file=src/cli.rs,line=54::unexpected exit code\n\
2026-12-06T18:00:04.0000000Z ##[error]Process completed with exit code 1.\n";
    let gha = run_stdin(&["ci-slice", "--format", "ir"], gha_log.as_bytes());
    assert!(gha.status.success());
    let gha_out = String::from_utf8(gha.stdout).unwrap();
    assert_eq!(jq_eval(&gha_out, ".outcome"), "failure");
    assert_eq!(jq_eval(&gha_out, ".failure.primary_file"), "src/cli.rs");
    assert_eq!(jq_eval(&gha_out, ".failure.line_number"), "54");
}

#[test]
fn ci_slice_caps_max_lines_at_250_and_rejects_missing_or_directory_paths() {
    let mut big_errors = String::new();
    for i in 1..=600 {
        big_errors.push_str(&format!("error[E0001]: synthetic failure line {i}\n"));
    }
    let out = run_stdin(
        &["ci-slice", "--max-lines", "500", "--format", "ir"],
        big_errors.as_bytes(),
    );
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let kept: usize = jq_eval(&stdout, ".stats.kept_lines").parse().unwrap();
    assert!(kept <= 250, "kept_lines={kept} must be hard-capped at 250");
    assert_eq!(jq_eval(&stdout, ".stats.truncated"), "true");

    let dir = tempfile::tempdir().unwrap();
    let missing = engram_lens()
        .args(["ci-slice"])
        .arg(dir.path().join("nope.log"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let is_dir = engram_lens()
        .args(["ci-slice"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(is_dir.status.code(), Some(2));
}

#[test]
fn ci_slice_p0_1_p0_3_p1_1_p1_2_fail_closed_and_mixed_evidence() {
    // P0-1: warnings and partial green lines never mask failures or unknown trailing lines.
    for sample in [
        "warning: harmless\nSIGSEGV\n",
        "Finished `dev` profile in 0.2s\nDiff in src/lib.rs:\n",
        "test result: ok. 5 passed; 0 failed\nexit status: 1\n",
        "Finished `dev` profile in 0.2s\ncompletely custom unrecognized failure line\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "sample={sample:?}"
        );
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "sample={sample:?}");
    }

    // P0-3 & P2-2: Cargo JSON strict completion, ICE, unknown JSON, invalid leading-zero number.
    for sample in [
        "{\"reason\":\"compiler-artifact\",\"package_id\":\"a\"}\n",
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"ice\",\"message\":\"bug\",\"spans\":[]}}\n",
        "{\"reason\":\"build-finished\",\"success\":true}\n{\"error\":\"bad\"}\n",
        "warning: note\n{\"reason\":\"build-finished\",\"success\":false}\n",
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"spans\":[{\"line_start\":01}]}}\n{\"reason\":\"build-finished\",\"success\":true}\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "sample={sample:?}"
        );
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "sample={sample:?}");
    }

    // P1-1: incomplete structured error + plain-text error must NOT short-circuit or drop plain error.
    let mixed = "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"\",\"code\":null,\"spans\":[],\"rendered\":\"\"}}\n::error::fatal failure\n";
    let out = run_stdin(&["ci-slice", "--format", "ir"], mixed.as_bytes());
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".stage0_resolved"), "false");
    assert_eq!(jq_eval(&s, ".outcome"), "failure");
    assert!(jq_eval(&s, ".window").contains("fatal failure"));

    // P1-1: multiple distinct structured errors do not short-circuit as single resolved error.
    let multi = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"mismatched\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/a.rs\",\"line_start\":1,\"is_primary\":true}],\"rendered\":\"error[E0308]: mismatched\\n\"}}\n",
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"not found\",\"code\":{\"code\":\"E0425\"},\"spans\":[{\"file_name\":\"src/b.rs\",\"line_start\":2,\"is_primary\":true}],\"rendered\":\"error[E0425]: not found\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n",
    );
    let out = run_stdin(&["ci-slice", "--format", "ir"], multi.as_bytes());
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".stage0_resolved"), "false");
    let win = jq_eval(&s, ".window");
    assert!(win.contains("E0308") && win.contains("E0425"));

    // P1-2: `---- name stdout ----` extracts failing_test, while non-test `fn helper()` stays null.
    let libtest = "---- core::tests::check_lease stdout ----\nthread 'main' panicked at src/core.rs:11:1:\nassertion failed\n";
    let out = run_stdin(&["ci-slice", "--format", "ir"], libtest.as_bytes());
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".failure.failing_test"), "check_lease");
}

#[test]
fn ci_slice_p1_3_p1_4_full_envelope_max_bytes_and_anchor_first_window() {
    // P1-3: huge 10,000-char structured message must stay bounded under --max-bytes 512.
    let big_msg = "x".repeat(10_000);
    let payload = format!(
        "{{\"reason\":\"compiler-message\",\"message\":{{\"level\":\"error\",\"message\":\"{big_msg}\",\"code\":{{\"code\":\"E0308\"}},\"spans\":[{{\"file_name\":\"src/lib.rs\",\"line_start\":5,\"is_primary\":true}}],\"rendered\":\"error[E0308]: {big_msg}\\n\"}}}}\n"
    );
    let out_512 = run_stdin(
        &["--max-bytes", "512", "ci-slice", "--format", "ir"],
        payload.as_bytes(),
    );
    assert!(out_512.status.success());
    assert!(
        out_512.stdout.len() <= 512,
        "envelope exceeded --max-bytes 512: {} bytes",
        out_512.stdout.len()
    );
    let s512 = String::from_utf8(out_512.stdout).unwrap();
    assert_eq!(jq_eval(&s512, ".stats.truncated"), "true");
    let emitted_tok: usize = jq_eval(&s512, ".stats.approx_emitted_tokens")
        .parse()
        .unwrap();
    assert_eq!(emitted_tok, s512.len().div_ceil(4));

    // Tiny --max-bytes 10 hits minimum valid JSON floor (never 10KB, always valid JSON).
    let out_10 = run_stdin(
        &["--max-bytes", "10", "ci-slice", "--format", "ir"],
        payload.as_bytes(),
    );
    assert!(out_10.status.success());
    let s10 = String::from_utf8(out_10.stdout).unwrap();
    assert!(
        s10.len() < 520,
        "tiny cap emitted bloated JSON: {} bytes",
        s10.len()
    );
    assert_eq!(jq_eval(&s10, ".stats.truncated"), "true");

    // P1-4: 80-byte context line followed by `error: bad` under `--max-bytes 20 --format text`
    // must keep `error: bad` instead of 20 bytes of preceding context.
    let ctx_plus_err = format!("{}\nerror: bad\n", "c".repeat(80));
    let out_txt = run_stdin(
        &["--max-bytes", "20", "ci-slice", "--format", "text"],
        ctx_plus_err.as_bytes(),
    );
    assert!(out_txt.status.success());
    let txt = String::from_utf8(out_txt.stdout).unwrap();
    assert!(txt.len() <= 20);
    assert!(txt.contains("error: bad"), "anchor was lost: {txt:?}");
}

#[test]
fn ci_slice_r2_all_ten_regression_cases() {
    // R2 P0-1: contradictory test summary, suspicious progress suffix, post-Finished work.
    for sample in [
        "test result: ok. 1 passed; 1 failed\n",
        "Finished `dev` profile in 0.1s\nCompiling database migration failed\n",
        "Finished `dev` profile in 0.1s\nCompiling another_crate v0.1.0 (/w/a)\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "sample={sample:?}"
        );
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "sample={sample:?}");
    }

    // R2 P0-2: Cargo JSON artifact after build-finished:true, raw control byte, raw invalid UTF-8.
    let raw_ctrl = b"{\"reason\":\"build-finished\",\"success\":true,\"x\":\"a\x01b\"}\n";
    let raw_bad_utf8 = b"{\"reason\":\"build-finished\",\"success\":true,\"x\":\"\xff\"}\n";
    let post_artifact =
        b"{\"reason\":\"build-finished\",\"success\":true}\n{\"reason\":\"compiler-artifact\"}\n";
    for raw in [
        raw_ctrl.as_slice(),
        raw_bad_utf8.as_slice(),
        post_artifact.as_slice(),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], raw);
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false");
        assert_ne!(jq_eval(&s, ".outcome"), "clean");
    }

    // R2 P1-1: code-only empty structured error does NOT short-circuit; mixed unknown JSON is retained.
    let empty_err = "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"\",\"code\":{\"code\":\"E0308\"},\"spans\":[],\"rendered\":\"\"}}\n{\"reason\":\"build-finished\",\"success\":false}\n";
    let out = run_stdin(&["ci-slice", "--format", "ir"], empty_err.as_bytes());
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".stage0_resolved"), "false");

    let mixed_unknown = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"bad type\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":9,\"is_primary\":true}],\"rendered\":\"error[E0308]: bad type\\n\"}}\n",
        "{\"error\":\"additional failure\"}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n",
    );
    let out = run_stdin(&["ci-slice", "--format", "ir"], mixed_unknown.as_bytes());
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".stage0_resolved"), "false");
    let win = jq_eval(&s, ".window");
    assert!(win.contains("E0308") && win.contains("additional failure"));

    // R2 P1-2 & P2-2: oversized >16 KiB line still detects trailing `error: failure at end` + reason.
    let mut long_line = String::from("Finished `dev` profile in 0.1s\n");
    long_line.push_str(&"x".repeat(16_384));
    long_line.push_str(" error: failure at end\n");
    let out = run_stdin(&["ci-slice", "--format", "ir"], long_line.as_bytes());
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".outcome"), "failure");
    assert_eq!(jq_eval(&s, ".stage0_resolved"), "false");
    assert!(jq_eval(&s, ".window").contains("failure at end"));
    assert!(jq_eval(&s, ".stats.truncation_reasons | join(\",\")").contains("line"));

    // R2 P1-3: 256B error_code + 256B primary_file under `--max-bytes 500` stays strictly <= 500B.
    let big_code = "E".repeat(256);
    let big_file = format!("src/{}.rs", "f".repeat(248));
    let wide_err = format!(
        "{{\"reason\":\"compiler-message\",\"message\":{{\"level\":\"error\",\"message\":\"boom\",\"code\":{{\"code\":\"{big_code}\"}},\"spans\":[{{\"file_name\":\"{big_file}\",\"line_start\":1,\"is_primary\":true}}],\"rendered\":\"error: boom\\n\"}}}}\n{{\"reason\":\"build-finished\",\"success\":false}}\n"
    );
    let out500 = run_stdin(
        &["--max-bytes", "500", "ci-slice", "--format", "ir"],
        wide_err.as_bytes(),
    );
    assert!(out500.status.success());
    assert!(
        out500.stdout.len() <= 500,
        "envelope exceeded --max-bytes 500: {} bytes",
        out500.stdout.len()
    );
    let s500 = String::from_utf8(out500.stdout).unwrap();
    assert!(jq_eval(&s500, ".stats.truncation_reasons | join(\",\")").contains("envelope"));

    // R2 P1-4: `--max-lines 1` keeps anchor in BOTH ir and text; oversized anchor beats short context.
    let ctx_err = b"context 1\ncontext 2\nerror: bad\n";
    let ir1 = run_stdin(&["--max-lines", "1", "ci-slice", "--format", "ir"], ctx_err);
    assert_eq!(
        jq_eval(&String::from_utf8(ir1.stdout).unwrap(), ".window"),
        "error: bad"
    );
    let txt1 = run_stdin(
        &["--max-lines", "1", "ci-slice", "--format", "text"],
        ctx_err,
    );
    assert_eq!(String::from_utf8(txt1.stdout).unwrap().trim(), "error: bad");

    let big_err_short_ctx = format!("error: {}\nshort context\n", "z".repeat(60));
    let txt20 = run_stdin(
        &["--max-bytes", "20", "ci-slice", "--format", "text"],
        big_err_short_ctx.as_bytes(),
    );
    let t20 = String::from_utf8(txt20.stdout).unwrap();
    assert!(t20.len() <= 20);
    assert!(
        t20.starts_with("error: "),
        "oversized anchor dropped for context: {t20:?}"
    );

    // R2 P1-5: `thread 'background_worker'` must yield failing_test: null.
    let worker_panic = b"thread 'background_worker' panicked at src/w.rs:7:1:\nboom\n";
    let wp = run_stdin(&["ci-slice", "--format", "ir"], worker_panic);
    assert_eq!(
        jq_eval(
            &String::from_utf8(wp.stdout).unwrap(),
            ".failure.failing_test"
        ),
        "null"
    );

    // R2 P2-1: multiple anchor-bearing CR segments retain ALL anchors.
    let multi_cr = b"error: first\rerror: second\n";
    let mcr = run_stdin(&["ci-slice", "--format", "ir"], multi_cr);
    let smcr = String::from_utf8(mcr.stdout).unwrap();
    let mwin = jq_eval(&smcr, ".window");
    assert!(
        mwin.contains("error: first") && mwin.contains("error: second"),
        "win={mwin:?}"
    );
}

#[cfg(unix)]
#[test]
fn ci_slice_r2_p1_6_blocked_stdout_pipe_exits_124_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let mut big = String::with_capacity(260_000);
    for i in 0..240 {
        big.push_str(&format!("error[E0001]: {} line {i}\n", "a".repeat(950)));
    }
    let path = dir.path().join("big_err.log");
    fs::write(&path, &big).unwrap();

    let started = std::time::Instant::now();
    let mut child = engram_lens()
        .args([
            "--timeout-ms",
            "80",
            "--max-bytes",
            "260000",
            "ci-slice",
            "--format",
            "text",
        ])
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _keep_stdout_unread = child.stdout.take().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(124));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "blocked stdout stalled past deadline: {:?}",
        started.elapsed()
    );
}

#[test]
fn ci_slice_r3_all_eight_regression_cases() {
    // R3 P0-1: uppercase 1 FAILED, missing count, u64 overflow, strict Cargo progress grammar,
    // and long >1 KiB suffix classified BEFORE 1 KiB retention clipping.
    let long_suffix = format!(
        "Compiling foo v1.0.0 ({}) disk crashed\nFinished `dev` profile in 1s\n",
        "a".repeat(1200)
    );
    for sample in [
        "test result: ok. 1 passed; 1 FAILED\n",
        "test result: ok. 1 passed;\n",
        "test result: ok. 1 passed; 999999999999999999999999999 failed\n",
        "Compiling foo v1 disk crashed\nFinished `dev` profile in 1s\n",
        long_suffix.as_str(),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "sample must not resolve clean: {sample:?}"
        );
        assert_ne!(
            jq_eval(&s, ".outcome"),
            "clean",
            "sample must not be clean: {sample:?}"
        );
    }

    // R3 P0-2: malformed `\u+061` JSON escape must NOT resolve clean.
    let bad_u = br#"{"reason":"build-finished","success":true,"x":"\u+061"}"#;
    let mut bad_u_line = bad_u.to_vec();
    bad_u_line.push(b'\n');
    let out = run_stdin(&["ci-slice", "--format", "ir"], &bad_u_line);
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".stage0_resolved"), "false");
    assert_ne!(jq_eval(&s, ".outcome"), "clean");

    // R3 P1-1: build-finished: false followed by compiler-artifact / warning / build-finished: true
    // must NOT short-circuit stage0_resolved: true.
    let err_line = "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"mismatched types\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":10,\"is_primary\":true}],\"rendered\":\"error[E0308]: mismatched types\\n\"}}\n";
    let bf_false = "{\"reason\":\"build-finished\",\"success\":false}\n";
    for trailing in [
        "{\"reason\":\"compiler-artifact\",\"package_id\":\"p\"}\n",
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"message\":\"w\",\"spans\":[]}}\n",
        "{\"reason\":\"build-finished\",\"success\":true}\n",
    ] {
        let combined = format!("{err_line}{bf_false}{trailing}");
        let out = run_stdin(&["ci-slice", "--format", "ir"], combined.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "non-terminal failure short-circuited on trailing {trailing:?}"
        );
    }

    // R3 P1-2: `--max-bytes 550` on complete E0308 either preserves diagnostic text OR sets stage0_resolved: false;
    // at tiny cap (`--max-bytes 475`) where both window & anchors are stripped, MUST set stage0_resolved: false.
    let complete_err = format!("{err_line}{bf_false}");
    for cap in ["550", "500", "475"] {
        let out = run_stdin(
            &["--max-bytes", cap, "ci-slice", "--format", "ir"],
            complete_err.as_bytes(),
        );
        let s = String::from_utf8(out.stdout).unwrap();
        let resolved = jq_eval(&s, ".stage0_resolved");
        let win = jq_eval(&s, ".window");
        let anchors_len: usize = jq_eval(&s, ".anchors | length").parse().unwrap();
        if resolved == "true" {
            assert!(
                !win.is_empty() || anchors_len > 0,
                "cap={cap}: stage0_resolved=true with no diagnostic text: {s}"
            );
        }
    }

    // R3 P1-3: unexplained plain line between structured error and build-finished: false is retained!
    let mixed_plain = format!(
        "unexplained prefix diagnostic\n{err_line}unexplained extra catastrophic diagnostic\n{bf_false}"
    );
    let out = run_stdin(&["ci-slice", "--format", "ir"], mixed_plain.as_bytes());
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".stage0_resolved"), "false");
    let win = jq_eval(&s, ".window");
    assert!(win.contains("mismatched types"), "win={win:?}");
    assert!(
        win.contains("unexplained extra catastrophic diagnostic"),
        "mixed plain text dropped from window: {win:?}"
    );
    assert!(
        win.contains("unexplained prefix diagnostic"),
        "prefix plain text dropped from window: {win:?}"
    );

    // R3 P1-4: 16 KiB boundary-straddling anchor AND 5th late real failure after 4 decoys.
    let mut straddle = vec![b'x'; 16_384 - 5];
    straddle.extend_from_slice(b" error: end failure\n");
    let out = run_stdin(&["ci-slice", "--format", "ir"], &straddle);
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".outcome"), "failure");
    assert!(jq_eval(&s, ".window").contains("end failure"));

    let mut late_anchor = vec![b'x'; 16_384];
    for i in 1..=4 {
        late_anchor.extend_from_slice(format!(" error: decoy {i} ").as_bytes());
        late_anchor.extend_from_slice(&vec![b'y'; 2500]);
    }
    late_anchor.extend_from_slice(b" error: REAL FAILURE\n");
    let out = run_stdin(&["ci-slice", "--format", "ir"], &late_anchor);
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".outcome"), "failure");
    assert!(
        jq_eval(&s, ".window").contains("REAL FAILURE"),
        "late 5th overflow anchor was lost: {}",
        jq_eval(&s, ".window")
    );

    // R3 P1-5: `context before\nerror: bad\n` preserves anchor under tight text & JSON budgets.
    let ctx_before = b"context before\nerror: bad\n";
    let txt_out = run_stdin(
        &[
            "--max-lines",
            "2",
            "--max-bytes",
            "130",
            "ci-slice",
            "--format",
            "text",
        ],
        ctx_before,
    );
    let txt = String::from_utf8(txt_out.stdout).unwrap();
    assert!(txt.len() <= 130);
    assert!(txt.lines().count() <= 2);
    assert!(
        txt.contains("error: bad"),
        "text output dropped anchor for context: {txt:?}"
    );

    let json_540 = run_stdin(
        &["--max-bytes", "540", "ci-slice", "--format", "ir"],
        ctx_before,
    );
    let s540 = String::from_utf8(json_540.stdout).unwrap();
    assert!(s540.len() <= 540, "len={}", s540.len());
    assert!(
        jq_eval(&s540, ".window").contains("error: bad"),
        "JSON window dropped anchor for context: {s540}"
    );

    // R3 P2-1: 2 KiB retained line clipping (well below 16 KiB raw cap) sets truncated: true.
    let mut clipped = b"error: ".to_vec();
    clipped.extend_from_slice(&vec![b'x'; 2000]);
    clipped.extend_from_slice(b" UNIQUE_SUFFIX\n");
    let out = run_stdin(&["ci-slice", "--format", "ir"], &clipped);
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&s, ".stats.truncated"), "true");
    assert!(jq_eval(&s, ".stats.truncation_reasons | join(\",\")").contains("window"));
}

#[test]
fn ci_slice_r4_all_eight_regression_cases() {
    // R4 P0: full-line strict completion grammar rejects trailing `; disk crashed`.
    for sample in [
        "test result: ok. 1 passed; 0 failed; disk crashed\n",
        "Summary [1s] 1 tests run: 1 passed; disk crashed\n",
        "=== 1 passed, disk crashed in 0.2s ===\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "sample={sample:?}"
        );
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "sample={sample:?}");
    }

    // R4 P1-1: repeated build-finished records must never resolve clean or short-circuit failure.
    let err_line = "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"mismatched types\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":10,\"is_primary\":true}],\"rendered\":\"error[E0308]: mismatched types\\n\"}}\n";
    let bf_true = "{\"reason\":\"build-finished\",\"success\":true}\n";
    let bf_false = "{\"reason\":\"build-finished\",\"success\":false}\n";
    let two_ok = format!("{bf_true}{bf_true}");
    let out_ok = run_stdin(&["ci-slice", "--format", "ir"], two_ok.as_bytes());
    let s_ok = String::from_utf8(out_ok.stdout).unwrap();
    assert_eq!(jq_eval(&s_ok, ".stage0_resolved"), "false");
    assert_ne!(jq_eval(&s_ok, ".outcome"), "clean");

    let two_fail = format!("{err_line}{bf_false}{bf_false}");
    let out_fail = run_stdin(&["ci-slice", "--format", "ir"], two_fail.as_bytes());
    let s_fail = String::from_utf8(out_fail.stdout).unwrap();
    assert_eq!(jq_eval(&s_fail, ".stage0_resolved"), "false");

    // R4 P1-2: at `--max-bytes 484` on E+F, clipping clears stage0_resolved (never resolved with "e").
    let ef = format!("{err_line}{bf_false}");
    let out_484 = run_stdin(
        &["--max-bytes", "484", "ci-slice", "--format", "ir"],
        ef.as_bytes(),
    );
    let s_484 = String::from_utf8(out_484.stdout).unwrap();
    assert_eq!(jq_eval(&s_484, ".stage0_resolved"), "false");

    // R4 P1-3: real compiler error outranks unexplained prefix and build-finished under --max-lines 1 & 2.
    let mixed = format!("unexplained prefix\n{err_line}{bf_false}");
    for max_l in ["1", "2"] {
        let out_ir = run_stdin(
            &["--max-lines", max_l, "ci-slice", "--format", "ir"],
            mixed.as_bytes(),
        );
        let sir = String::from_utf8(out_ir.stdout).unwrap();
        assert!(
            jq_eval(&sir, ".window").contains("error[E0308]: mismatched types"),
            "max-lines={max_l} dropped compiler error: {sir}"
        );
        let out_txt = run_stdin(
            &["--max-lines", max_l, "ci-slice", "--format", "text"],
            mixed.as_bytes(),
        );
        let stxt = String::from_utf8(out_txt.stdout).unwrap();
        assert!(
            stxt.contains("error[E0308]: mismatched types"),
            "text max-lines={max_l} dropped compiler error: {stxt:?}"
        );
    }

    // R4 P1-4: overflow CR segment `TIMEOUT [1s] mytest` is harvested as `test_failure`.
    let mut overflow_timeout = vec![b'x'; 16_384];
    overflow_timeout.extend_from_slice(b"\rTIMEOUT [1s] mytest\r");
    overflow_timeout.extend_from_slice(&vec![b'z'; 5000]);
    overflow_timeout.push(b'\n');
    let out_to = run_stdin(&["ci-slice", "--format", "ir"], &overflow_timeout);
    let sto = String::from_utf8(out_to.stdout).unwrap();
    assert_eq!(jq_eval(&sto, ".outcome"), "failure");
    assert_eq!(jq_eval(&sto, ".anchors[0].kind"), "test_failure");
    assert!(jq_eval(&sto, ".window").contains("TIMEOUT [1s] mytest"));

    // R4 P1-5: text mode omits header when including it would clip the primary anchor.
    let long_err = format!("error: {} END\n", "x".repeat(70));
    let out_txt = run_stdin(
        &[
            "--max-lines",
            "2",
            "--max-bytes",
            "130",
            "ci-slice",
            "--format",
            "text",
        ],
        long_err.as_bytes(),
    );
    let stxt = String::from_utf8(out_txt.stdout).unwrap();
    assert!(stxt.len() <= 130);
    assert!(
        stxt.contains("END"),
        "header clipped anchor that fit without header: {stxt:?}"
    );

    // R4 P2-1: resolved Cargo error with >1 KiB rendered line is consistently clipped to 1 KiB.
    let big_rendered = format!("error: {} UNIQUE_SUFFIX\\n", "x".repeat(2000));
    let big_cargo = format!(
        "{{\"reason\":\"compiler-message\",\"message\":{{\"level\":\"error\",\"message\":\"big\",\"code\":{{\"code\":\"E0308\"}},\"spans\":[{{\"file_name\":\"src/lib.rs\",\"line_start\":1,\"is_primary\":true}}],\"rendered\":\"{big_rendered}\"}}}}\n{bf_false}"
    );
    let out_bc = run_stdin(&["ci-slice", "--format", "ir"], big_cargo.as_bytes());
    let sbc = String::from_utf8(out_bc.stdout).unwrap();
    let bc_win = jq_eval(&sbc, ".window");
    assert!(
        bc_win.len() <= 1024,
        "resolved Cargo window bypassed 1 KiB cap: {}",
        bc_win.len()
    );
    assert!(!bc_win.contains("UNIQUE_SUFFIX"));
    assert_eq!(jq_eval(&sbc, ".stats.truncated"), "true");
    assert_eq!(jq_eval(&sbc, ".stage0_resolved"), "false");

    // Cross-repo parity: GHA `::error file=src/cli.rs,line=0::msg` normalizes line=0 to null.
    let gha_zero = b"::error file=src/cli.rs,line=0::zero line annotation\n";
    let out_gz = run_stdin(&["ci-slice", "--format", "ir"], gha_zero);
    let sgz = String::from_utf8(out_gz.stdout).unwrap();
    assert_eq!(jq_eval(&sgz, ".failure.primary_file"), "src/cli.rs");
    assert_eq!(jq_eval(&sgz, ".failure.line_number"), "null");
}

#[test]
fn ci_slice_r5_all_six_regression_cases() {
    // R5 P0-1 & P0-2: strict durations, no duplicate counts, consistent nextest totals,
    // and strict Cargo Finished grammar.
    for sample in [
        "test result: ok. 1 passed; 0 failed; finished in 1..2s\n",
        "test result: ok. 1 passed; 2 passed; 0 failed\n",
        "Summary [1s] 999 tests run: 1 passed\n",
        "=== 1 passed, 999 passed in 1s ===\n",
        "Finished dev profile [unoptimized] target(s) in 1s disk crashed 2s\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "sample={sample:?}"
        );
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "sample={sample:?}");
    }

    // R5 P1-3: overflow CR segment with panic or Segmentation fault past byte 512 is preserved.
    let mut long_panic = vec![b'x'; 16_384];
    long_panic.extend_from_slice(b"\rthread 'test' ");
    long_panic.extend_from_slice(&vec![b'z'; 600]);
    long_panic.extend_from_slice(b" panicked at src/lib.rs:1: bad\r");
    long_panic.extend_from_slice(&vec![b'z'; 5000]);
    long_panic.push(b'\n');
    let out_lp = run_stdin(&["ci-slice", "--format", "ir"], &long_panic);
    let slp = String::from_utf8(out_lp.stdout).unwrap();
    assert_eq!(jq_eval(&slp, ".outcome"), "failure");
    assert_eq!(jq_eval(&slp, ".anchors[0].kind"), "rust_panic");
    assert!(jq_eval(&slp, ".window").contains("panicked at src/lib.rs:1: bad"));

    let mut long_segv = vec![b'x'; 16_384];
    long_segv.extend_from_slice(b"\r");
    long_segv.extend_from_slice(&vec![b'z'; 600]);
    long_segv.extend_from_slice(b" Segmentation fault (core dumped)\r");
    long_segv.extend_from_slice(&vec![b'z'; 5000]);
    long_segv.push(b'\n');
    let out_ls = run_stdin(&["ci-slice", "--format", "ir"], &long_segv);
    let sls = String::from_utf8(out_ls.stdout).unwrap();
    assert_eq!(jq_eval(&sls, ".outcome"), "failure");
    assert!(jq_eval(&sls, ".window").contains("Segmentation fault"));

    // R5 P1-4: `--format text --max-lines 2` on 2-line resolved Cargo error never claims
    // `stage0_resolved=true` while dropping line 2.
    let two_line_err = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"bad\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":10,\"is_primary\":true}],\"rendered\":\"error[E0308]: bad\\n  --> src/lib.rs:10: critical context\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n"
    );
    let out_t2 = run_stdin(
        &["--max-lines", "2", "ci-slice", "--format", "text"],
        two_line_err.as_bytes(),
    );
    let st2 = String::from_utf8(out_t2.stdout).unwrap();
    assert!(st2.lines().count() <= 2);
    assert!(
        st2.contains("critical context") || !st2.contains("stage0_resolved=true"),
        "text output claimed stage0_resolved=true while clipping line 2: {st2:?}"
    );

    // R5 P1-5: summary-only Cargo error BEFORE specific E0308 must keep E0308 under `--max-lines 1`.
    let sum_first = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"aborting due to previous error\",\"rendered\":\"error: aborting due to previous error\\n\"}}\n",
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"mismatched types\",\"code\":{\"code\":\"E0308\"},\"rendered\":\"error[E0308]: mismatched types\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n"
    );
    for fmt in ["ir", "text"] {
        let out = run_stdin(
            &["--max-lines", "1", "ci-slice", "--format", fmt],
            sum_first.as_bytes(),
        );
        let s = String::from_utf8(out.stdout).unwrap();
        let body = if fmt == "ir" {
            jq_eval(&s, ".window")
        } else {
            s
        };
        assert!(
            body.contains("error[E0308]: mismatched types"),
            "fmt={fmt}: summary displaced E0308 under --max-lines 1: {body:?}"
        );
    }

    // R5 P2-6: `--> src/lib.rs:0:7` keeps clean file `src/lib.rs` with line_number: null,
    // and Cargo JSON span `line_start: 0` normalizes to null.
    let zero_col = b"error[E0308]: bad\n  --> src/lib.rs:0:7\n";
    let out_zc = run_stdin(&["ci-slice", "--format", "ir"], zero_col);
    let szc = String::from_utf8(out_zc.stdout).unwrap();
    assert_eq!(jq_eval(&szc, ".failure.primary_file"), "src/lib.rs");
    assert_eq!(jq_eval(&szc, ".failure.line_number"), "null");

    let zero_span = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"bad\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":0,\"is_primary\":true}],\"rendered\":\"error[E0308]: bad\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n"
    );
    let out_zs = run_stdin(&["ci-slice", "--format", "ir"], zero_span.as_bytes());
    let szs = String::from_utf8(out_zs.stdout).unwrap();
    assert_eq!(jq_eval(&szs, ".failure.primary_file"), "src/lib.rs");
    assert_eq!(jq_eval(&szs, ".failure.line_number"), "null");
}

#[test]
fn ci_slice_p0_2_p1_5_p1_6_p2_1_streaming_timeout_newlines_and_escapes() {
    // P0-2: >16 MiB log with failure at the very end must NOT be hidden as clean.
    let mut big = Vec::with_capacity(17 * 1024 * 1024 + 256);
    big.extend_from_slice(b"Finished `dev` profile in 0.1s\n");
    let pad_line = b"   Compiling filler_crate v0.1.0 (/workspace/filler)\n";
    while big.len() < 16 * 1024 * 1024 + 128 * 1024 {
        big.extend_from_slice(pad_line);
    }
    big.extend_from_slice(b"error: failure at end\n");
    let dir = tempfile::tempdir().unwrap();
    let big_path = dir.path().join("over16m.log");
    fs::write(&big_path, &big).unwrap();
    let out_big = engram_lens()
        .args(["ci-slice", "--format", "ir"])
        .arg(&big_path)
        .output()
        .unwrap();
    assert!(out_big.status.success());
    let sbig = String::from_utf8(out_big.stdout).unwrap();
    assert_eq!(jq_eval(&sbig, ".outcome"), "failure");
    assert_eq!(jq_eval(&sbig, ".stage0_resolved"), "false");
    assert!(jq_eval(&sbig, ".window").contains("failure at end"));
    let seen_bytes: usize = jq_eval(&sbig, ".stats.input_bytes").parse().unwrap();
    assert_eq!(seen_bytes, big.len());

    // P1-5: idle open stdin pipe with `--timeout-ms 50` must exit 124 promptly.
    let started = std::time::Instant::now();
    let mut child = engram_lens()
        .args(["--timeout-ms", "50", "ci-slice", "--format", "ir"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _keep_stdin_open = child.stdin.take().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(124));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "blocked stdin took too long: {:?}",
        started.elapsed()
    );

    // P1-6: 2 MiB of newline bytes streams in bounded memory without amplification.
    let newlines = vec![b'\n'; 2 * 1024 * 1024];
    let nl_path = dir.path().join("newlines.log");
    fs::write(&nl_path, &newlines).unwrap();
    let out_nl = engram_lens()
        .args(["ci-slice", "--format", "ir"])
        .arg(&nl_path)
        .output()
        .unwrap();
    assert!(out_nl.status.success());
    let snl = String::from_utf8(out_nl.stdout).unwrap();
    assert_eq!(jq_eval(&snl, ".outcome"), "empty");
    assert_eq!(jq_eval(&snl, ".stats.input_lines"), "2097152");

    // P2-1: CR overwrite and unterminated OSC preserve failure diagnostics.
    let cr_log = b"error: boom\r   Compiling ok v0.1.0\n";
    let out_cr = run_stdin(&["ci-slice", "--format", "ir"], cr_log);
    let scr = String::from_utf8(out_cr.stdout).unwrap();
    assert_eq!(jq_eval(&scr, ".outcome"), "failure");
    assert!(jq_eval(&scr, ".window").contains("error: boom"));
}

#[test]
fn ci_slice_r6_all_five_ci_slice_regression_cases() {
    // R6 P0-1: Cargo bracketed options must reject arbitrary words inside `[...]`.
    for bad_opts in [
        "Finished dev profile [unoptimized disk crashed] target(s) in 1s\n",
        "Finished dev profile [unoptimized + optimized] target(s) in 1s\n",
        "Finished dev profile [] target(s) in 1s\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_opts.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{bad_opts:?}");
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{bad_opts:?}");
    }
    // Valid Cargo bracketed option shapes still resolve clean.
    for ok_opts in [
        "Finished dev profile [unoptimized] target(s) in 1s\n",
        "Finished dev profile [unoptimized + debuginfo] target(s) in 1s\n",
        "Finished release profile [optimized] target(s) in 1s\n",
        "Finished release profile [optimized + debuginfo] target(s) in 1s\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], ok_opts.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "true", "{ok_opts:?}");
        assert_eq!(jq_eval(&s, ".outcome"), "clean", "{ok_opts:?}");
    }

    // R6 P0-2: nextest `N tests run` counts executed tests ONLY (excludes skipped).
    let nx_ok = b"Summary [1s] 1 test run: 1 passed, 1 skipped\n";
    let out_ok = run_stdin(&["ci-slice", "--format", "ir"], nx_ok);
    let sok = String::from_utf8(out_ok.stdout).unwrap();
    assert_eq!(jq_eval(&sok, ".stage0_resolved"), "true");
    assert_eq!(jq_eval(&sok, ".outcome"), "clean");

    let nx_bad = b"Summary [1s] 2 tests run: 1 passed, 1 skipped\n";
    let out_bad = run_stdin(&["ci-slice", "--format", "ir"], nx_bad);
    let sbad = String::from_utf8(out_bad.stdout).unwrap();
    assert_eq!(jq_eval(&sbad, ".stage0_resolved"), "false");
    assert_ne!(jq_eval(&sbad, ".outcome"), "clean");

    // R6 P0-3: strict progress-line grammar rejects arbitrary suffixes on every progress prefix.
    for bad_progress in [
        "Starting disk crashed\nEXIT_CODE=0\n",
        "PASS [1s] disk crashed\nEXIT_CODE=0\n",
        "Running unittests disk crashed\nEXIT_CODE=0\n",
        "Doc-tests foo disk crashed\nEXIT_CODE=0\n",
        "test disk crashed ... ok\nEXIT_CODE=0\n",
        "running disk crashed tests\nEXIT_CODE=0\n",
        "disk crashed PASSED\nEXIT_CODE=0\n",
        "Compiling foo v1.0.0 (disk crashed)\nEXIT_CODE=0\n",
        "##[group]disk crashed\nEXIT_CODE=0\n",
        "✓ disk crashed\nEXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_progress.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "bad progress resolved clean: {bad_progress:?}"
        );
        assert_ne!(
            jq_eval(&s, ".outcome"),
            "clean",
            "bad progress marked clean: {bad_progress:?}"
        );
    }
    // Valid nextest Starting + PASS lines still resolve clean.
    let valid_progress = concat!(
        "Starting 1 test across 1 binary (1 skipped)\n",
        "PASS [   0.010s] my_crate::unit test_ok\n",
        "Summary [   0.015s] 1 test run: 1 passed, 1 skipped\n"
    );
    let out_vp = run_stdin(&["ci-slice", "--format", "ir"], valid_progress.as_bytes());
    let svp = String::from_utf8(out_vp.stdout).unwrap();
    assert_eq!(jq_eval(&svp, ".stage0_resolved"), "true");
    assert_eq!(jq_eval(&svp, ".outcome"), "clean");

    // R6 P1-4: overflow CR segments >512B after 16 KiB preserve `fatal error LNK1104` AND `test ... FAILED`.
    let mut overflow_lnk = vec![b'x'; 16_384];
    overflow_lnk.extend_from_slice(b"\rprefix ");
    overflow_lnk.extend_from_slice(&vec![b'z'; 600]);
    overflow_lnk.extend_from_slice(b" fatal error LNK1104 bad\r");
    overflow_lnk.extend_from_slice(&vec![b'z'; 5000]);
    overflow_lnk.push(b'\n');
    let out_lnk = run_stdin(&["ci-slice", "--format", "ir"], &overflow_lnk);
    let slnk = String::from_utf8(out_lnk.stdout).unwrap();
    assert_eq!(jq_eval(&slnk, ".outcome"), "failure");
    assert_eq!(jq_eval(&slnk, ".anchors[0].kind"), "win_error");
    assert!(
        jq_eval(&slnk, ".window").contains("fatal error LNK1104 bad"),
        "win={slnk}"
    );

    let mut overflow_test = vec![b'x'; 16_384];
    overflow_test.extend_from_slice(b"\rtest my_case_");
    overflow_test.extend_from_slice(&vec![b'z'; 600]);
    overflow_test.extend_from_slice(b" ... FAILED\r");
    overflow_test.extend_from_slice(&vec![b'z'; 5000]);
    overflow_test.push(b'\n');
    let out_tst = run_stdin(&["ci-slice", "--format", "ir"], &overflow_test);
    let stst = String::from_utf8(out_tst.stdout).unwrap();
    assert_eq!(jq_eval(&stst, ".outcome"), "failure");
    assert_eq!(jq_eval(&stst, ".anchors[0].kind"), "test_failure");
    assert!(
        jq_eval(&stst, ".window").contains(" ... FAILED"),
        "win={stst}"
    );

    // R6 P1-5: 305-line-padded E0308 rendered diagnostic ending in CRITICAL_CONTEXT sets
    // `truncated: true` and `stage0_resolved: false`.
    let mut padded_rendered = String::from("error[E0308]: bad\\n");
    for _ in 0..305 {
        padded_rendered.push_str("\\n");
    }
    padded_rendered.push_str("CRITICAL_CONTEXT\\n");
    let cargo_305 = format!(
        "{{\"reason\":\"compiler-message\",\"message\":{{\"level\":\"error\",\"message\":\"bad\",\"code\":{{\"code\":\"E0308\"}},\"spans\":[{{\"file_name\":\"src/lib.rs\",\"line_start\":10,\"is_primary\":true}}],\"rendered\":\"{padded_rendered}\"}}}}\n{{\"reason\":\"build-finished\",\"success\":false}}\n"
    );
    let out_305 = run_stdin(&["ci-slice", "--format", "ir"], cargo_305.as_bytes());
    assert!(out_305.status.success());
    let s305 = String::from_utf8(out_305.stdout).unwrap();
    assert_eq!(jq_eval(&s305, ".outcome"), "failure");
    assert_eq!(jq_eval(&s305, ".stats.truncated"), "true");
    assert_eq!(jq_eval(&s305, ".stage0_resolved"), "false");
    assert!(jq_eval(&s305, ".stats.truncation_reasons | join(\",\")").contains("window"));
}

#[test]
fn ci_slice_r7_all_seven_ci_slice_regression_cases() {
    // R7 P0-1: Cargo parenthesized paths reject whitespace/hidden text across Unix, URL, and Windows paths.
    for bad_path in [
        "Compiling foo v1.2.3 (/tmp disk crashed)\nEXIT_CODE=0\n",
        "Compiling foo v1.2.3 (https://example.com/repo disk crashed)\nEXIT_CODE=0\n",
        "Compiling foo v1.2.3 (C:\\work\\repo disk crashed)\nEXIT_CODE=0\n",
        "Compiling foo v1.2.3 (./rel disk crashed)\nEXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_path.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{bad_path:?}");
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{bad_path:?}");
    }
    let valid_paths = concat!(
        "Compiling a v1.2.3 (/tmp/repo)\n",
        "Compiling b v1.2.3 (https://github.com/org/repo#abc123)\n",
        "Compiling c v1.2.3 (C:\\work\\repo)\n",
        "EXIT_CODE=0\n"
    );
    let out_vp = run_stdin(&["ci-slice", "--format", "ir"], valid_paths.as_bytes());
    let svp = String::from_utf8(out_vp.stdout).unwrap();
    assert_eq!(jq_eval(&svp, ".stage0_resolved"), "true");
    assert_eq!(jq_eval(&svp, ".outcome"), "clean");

    // R7 P0-2: CR normalization never silently drops unexplained non-final segments,
    // while benign progress-bar overwrites stay clean.
    let cr_hidden = b"disk crashed\rEXIT_CODE=0\n";
    let out_cr = run_stdin(&["ci-slice", "--format", "ir"], cr_hidden);
    let scr = String::from_utf8(out_cr.stdout).unwrap();
    assert_eq!(jq_eval(&scr, ".stage0_resolved"), "false");
    assert_ne!(jq_eval(&scr, ".outcome"), "clean");
    assert!(jq_eval(&scr, ".window").contains("disk crashed"));

    let cr_progress =
        b"Building [==>  ] 1/5\rBuilding [====>] 5/5\rFinished dev profile [unoptimized] target(s) in 1s\n";
    let out_cp = run_stdin(&["ci-slice", "--format", "ir"], cr_progress);
    let scp = String::from_utf8(out_cp.stdout).unwrap();
    assert_eq!(jq_eval(&scp, ".stage0_resolved"), "true");
    assert_eq!(jq_eval(&scp, ".outcome"), "clean");

    // R7 P0-3: Warning continuations reject unvalidated `= note:`, `= help:`, `-->`, and `|` text.
    for bad_warn in [
        "warning: benign\n= note: disk crashed\nEXIT_CODE=0\n",
        "warning: benign\n= help: disk crashed\nEXIT_CODE=0\n",
        "warning: benign\n  --> disk crashed\nEXIT_CODE=0\n",
        "warning: benign\n   | disk crashed\nEXIT_CODE=0\n",
        "warning: benign\n1 | disk crashed\nEXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_warn.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{bad_warn:?}");
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{bad_warn:?}");
    }
    let valid_clippy_warn = concat!(
        "warning: unneeded `return` statement\n",
        "  --> src/lib.rs:10:5\n",
        "   |\n",
        "10 |     return 1;\n",
        "   |     ^^^^^^^^\n",
        "   |\n",
        "   = help: for further information visit https://rust-lang.github.io/rust-clippy/master/index.html#needless_return\n",
        "   = note: `#[warn(clippy::needless_return)]` on by default\n",
        "\n",
        "warning: `demo` (lib) generated 1 warning\n",
        "    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.42s\n"
    );
    let out_cw = run_stdin(
        &["ci-slice", "--format", "ir"],
        valid_clippy_warn.as_bytes(),
    );
    let scw = String::from_utf8(out_cw.stdout).unwrap();
    assert_eq!(jq_eval(&scw, ".stage0_resolved"), "false");
    assert_eq!(jq_eval(&scw, ".outcome"), "unknown");
    assert_eq!(jq_eval(&scw, ".failure.error_code"), "null");
    assert!(jq_eval(&scw, ".window").contains("needless_return"));

    // R7 P1-4: Long (>6 KiB) two-part anchor survives across overflow rolling drains.
    let mut long_test = vec![b'x'; 16_384];
    long_test.extend_from_slice(b"\rtest ");
    long_test.extend_from_slice(&vec![b'x'; 6_000]);
    long_test.extend_from_slice(b" ... FAILED\n");
    let out_lt = run_stdin(&["ci-slice", "--format", "ir"], &long_test);
    let slt = String::from_utf8(out_lt.stdout).unwrap();
    assert_eq!(jq_eval(&slt, ".outcome"), "failure");
    assert_eq!(jq_eval(&slt, ".anchors[0].kind"), "test_failure");
    assert!(jq_eval(&slt, ".window").contains(" ... FAILED"));

    // R7 P1-5: Harvested GHA exit code with 600 (and 6000) spaces preserves `gha_error` directly.
    for space_count in [600usize, 6_000] {
        let mut gha_pad = vec![b'x'; 16_384];
        gha_pad.extend_from_slice(b"\rProcess completed with exit code ");
        gha_pad.extend_from_slice(&vec![b' '; space_count]);
        gha_pad.extend_from_slice(b"1.\n");
        let out_gp = run_stdin(&["ci-slice", "--format", "ir"], &gha_pad);
        let sgp = String::from_utf8(out_gp.stdout).unwrap();
        assert_eq!(jq_eval(&sgp, ".outcome"), "failure", "spaces={space_count}");
        assert_eq!(
            jq_eval(&sgp, ".anchors[0].kind"),
            "gha_error",
            "spaces={space_count}"
        );
        assert!(
            jq_eval(&sgp, ".window").contains("Process completed with exit code"),
            "spaces={space_count} win={sgp}"
        );
    }

    // R7 P1-6a: 304-byte `file_name` in Cargo JSON sets `truncated: true` ("field") and `stage0_resolved: false`.
    let long_file = format!("{}/src/lib.rs", "a".repeat(293));
    assert_eq!(long_file.len(), 304);
    let cargo_long_file = format!(
        "{{\"reason\":\"compiler-message\",\"message\":{{\"level\":\"error\",\"message\":\"bad\",\"code\":{{\"code\":\"E0308\"}},\"spans\":[{{\"file_name\":\"{long_file}\",\"line_start\":10,\"is_primary\":true}}],\"rendered\":\"error[E0308]: bad\\n\"}}}}\n{{\"reason\":\"build-finished\",\"success\":false}}\n"
    );
    let out_lf = run_stdin(&["ci-slice", "--format", "ir"], cargo_long_file.as_bytes());
    let slf = String::from_utf8(out_lf.stdout).unwrap();
    assert_eq!(jq_eval(&slf, ".outcome"), "failure");
    assert_eq!(jq_eval(&slf, ".stage0_resolved"), "false");
    assert_eq!(jq_eval(&slf, ".stats.truncated"), "true");
    assert!(jq_eval(&slf, ".stats.truncation_reasons | join(\",\")").contains("field"));

    // R7 P1-6b: 9 distinct CR-joined `error: diagnostic-N` segments report `truncated: true` ("window").
    let nine_cr = (1..=9)
        .map(|i| format!("error: diagnostic-{i}"))
        .collect::<Vec<_>>()
        .join("\r")
        + "\n";
    let out_9 = run_stdin(&["ci-slice", "--format", "ir"], nine_cr.as_bytes());
    let s9 = String::from_utf8(out_9.stdout).unwrap();
    assert_eq!(jq_eval(&s9, ".outcome"), "failure");
    assert_eq!(jq_eval(&s9, ".stage0_resolved"), "false");
    assert_eq!(jq_eval(&s9, ".stats.truncated"), "true");
    assert!(jq_eval(&s9, ".stats.truncation_reasons | join(\",\")").contains("window"));

    // R7 P2-8: Nextest singular/plural noun matches numeric count (0, 1, 2).
    for bad_nx in [
        "Summary [1s] 2 test run: 2 passed\n",
        "Summary [1s] 1 tests run: 1 passed\n",
        "Summary [1s] 0 test run: 0 passed\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_nx.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{bad_nx:?}");
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{bad_nx:?}");
    }
    for ok_nx in [
        "Summary [1s] 0 tests run: 0 passed\n",
        "Summary [1s] 1 test run: 1 passed\n",
        "Summary [1s] 2 tests run: 2 passed\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], ok_nx.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "true", "{ok_nx:?}");
        assert_eq!(jq_eval(&s, ".outcome"), "clean", "{ok_nx:?}");
    }
}

#[test]
fn ci_slice_r8_all_seven_regression_cases() {
    // R8 P0-1: Warning gutters (numbered source & caret lines) NEVER resolve clean.
    for warn_sample in [
        "warning: benign\n  --> src/lib.rs:1:1\n1 | disk crashed\nEXIT_CODE=0\n",
        "warning: benign\n  --> src/lib.rs:1:1\n  | ^ disk crashed\nEXIT_CODE=0\n",
        "warning: disk crashed\nEXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], warn_sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{warn_sample:?}");
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{warn_sample:?}");
        assert!(
            jq_eval(&s, ".window").contains("disk crashed"),
            "lost warning content for {warn_sample:?}: {s}"
        );
    }

    // R8 P0-2: Stripped raw control bytes (NUL, DEL, BEL outside OSC) block clean resolution.
    for ctrl_sample in [
        b"Compiling foo v1.2.3 (/tmp\x00disk)\nEXIT_CODE=0\n".as_slice(),
        b"Compiling foo v1.2.3 (/tmp\x00disk)\rEXIT_CODE=0\n".as_slice(),
        b"Compiling foo v1.2.3 (/tmp\x7fdisk)\nEXIT_CODE=0\n".as_slice(),
        b"Compiling foo v1.2.3 (/tmp\x07disk)\nEXIT_CODE=0\n".as_slice(),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], ctrl_sample);
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{ctrl_sample:?}");
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{ctrl_sample:?}");
    }

    // R8 P1-3: Overflow streaming matcher catches GHA exit code past byte 256 (ASCII & UTF-8 prefix).
    let mut gha_ascii = vec![b'x'; 16_384];
    gha_ascii.push(b'\r');
    gha_ascii.extend_from_slice(&vec![b'x'; 300]);
    gha_ascii.extend_from_slice(b"Process completed with exit code ");
    gha_ascii.extend_from_slice(&vec![b' '; 6_000]);
    gha_ascii.extend_from_slice(b"1.\n");

    let mut gha_utf8 = vec![b'x'; 16_384];
    gha_utf8.push(b'\r');
    gha_utf8.extend_from_slice("é".repeat(200).as_bytes());
    gha_utf8.extend_from_slice(b"Process completed with exit code ");
    gha_utf8.extend_from_slice(&vec![b' '; 6_000]);
    gha_utf8.extend_from_slice(b"1.\n");

    for (label, payload) in [("ascii_300", &gha_ascii), ("utf8_200", &gha_utf8)] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], payload);
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "failure", "{label}: {s}");
        assert_eq!(jq_eval(&s, ".anchors[0].kind"), "gha_error", "{label}: {s}");
        assert!(
            jq_eval(&s, ".window").contains("Process completed with exit code 1."),
            "{label}: {s}"
        );
    }

    // R8 P1-4: Intervening non-whitespace (`NOT_A_CODE`) MUST NOT fabricate `gha_error`.
    let mut gha_fake = vec![b'x'; 16_384];
    gha_fake.extend_from_slice(b"\rProcess completed with exit code ");
    gha_fake.extend_from_slice(&vec![b' '; 300]);
    gha_fake.extend_from_slice(b"NOT_A_CODE");
    gha_fake.extend_from_slice(&vec![b' '; 6_000]);
    gha_fake.extend_from_slice(b"1.\n");
    let out_fake = run_stdin(&["ci-slice", "--format", "ir"], &gha_fake);
    assert!(out_fake.status.success());
    let sfake = String::from_utf8(out_fake.stdout).unwrap();
    assert_eq!(jq_eval(&sfake, ".outcome"), "unknown", "{sfake}");
    assert_eq!(jq_eval(&sfake, ".anchors | length"), "0", "{sfake}");

    // R8 P1-5: Cargo JSON `rendered` retains ALL CR segments in order (and flags truncation if capped).
    let cargo_cr = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"bad\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":10,\"is_primary\":true}],\"rendered\":\"error: first\\rerror: second\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n"
    );
    let out_ccr = run_stdin(&["ci-slice", "--format", "ir"], cargo_cr.as_bytes());
    assert!(out_ccr.status.success());
    let sccr = String::from_utf8(out_ccr.stdout).unwrap();
    let win_ccr = jq_eval(&sccr, ".window");
    assert_eq!(win_ccr, "error: first\nerror: second", "{sccr}");

    // R8 P1-6: Plain-text CR segments preserve exact order and NEVER silently drop same-line context.
    let multi_unexp = b"first unexpected\rsecond unexpected\rerror: final\n";
    let out_mu = run_stdin(&["ci-slice", "--format", "ir"], multi_unexp);
    assert!(out_mu.status.success());
    let smu = String::from_utf8(out_mu.stdout).unwrap();
    assert_eq!(
        jq_eval(&smu, ".window"),
        "first unexpected\nsecond unexpected\nerror: final",
        "{smu}"
    );
    assert_eq!(jq_eval(&smu, ".stats.truncated"), "false");

    let mixed_order = b"error: first\rmiddle unexpected\rerror: second\n";
    let out_mo = run_stdin(&["ci-slice", "--format", "ir"], mixed_order);
    let smo = String::from_utf8(out_mo.stdout).unwrap();
    assert_eq!(
        jq_eval(&smo, ".window"),
        "error: first\nmiddle unexpected\nerror: second",
        "{smo}"
    );

    // Overflowing pre_context (>4 unexplained CR segments on one physical line) flags window truncation.
    let five_unexp = b"u1\ru2\ru3\ru4\ru5\rerror: final\n";
    let out_5u = run_stdin(&["ci-slice", "--format", "ir"], five_unexp);
    let s5u = String::from_utf8(out_5u.stdout).unwrap();
    assert_eq!(jq_eval(&s5u, ".stats.truncated"), "true", "{s5u}");
    assert!(
        jq_eval(&s5u, ".stats.truncation_reasons | join(\",\")").contains("window"),
        "{s5u}"
    );

    // R8 P1-7: 400-byte Cargo structured `message` clipped to 200B reports `field` truncation & unresolved.
    let msg_400 = "m".repeat(400);
    let cargo_400 = format!(
        "{{\"reason\":\"compiler-message\",\"message\":{{\"level\":\"error\",\"message\":\"{msg_400}\",\"code\":{{\"code\":\"E0308\"}},\"spans\":[{{\"file_name\":\"src/lib.rs\",\"line_start\":10,\"is_primary\":true}}],\"rendered\":\"error[E0308]: short\\n\"}}}}\n{{\"reason\":\"build-finished\",\"success\":false}}\n"
    );
    let out_400 = run_stdin(&["ci-slice", "--format", "ir"], cargo_400.as_bytes());
    assert!(out_400.status.success());
    let s400 = String::from_utf8(out_400.stdout).unwrap();
    assert_eq!(jq_eval(&s400, ".outcome"), "failure", "{s400}");
    assert_eq!(jq_eval(&s400, ".stage0_resolved"), "false", "{s400}");
    assert_eq!(jq_eval(&s400, ".stats.truncated"), "true", "{s400}");
    assert!(
        jq_eval(&s400, ".stats.truncation_reasons | join(\",\")").contains("field"),
        "{s400}"
    );
}

#[test]
fn ci_slice_r9_all_six_regression_cases() {
    // R9 P0-1: Strict RFC 3339 timestamp validation prevents arbitrary text from being stripped.
    for bad_ts in [
        "disk-cr-asThh:mm:ssZ EXIT_CODE=0\n",
        "2026-13-01T00:00:00Z EXIT_CODE=0\n",
        "2026-02-30T00:00:00Z EXIT_CODE=0\n",
        "2026-12-06T24:00:00Z EXIT_CODE=0\n",
        "2026-12-06T12:34:56.badZ EXIT_CODE=0\n",
        "2026-12-06T12:34:56.1234567890Z EXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_ts.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{bad_ts:?}: {s}");
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{bad_ts:?}: {s}");
    }
    for ok_ts in [
        "2026-12-06T12:34:56Z EXIT_CODE=0\n",
        "2026-12-06T12:34:56.1234567Z EXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], ok_ts.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "true", "{ok_ts:?}: {s}");
        assert_eq!(jq_eval(&s, ".outcome"), "clean", "{ok_ts:?}: {s}");
    }

    // R9 P0-2: Unicode C1 controls (including \u{0085} NEL and C1 inside OSC) block clean/empty.
    for c1_sample in [
        "\u{0085}EXIT_CODE=0\n",
        "\u{009b}EXIT_CODE=0\n",
        "\x1b]0;title\u{0085}\x07EXIT_CODE=0\n",
        "\u{0085}\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], c1_sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{c1_sample:?}");
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{c1_sample:?}");
        assert_ne!(jq_eval(&s, ".outcome"), "empty", "{c1_sample:?}");
    }

    // R9 P0-3: Decoded control chars in ANY Cargo JSON string block clean & error short-circuits.
    let warn_nul_clean = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"message\":\"benign\",\"rendered\":\"warning: benign\\u0000\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":true}\n"
    );
    let warn_c1_clean = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"message\":\"benign\",\"rendered\":\"warning: benign\\u0085\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":true}\n"
    );
    let bf_extra_nul = "{\"reason\":\"build-finished\",\"success\":true,\"note\":\"\\u0000\"}\n";
    for payload in [warn_nul_clean, warn_c1_clean, bf_extra_nul] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], payload.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{s}");
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{s}");
    }
    let warn_nul_then_err = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"message\":\"benign\",\"rendered\":\"warning: benign\\u0000\\n\"}}\n",
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"bad\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":10,\"is_primary\":true}],\"rendered\":\"error[E0308]: bad\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n"
    );
    let code_nul_err = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"bad\",\"code\":{\"code\":\"E0308\\u0000\"},\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":10,\"is_primary\":true}],\"rendered\":\"error[E0308]: bad\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n"
    );
    let span_nul_err = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"message\":\"bad\",\"code\":{\"code\":\"E0308\"},\"spans\":[{\"file_name\":\"src/lib\\u0000.rs\",\"line_start\":10,\"is_primary\":true}],\"rendered\":\"error[E0308]: bad\\n\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n"
    );
    for payload in [warn_nul_then_err, code_nul_err, span_nul_err] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], payload.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "failure", "{s}");
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "false", "{s}");
    }

    // R9 P1-4: Unicode whitespace (\u{00a0}) after 6000 spaces & long embedded two-part anchors.
    let mut gha_nbsp = vec![b'x'; 16_384];
    gha_nbsp.push(b'\r');
    gha_nbsp.extend_from_slice(&vec![b'x'; 300]);
    gha_nbsp.extend_from_slice(b"Process completed with exit code ");
    gha_nbsp.extend_from_slice(&vec![b' '; 6_000]);
    gha_nbsp.extend_from_slice("\u{00a0}".as_bytes());
    gha_nbsp.extend_from_slice(b"1.\n");
    let out_nbsp = run_stdin(&["ci-slice", "--format", "ir"], &gha_nbsp);
    let snbsp = String::from_utf8(out_nbsp.stdout).unwrap();
    assert_eq!(jq_eval(&snbsp, ".outcome"), "failure", "{snbsp}");
    assert_eq!(jq_eval(&snbsp, ".anchors[0].kind"), "gha_error", "{snbsp}");
    assert!(
        jq_eval(&snbsp, ".window").contains("Process completed with exit code 1."),
        "{snbsp}"
    );

    for (label, head, tail, expected_kind) in [
        (
            "test",
            b"test foo".as_slice(),
            b" ... FAILED\n".as_slice(),
            "test_failure",
        ),
        (
            "panic",
            b"thread 'worker'",
            b" panicked at src/lib.rs:9:1\n",
            "rust_panic",
        ),
        ("summary", b"Summary [1s] ", b" 2 failed\n", "test_failure"),
        (
            "pytest",
            b"tests/a.py::case",
            b" FAILED [100%]\n",
            "test_failure",
        ),
    ] {
        let mut buf = vec![b'x'; 16_384];
        buf.push(b'\r');
        buf.extend_from_slice(&vec![b'x'; 300]);
        buf.push(b' ');
        buf.extend_from_slice(head);
        buf.extend_from_slice(&vec![b'x'; 6_000]);
        buf.extend_from_slice(tail);
        let out = run_stdin(&["ci-slice", "--format", "ir"], &buf);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "failure", "{label}: {s}");
        assert_eq!(
            jq_eval(&s, ".anchors[0].kind"),
            expected_kind,
            "{label}: {s}"
        );
    }

    // R9 P1-5: Exit-code validation rejects -0., 1BAD, 1foo, 1.BAD and preserves 000...001. (both paths).
    for bad_code in ["-0.", "0.", "+0.", "-000", "1BAD", "1foo", "1.BAD", "1.2"] {
        let plain = format!("Process completed with exit code {bad_code}\n");
        let out_p = run_stdin(&["ci-slice", "--format", "ir"], plain.as_bytes());
        let sp = String::from_utf8(out_p.stdout).unwrap();
        assert_eq!(
            jq_eval(&sp, ".anchors | length"),
            "0",
            "plain {bad_code}: {sp}"
        );
        assert_ne!(
            jq_eval(&sp, ".outcome"),
            "failure",
            "plain {bad_code}: {sp}"
        );

        let mut ov = vec![b'x'; 16_384];
        ov.extend_from_slice(b"\rProcess completed with exit code ");
        ov.extend_from_slice(&vec![b' '; 6_000]);
        ov.extend_from_slice(bad_code.as_bytes());
        ov.push(b'\n');
        let out_o = run_stdin(&["ci-slice", "--format", "ir"], &ov);
        let so = String::from_utf8(out_o.stdout).unwrap();
        assert_eq!(
            jq_eval(&so, ".anchors | length"),
            "0",
            "overflow {bad_code}: {so}"
        );
        assert_eq!(
            jq_eval(&so, ".outcome"),
            "unknown",
            "overflow {bad_code}: {so}"
        );
    }

    let leading_zeros = "0000000000000000000000001.";
    let plain_lz = format!("Process completed with exit code {leading_zeros}\n");
    let out_plz = run_stdin(&["ci-slice", "--format", "ir"], plain_lz.as_bytes());
    let splz = String::from_utf8(out_plz.stdout).unwrap();
    assert_eq!(jq_eval(&splz, ".outcome"), "failure", "{splz}");
    assert_eq!(jq_eval(&splz, ".anchors[0].kind"), "gha_error", "{splz}");

    let mut ov_lz = vec![b'x'; 16_384];
    ov_lz.extend_from_slice(b"\rProcess completed with exit code ");
    ov_lz.extend_from_slice(&vec![b' '; 6_000]);
    ov_lz.extend_from_slice(leading_zeros.as_bytes());
    ov_lz.push(b'\n');
    let out_olz = run_stdin(&["ci-slice", "--format", "ir"], &ov_lz);
    let solz = String::from_utf8(out_olz.stdout).unwrap();
    assert_eq!(jq_eval(&solz, ".outcome"), "failure", "{solz}");
    assert_eq!(jq_eval(&solz, ".anchors[0].kind"), "gha_error", "{solz}");
    assert_eq!(jq_eval(&solz, ".anchors | length"), "1", "{solz}");
    assert_eq!(
        jq_eval(&solz, ".anchors[0].text"),
        "Process completed with exit code 0000000000000000000000001.",
        "{solz}"
    );

    // >32 digits with leading zeros or significant overflow never fabricate zeroes or silently shorten.
    let mut ov_40z = vec![b'x'; 16_384];
    ov_40z.extend_from_slice(b"\rProcess completed with exit code ");
    ov_40z.extend_from_slice(&vec![b' '; 6_000]);
    ov_40z.extend_from_slice(&[b'0'; 40]);
    ov_40z.extend_from_slice(b"1.\n");
    let out_40z = run_stdin(&["ci-slice", "--format", "ir"], &ov_40z);
    let s40z = String::from_utf8(out_40z.stdout).unwrap();
    assert_eq!(jq_eval(&s40z, ".outcome"), "failure", "{s40z}");
    assert_eq!(jq_eval(&s40z, ".anchors[0].kind"), "gha_error", "{s40z}");
    assert!(jq_eval(&s40z, ".anchors[0].text").contains("1."), "{s40z}");

    // Chunk-boundary split inside `1BAD` (`1` at byte 6143 of segment, `BAD` in next chunk) never emits.
    let mut ov_split = vec![b'x'; 16_384];
    ov_split.extend_from_slice(b"\rProcess completed with exit code ");
    ov_split.extend_from_slice(&vec![b' '; 6_110]);
    ov_split.extend_from_slice(b"1BAD\n");
    let out_sp = run_stdin(&["ci-slice", "--format", "ir"], &ov_split);
    let ssp = String::from_utf8(out_sp.stdout).unwrap();
    assert_eq!(jq_eval(&ssp, ".anchors | length"), "0", "{ssp}");
    assert_eq!(jq_eval(&ssp, ".outcome"), "unknown", "{ssp}");

    // R9 P1-6: Equal CR segments are NEVER silently deduplicated.
    let dup_unexp = b"first unexpected\rfirst unexpected\rerror: final\n";
    let out_du = run_stdin(&["ci-slice", "--format", "ir"], dup_unexp);
    let sdu = String::from_utf8(out_du.stdout).unwrap();
    assert_eq!(
        jq_eval(&sdu, ".window"),
        "first unexpected\nfirst unexpected\nerror: final",
        "{sdu}"
    );
    assert_eq!(jq_eval(&sdu, ".stats.truncated"), "false", "{sdu}");

    let dup_err = b"error: same\rerror: same\n";
    let out_de = run_stdin(&["ci-slice", "--format", "ir"], dup_err);
    let sde = String::from_utf8(out_de.stdout).unwrap();
    assert_eq!(jq_eval(&sde, ".anchors | length"), "2", "{sde}");
    assert_eq!(
        jq_eval(&sde, ".window"),
        "error: same\nerror: same",
        "{sde}"
    );
    assert_eq!(jq_eval(&sde, ".stats.truncated"), "false", "{sde}");
}

#[test]
fn ci_slice_r10_timestamp_calendar_duplicate_json_keys_and_two_part_order() {
    // R10 P0-1: Strict proleptic Gregorian leap-year & 00..=59 seconds in GHA timestamps.
    for valid_ts in [
        "2024-02-29T12:34:56Z EXIT_CODE=0\n",
        "2000-02-29T12:34:56Z EXIT_CODE=0\n",
        "2024-02-29T23:59:59.123456789Z EXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], valid_ts.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "clean", "{valid_ts} -> {s}");
        assert_eq!(jq_eval(&s, ".stage0_resolved"), "true", "{valid_ts} -> {s}");
    }
    for invalid_ts in [
        "2023-02-29T12:34:56Z EXIT_CODE=0\n",
        "1900-02-29T12:34:56Z EXIT_CODE=0\n",
        "2024-01-01T12:34:60Z EXIT_CODE=0\n",
        "2024-04-31T12:34:56Z EXIT_CODE=0\n",
        "2024-02-29T12:34:56+00:00 EXIT_CODE=0\n",
        "2024-02-29T12:34:56.1234567890Z EXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], invalid_ts.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "unknown", "{invalid_ts} -> {s}");
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "{invalid_ts} -> {s}"
        );
    }

    // R10 P0-2: Duplicate JSON keys and decoded controls block both Cargo short-circuits.
    for bad_clean in [
        "{\"reason\":\"compiler-artifact\",\"junk\":\"\\u0000\",\"junk\":\"ok\"}\n\
         {\"reason\":\"build-finished\",\"success\":true}\n",
        "{\"reason\":\"compiler-artifact\",\"a\":1,\"a\":2}\n\
         {\"reason\":\"build-finished\",\"success\":true}\n",
        "{\"reason\":\"compiler-artifact\",\"k\\u0000\":\"ok\"}\n\
         {\"reason\":\"build-finished\",\"success\":true}\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_clean.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_ne!(jq_eval(&s, ".outcome"), "clean", "{bad_clean} -> {s}");
        assert_eq!(
            jq_eval(&s, ".stage0_resolved"),
            "false",
            "{bad_clean} -> {s}"
        );
    }
    let warn_dup_before_err = concat!(
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"warning\",\"message\":\"w\",\"junk\":\"\\u0000\",\"junk\":\"ok\"}}\n",
        "{\"reason\":\"compiler-message\",\"message\":{\"level\":\"error\",\"code\":{\"code\":\"E0308\"},\"message\":\"mismatched types\",\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":7,\"is_primary\":true}],\"rendered\":\"error[E0308]: mismatched types\"}}\n",
        "{\"reason\":\"build-finished\",\"success\":false}\n",
    );
    let out_wde = run_stdin(
        &["ci-slice", "--format", "ir"],
        warn_dup_before_err.as_bytes(),
    );
    let swde = String::from_utf8(out_wde.stdout).unwrap();
    assert_eq!(jq_eval(&swde, ".outcome"), "failure", "{swde}");
    assert_eq!(jq_eval(&swde, ".stage0_resolved"), "false", "{swde}");

    // R10 P1-3: Overflow TwoPartTracker enforces strict prefix-before-suffix byte ordering.
    let mut rev_summary = vec![b'x'; 16_384];
    rev_summary.extend_from_slice(b"\r");
    rev_summary.extend_from_slice(&vec![b'x'; 6_000]);
    rev_summary.extend_from_slice(b" 1 failed Summary [\n");
    let out_rev = run_stdin(&["ci-slice", "--format", "ir"], &rev_summary);
    let srev = String::from_utf8(out_rev.stdout).unwrap();
    assert_eq!(jq_eval(&srev, ".anchors | length"), "0", "{srev}");
    assert_eq!(jq_eval(&srev, ".outcome"), "unknown", "{srev}");

    let mut fwd_summary = vec![b'x'; 16_384];
    fwd_summary.extend_from_slice(b"\r");
    fwd_summary.extend_from_slice(&vec![b'x'; 300]);
    fwd_summary.extend_from_slice(b" Summary [1s] ");
    fwd_summary.extend_from_slice(&vec![b'x'; 6_000]);
    fwd_summary.extend_from_slice(b" 1 failed\n");
    let out_fwd = run_stdin(&["ci-slice", "--format", "ir"], &fwd_summary);
    let sfwd = String::from_utf8(out_fwd.stdout).unwrap();
    assert_eq!(jq_eval(&sfwd, ".outcome"), "failure", "{sfwd}");
    assert_eq!(jq_eval(&sfwd, ".anchors[0].kind"), "test_failure", "{sfwd}");
    assert!(
        jq_eval(&sfwd, ".anchors[0].text").contains("Summary [1s]"),
        "{sfwd}"
    );
    assert!(
        jq_eval(&sfwd, ".anchors[0].text").contains("1 failed"),
        "{sfwd}"
    );

    // Reversed across chunk boundaries & split prefix across drain boundary never fabricate.
    let mut rev_cross_chunk = vec![b'x'; 16_384];
    rev_cross_chunk.extend_from_slice(b"\r");
    rev_cross_chunk.extend_from_slice(&vec![b'x'; 2_500]);
    rev_cross_chunk.extend_from_slice(b" 1 failed ");
    rev_cross_chunk.extend_from_slice(&vec![b'x'; 4_000]);
    rev_cross_chunk.extend_from_slice(b"Summary [\n");
    let out_rcc = run_stdin(&["ci-slice", "--format", "ir"], &rev_cross_chunk);
    let srcc = String::from_utf8(out_rcc.stdout).unwrap();
    assert_eq!(jq_eval(&srcc, ".anchors | length"), "0", "{srcc}");
    assert_eq!(jq_eval(&srcc, ".outcome"), "unknown", "{srcc}");

    let mut rev_split_prefix = vec![b'x'; 16_384];
    rev_split_prefix.extend_from_slice(b"\r");
    rev_split_prefix.extend_from_slice(&vec![b'x'; 6_130]);
    rev_split_prefix.extend_from_slice(b" 1 failed Summary [\n");
    let out_rsp = run_stdin(&["ci-slice", "--format", "ir"], &rev_split_prefix);
    let srsp = String::from_utf8(out_rsp.stdout).unwrap();
    assert_eq!(jq_eval(&srsp, ".anchors | length"), "0", "{srsp}");
    assert_eq!(jq_eval(&srsp, ".outcome"), "unknown", "{srsp}");

    for rev_tail in [
        b" panicked at src/lib.rs:1:1 thread 'worker'\n".as_slice(),
        b" 1 failed test result:\n",
        b" 1 failed ===\n",
        b" 2 errors Found \n",
    ] {
        let mut payload = vec![b'x'; 16_384];
        payload.extend_from_slice(b"\r");
        payload.extend_from_slice(&vec![b'x'; 6_000]);
        payload.extend_from_slice(rev_tail);
        let out_rt = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let srt = String::from_utf8(out_rt.stdout).unwrap();
        assert_eq!(
            jq_eval(&srt, ".anchors | length"),
            "0",
            "{rev_tail:?} -> {srt}"
        );
        assert_eq!(
            jq_eval(&srt, ".outcome"),
            "unknown",
            "{rev_tail:?} -> {srt}"
        );
    }

    // Earlier suffix before prefix is skipped; later genuine suffix after prefix still matches.
    let mut mixed = vec![b'x'; 16_384];
    mixed.extend_from_slice(b"\r");
    mixed.extend_from_slice(&vec![b'x'; 6_000]);
    mixed.extend_from_slice(b" 1 failed Summary [1s] 2 failed\n");
    let out_mix = run_stdin(&["ci-slice", "--format", "ir"], &mixed);
    let smix = String::from_utf8(out_mix.stdout).unwrap();
    assert_eq!(jq_eval(&smix, ".outcome"), "failure", "{smix}");
    assert_eq!(jq_eval(&smix, ".anchors[0].kind"), "test_failure", "{smix}");
    assert!(
        jq_eval(&smix, ".anchors[0].text").contains("2 failed"),
        "{smix}"
    );

    // ANSI escapes inside the segment do not skew clean-stream byte positions.
    let mut ansi_fwd = vec![b'x'; 16_384];
    ansi_fwd.extend_from_slice(b"\r");
    for _ in 0..100 {
        ansi_fwd.extend_from_slice(b"\x1b[31m");
    }
    ansi_fwd.extend_from_slice(b"Summary [1s] ");
    ansi_fwd.extend_from_slice(&vec![b'x'; 6_000]);
    ansi_fwd.extend_from_slice(b"\x1b[0m 1 failed\n");
    let out_af = run_stdin(&["ci-slice", "--format", "ir"], &ansi_fwd);
    let saf = String::from_utf8(out_af.stdout).unwrap();
    assert_eq!(jq_eval(&saf, ".outcome"), "failure", "{saf}");
    assert_eq!(jq_eval(&saf, ".anchors[0].kind"), "test_failure", "{saf}");
}

#[test]
fn ci_slice_r11_two_part_ordering_and_drained_zero_count() {
    // R11 P1-1: Reversed pytest `FAILED [` before `::` rejected in BOTH plain text & overflow.
    for plain in [
        b" FAILED [100%] tests/a.py::case\n".as_slice(),
        b"xxxx FAILED [100%] tests/a.py::case\n",
        b"test ... FAILED\n",
        b"Summary [0 failed\n",
        b"Summary [   failed\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], plain);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "unknown", "{plain:?} -> {s}");
        assert_eq!(jq_eval(&s, ".anchors | length"), "0", "{plain:?} -> {s}");
    }

    let mut rev_pytest = vec![b'x'; 16_384];
    rev_pytest.extend_from_slice(b"\r");
    rev_pytest.extend_from_slice(&vec![b'x'; 6_000]);
    rev_pytest.extend_from_slice(b" FAILED [100%] tests/a.py::case\n");
    let out_rp = run_stdin(&["ci-slice", "--format", "ir"], &rev_pytest);
    let srp = String::from_utf8(out_rp.stdout).unwrap();
    assert_eq!(jq_eval(&srp, ".outcome"), "unknown", "{srp}");
    assert_eq!(jq_eval(&srp, ".anchors | length"), "0", "{srp}");

    // R11 P1-2: Drained zero/non-integer/pre-prefix counts MUST NOT fabricate failure anchors.
    let mut drained_zero = vec![b'x'; 16_384];
    drained_zero.extend_from_slice(b"\rSummary [0");
    drained_zero.extend_from_slice(&vec![b' '; 6_000]);
    drained_zero.extend_from_slice(b"failed\n");

    let mut drained_zero_summary = vec![b'x'; 16_384];
    drained_zero_summary.extend_from_slice(b"\rSummary [1s] 0");
    drained_zero_summary.extend_from_slice(&vec![b' '; 6_000]);
    drained_zero_summary.extend_from_slice(b"failed\n");

    let mut drained_zero_found = vec![b'x'; 16_384];
    drained_zero_found.extend_from_slice(b"\rFound 0");
    drained_zero_found.extend_from_slice(&vec![b' '; 6_000]);
    drained_zero_found.extend_from_slice(b"errors\n");

    let mut drained_zero_pytest = vec![b'x'; 16_384];
    drained_zero_pytest.extend_from_slice(b"\r=== 0");
    drained_zero_pytest.extend_from_slice(&vec![b' '; 6_000]);
    drained_zero_pytest.extend_from_slice(b"failed\n");

    let mut drained_zero_libtest = vec![b'x'; 16_384];
    drained_zero_libtest.extend_from_slice(b"\rtest result: ok. 1 passed; 0");
    drained_zero_libtest.extend_from_slice(&vec![b' '; 6_000]);
    drained_zero_libtest.extend_from_slice(b"failed\n");

    let mut drained_before_prefix = vec![b'x'; 16_384];
    drained_before_prefix.extend_from_slice(b"\r1 ===");
    drained_before_prefix.extend_from_slice(&vec![b' '; 6_000]);
    drained_before_prefix.extend_from_slice(b"failed\n");

    let mut drained_split_alnum = vec![b'x'; 16_384];
    drained_split_alnum.extend_from_slice(b"\rSummary [1s] ");
    drained_split_alnum.extend_from_slice(&vec![b'a'; 6_000]);
    drained_split_alnum.extend_from_slice(b"1 failed\n");

    let mut drained_cr_reset = vec![b'x'; 16_384];
    drained_cr_reset.extend_from_slice(b"\rSummary [1s] 1\r");
    drained_cr_reset.extend_from_slice(&vec![b' '; 6_000]);
    drained_cr_reset.extend_from_slice(b"failed\n");

    let mut straddle_16k_zero = b"Summary [0".to_vec();
    straddle_16k_zero.extend_from_slice(&vec![b' '; 16_380]);
    straddle_16k_zero.extend_from_slice(b"failed\n");

    for (label, payload) in [
        ("summary_0", drained_zero),
        ("summary_1s_0", drained_zero_summary),
        ("found_0", drained_zero_found),
        ("pytest_0", drained_zero_pytest),
        ("libtest_0", drained_zero_libtest),
        ("before_prefix_1", drained_before_prefix),
        ("split_alnum", drained_split_alnum),
        ("cr_reset", drained_cr_reset),
        ("straddle_16k_zero", straddle_16k_zero),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "unknown", "{label}: {s}");
        assert_eq!(jq_eval(&s, ".anchors | length"), "0", "{label}: {s}");
    }

    // R11 P1-2 positive: drained non-zero integer count STILL matches `test_failure` / `generic_error`.
    let mut drained_one = vec![b'x'; 16_384];
    drained_one.extend_from_slice(b"\rSummary [1s] 1");
    drained_one.extend_from_slice(&vec![b' '; 6_000]);
    drained_one.extend_from_slice(b"failed\n");

    let mut drained_huge_pos = vec![b'x'; 16_384];
    drained_huge_pos.extend_from_slice(b"\rSummary [1s] 1");
    drained_huge_pos.extend_from_slice(&vec![b'0'; 6_000]);
    drained_huge_pos.extend_from_slice(b" failed\n");

    let mut straddle_16k_one = b"Summary [1s] 1".to_vec();
    straddle_16k_one.extend_from_slice(&vec![b' '; 16_380]);
    straddle_16k_one.extend_from_slice(b"failed\n");

    let mut drained_found_two = vec![b'x'; 16_384];
    drained_found_two.extend_from_slice(b"\rFound 2");
    drained_found_two.extend_from_slice(&vec![b' '; 6_000]);
    drained_found_two.extend_from_slice(b"errors\n");

    for (label, payload, expected_kind) in [
        ("summary_1", drained_one, "test_failure"),
        ("summary_huge_pos", drained_huge_pos, "test_failure"),
        ("straddle_16k_one", straddle_16k_one, "test_failure"),
        ("found_2", drained_found_two, "generic_error"),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "failure", "{label}: {s}");
        assert_eq!(
            jq_eval(&s, ".anchors[0].kind"),
            expected_kind,
            "{label}: {s}"
        );
    }
}

#[test]
fn ci_slice_r12_16k_boundary_and_large_count_markers() {
    let at_16k = |prefix: &[u8], head_tail: &[u8], overflow_tail: &[u8]| -> Vec<u8> {
        let pad = 16_384 - prefix.len() - head_tail.len();
        let mut buf = Vec::with_capacity(16_384 + overflow_tail.len());
        buf.extend_from_slice(prefix);
        buf.extend_from_slice(&vec![b' '; pad]);
        buf.extend_from_slice(head_tail);
        buf.extend_from_slice(overflow_tail);
        buf
    };

    // R12 P1 negatives: unfinished keywords/tokens/dots/escapes split across 16 KiB or 512B tail.
    let mut tail_512_split = vec![b'x'; 16_384];
    tail_512_split.extend_from_slice(b"\rSummary [1 ");
    tail_512_split.extend_from_slice(&vec![b' '; 512 - 11 - 6]);
    tail_512_split.extend_from_slice(b"failedx\n");

    for (label, payload) in [
        ("summary_failedx", at_16k(b"Summary [1 ", b"failed", b"x\n")),
        (
            "found_errorsome_5",
            at_16k(b"Found 1 ", b"error", b"some\n"),
        ),
        (
            "found_errorsome_6",
            at_16k(b"Found 1 ", b"errors", b"ome\n"),
        ),
        ("test_failed_x", at_16k(b"test foo", b" ... FAILED", b"x\n")),
        (
            "test_failed_extra",
            at_16k(b"test foo", b" ... FAILED", b" [extra]\n"),
        ),
        ("sigsegv_x", at_16k(b"run", b"SIGSEGV", b"X\n")),
        (
            "exit_status_bad",
            at_16k(b"run", b"exit status: 1", b"BAD\n"),
        ),
        (
            "exit_status_dot_2",
            at_16k(b"run", b"exit status: 1.", b"2\n"),
        ),
        ("os_error_x", at_16k(b"run", b"os error 32", b"x\n")),
        ("os_error_dot_5", at_16k(b"run", b"os error 32.", b"5\n")),
        (
            "gha_exit_bad",
            at_16k(b"run", b"Process completed with exit code 1", b"BAD\n"),
        ),
        (
            "gha_exit_dot_2",
            at_16k(b"run", b"Process completed with exit code 1.", b"2\n"),
        ),
        (
            "ansi_complete_then_x",
            at_16k(b"Summary [1 ", b"failed\x1b[0m", b"x\n"),
        ),
        (
            "ansi_split_semi_then_x",
            at_16k(b"Summary [1 ", b"failed\x1b[;", b"0mx\n"),
        ),
        (
            "c1_split_then_x",
            at_16k(b"Summary [1 ", b"failed\xc2", b"\x85x\n"),
        ),
        ("split_digit_0_0", at_16k(b"Summary [", b"0", b"0 failed\n")),
        ("split_digit_1_x", at_16k(b"Summary [", b"1", b"x failed\n")),
        ("tail_512_failedx", tail_512_split),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "unknown", "{label}: {s}");
        assert_eq!(jq_eval(&s, ".anchors | length"), "0", "{label}: {s}");
    }

    // R12 P1 positives: genuine matches ending at or crossing byte 16384 STILL classify accurately.
    for (label, payload, expected_kind) in [
        (
            "summary_failed_sp_after",
            at_16k(b"Summary [1 ", b"failed", b" \n"),
            "test_failure",
        ),
        (
            "summary_failed_sp_before",
            at_16k(b"Summary [1 ", b"failed ", b"x\n"),
            "test_failure",
        ),
        (
            "summary_failed_cr_after",
            at_16k(b"Summary [1 ", b"failed", b"\rok\n"),
            "test_failure",
        ),
        (
            "summary_failed_ansi_split_eol",
            at_16k(b"Summary [1 ", b"failed\x1b[3", b"1m\n"),
            "test_failure",
        ),
        (
            "summary_failed_utf8_split",
            at_16k(b"Summary [1 ", b"failed\xc3", b"\xa9\n"),
            "test_failure",
        ),
        (
            "found_error_split_s",
            at_16k(b"Found 1 ", b"error", b"s\n"),
            "generic_error",
        ),
        (
            "test_failed_ws_after",
            at_16k(b"test foo", b" ... FAILED", b"   \n"),
            "test_failure",
        ),
        (
            "sigsegv_sp",
            at_16k(b"run", b"SIGSEGV", b" \n"),
            "generic_error",
        ),
        (
            "exit_status_dot_sp",
            at_16k(b"run", b"exit status: 1.", b" \n"),
            "generic_error",
        ),
        (
            "os_error_dot_sp",
            at_16k(b"run", b"os error 32.", b" \n"),
            "win_error",
        ),
        (
            "gha_exit_dot_sp",
            at_16k(b"run", b"Process completed with exit code 1.", b" \n"),
            "gha_error",
        ),
        (
            "split_digit_0_1",
            at_16k(b"Summary [", b"0", b"1 failed\n"),
            "test_failure",
        ),
        (
            "split_digit_1_0",
            at_16k(b"Summary [", b"1", b"0 failed\n"),
            "test_failure",
        ),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "failure", "{label}: {s}");
        assert_eq!(
            jq_eval(&s, ".anchors[0].kind"),
            expected_kind,
            "{label}: {s}"
        );
    }

    // R12 P2: >16-digit drained counts MUST emit an explicit truncation marker, never a fake shorter count.
    let mut clipped_summary = vec![b'x'; 16_384];
    clipped_summary.extend_from_slice(b"\rSummary [");
    clipped_summary.extend_from_slice(&vec![b' '; 6_000]);
    clipped_summary.extend_from_slice(b"123456789012345678901234567890 failed\n");
    let out_cs = run_stdin(&["ci-slice", "--format", "ir"], &clipped_summary);
    let scs = String::from_utf8(out_cs.stdout).unwrap();
    assert_eq!(jq_eval(&scs, ".outcome"), "failure", "{scs}");
    assert_eq!(jq_eval(&scs, ".anchors[0].kind"), "test_failure", "{scs}");
    let anchor_text = jq_eval(&scs, ".anchors[0].text");
    assert!(
        anchor_text.contains("1234567890123456... failed (digits clipped)"),
        "anchor_text={anchor_text:?}"
    );
    assert!(
        !anchor_text.contains("1234567890123456 failed"),
        "must not assert truncated shorter count: {anchor_text:?}"
    );

    let mut exact_16 = vec![b'x'; 16_384];
    exact_16.extend_from_slice(b"\rSummary [");
    exact_16.extend_from_slice(&vec![b' '; 6_000]);
    exact_16.extend_from_slice(b"1234567890123456 failed\n");
    let out_e16 = run_stdin(&["ci-slice", "--format", "ir"], &exact_16);
    let se16 = String::from_utf8(out_e16.stdout).unwrap();
    assert_eq!(jq_eval(&se16, ".outcome"), "failure", "{se16}");
    let e16_text = jq_eval(&se16, ".anchors[0].text");
    assert!(
        e16_text.contains("1234567890123456 failed") && !e16_text.contains("digits clipped"),
        "exact 16-digit count should not be marked clipped: {e16_text:?}"
    );

    let mut clipped_found = vec![b'x'; 16_384];
    clipped_found.extend_from_slice(b"\rFound ");
    clipped_found.extend_from_slice(&vec![b' '; 6_000]);
    clipped_found.extend_from_slice(b"123456789012345678901234567890 errors\n");
    let out_cf = run_stdin(&["ci-slice", "--format", "ir"], &clipped_found);
    let scf = String::from_utf8(out_cf.stdout).unwrap();
    assert_eq!(jq_eval(&scf, ".outcome"), "failure", "{scf}");
    assert_eq!(jq_eval(&scf, ".anchors[0].kind"), "generic_error", "{scf}");
    let cf_text = jq_eval(&scf, ".anchors[0].text");
    assert!(
        cf_text.contains("1234567890123456... errors (digits clipped)"),
        "cf_text={cf_text:?}"
    );
}

#[test]
fn ci_slice_r13_left_edge_overlap_and_final_anchor_truncation() {
    // R13 P1 negatives: left edge of initial 128B overlap (offset 16256) and later 2 KiB drained
    // tail (offset 16384 + 2048 = 18432) MUST preserve preceding alphanumeric/zero context.
    let mut r13_sigsegv_128 = vec![b'a'; 16_256];
    r13_sigsegv_128.extend_from_slice(b"SIGSEGV ");
    r13_sigsegv_128.extend_from_slice(&[b'x'; 128]);
    r13_sigsegv_128.push(b'\n');

    let mut r13_sigabrt_128 = vec![b'a'; 16_256];
    r13_sigabrt_128.extend_from_slice(b"SIGABRT ");
    r13_sigabrt_128.extend_from_slice(&[b'x'; 128]);
    r13_sigabrt_128.push(b'\n');

    let mut r13_a_error_128 = b"Found 1 ".to_vec();
    r13_a_error_128.extend_from_slice(&vec![b' '; 16_256 - 9]);
    r13_a_error_128.extend_from_slice(b"aerror ");
    r13_a_error_128.extend_from_slice(&[b'x'; 128]);
    r13_a_error_128.push(b'\n');

    let mut r13_a_panic_128 = b"thread 'w' ".to_vec();
    r13_a_panic_128.extend_from_slice(&vec![b'a'; 16_256 - 11]);
    r13_a_panic_128.extend_from_slice(b"panicked at src/lib.rs:1:1 ");
    r13_a_panic_128.extend_from_slice(&[b'x'; 128]);
    r13_a_panic_128.push(b'\n');

    let mut r13_0_failed_128 = b"Summary [".to_vec();
    r13_0_failed_128.extend_from_slice(&vec![b' '; 16_256 - 11]);
    r13_0_failed_128.extend_from_slice(b"0 failed ");
    r13_0_failed_128.extend_from_slice(&[b'x'; 128]);
    r13_0_failed_128.push(b'\n');

    let mut r13_0word_failed_128 = b"Summary [1 ".to_vec();
    r13_0word_failed_128.extend_from_slice(&vec![b' '; 16_256 - 12]);
    r13_0word_failed_128.extend_from_slice(b"0failed ");
    r13_0word_failed_128.extend_from_slice(&[b'x'; 128]);
    r13_0word_failed_128.push(b'\n');

    let drain_edge = 16_384 + 2_048;
    let mut r13_sigsegv_drain = vec![b'a'; drain_edge];
    r13_sigsegv_drain.extend_from_slice(b"SIGSEGV ");
    r13_sigsegv_drain.extend_from_slice(&vec![b'x'; 2_100]);
    r13_sigsegv_drain.push(b'\n');

    let mut r13_a_error_drain = b"Found 1 ".to_vec();
    r13_a_error_drain.extend_from_slice(&vec![b' '; drain_edge - 9]);
    r13_a_error_drain.extend_from_slice(b"aerror ");
    r13_a_error_drain.extend_from_slice(&vec![b'x'; 2_100]);
    r13_a_error_drain.push(b'\n');

    let mut r13_a_panic_drain = b"thread 'w' ".to_vec();
    r13_a_panic_drain.extend_from_slice(&vec![b'a'; drain_edge - 11]);
    r13_a_panic_drain.extend_from_slice(b"panicked at src/lib.rs:1:1 ");
    r13_a_panic_drain.extend_from_slice(&vec![b'x'; 2_100]);
    r13_a_panic_drain.push(b'\n');

    let mut r13_0_failed_drain = b"Summary [".to_vec();
    r13_0_failed_drain.extend_from_slice(&vec![b' '; drain_edge - 11]);
    r13_0_failed_drain.extend_from_slice(b"0 failed ");
    r13_0_failed_drain.extend_from_slice(&vec![b'x'; 2_100]);
    r13_0_failed_drain.push(b'\n');

    for (label, payload) in [
        ("sigsegv_128", r13_sigsegv_128),
        ("sigabrt_128", r13_sigabrt_128),
        ("a_error_128", r13_a_error_128),
        ("a_panic_128", r13_a_panic_128),
        ("0_failed_128", r13_0_failed_128),
        ("0word_failed_128", r13_0word_failed_128),
        ("sigsegv_drain", r13_sigsegv_drain),
        ("a_error_drain", r13_a_error_drain),
        ("a_panic_drain", r13_a_panic_drain),
        ("0_failed_drain", r13_0_failed_drain),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "unknown", "{label}: {s}");
        assert_eq!(jq_eval(&s, ".anchors | length"), "0", "{label}: {s}");
    }

    // R13 P1 positives: space-separated or CR-reset SIGSEGV at overlap/drain edges STILL matches.
    let mut ok_sigsegv_128 = vec![b'a'; 16_255];
    ok_sigsegv_128.extend_from_slice(b" SIGSEGV ");
    ok_sigsegv_128.extend_from_slice(&[b'x'; 128]);
    ok_sigsegv_128.push(b'\n');

    let mut ok_sigsegv_drain = vec![b'a'; drain_edge - 1];
    ok_sigsegv_drain.extend_from_slice(b" SIGSEGV ");
    ok_sigsegv_drain.extend_from_slice(&vec![b'x'; 2_100]);
    ok_sigsegv_drain.push(b'\n');

    let mut ok_sigsegv_cr = vec![b'a'; 16_384];
    ok_sigsegv_cr.extend_from_slice(b"\rSIGSEGV \n");

    for (label, payload) in [
        ("ok_sigsegv_128", ok_sigsegv_128),
        ("ok_sigsegv_drain", ok_sigsegv_drain),
        ("ok_sigsegv_cr", ok_sigsegv_cr),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "failure", "{label}: {s}");
        assert_eq!(
            jq_eval(&s, ".anchors[0].kind"),
            "generic_error",
            "{label}: {s}"
        );
    }

    // R13 P2: final 200-byte anchor truncation MUST emit explicit ` ... (truncated)` marker.
    let mut short_300 = b"Summary [".to_vec();
    short_300.extend_from_slice(&vec![b'1'; 300]);
    short_300.extend_from_slice(b" failed\n");

    let mut ov_300 = vec![b'x'; 16_384];
    ov_300.extend_from_slice(b"\r");
    ov_300.extend_from_slice(&short_300);

    let mut ov_600 = vec![b'x'; 16_384];
    ov_600.extend_from_slice(b"\rSummary [");
    ov_600.extend_from_slice(&vec![b'1'; 600]);
    ov_600.extend_from_slice(b" failed\n");

    for (label, payload) in [
        ("short_300", short_300),
        ("ov_300", ov_300),
        ("ov_600", ov_600),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "failure", "{label}: {s}");
        assert_eq!(
            jq_eval(&s, ".anchors[0].kind"),
            "test_failure",
            "{label}: {s}"
        );
        let text = jq_eval(&s, ".anchors[0].text");
        assert!(
            text.len() <= 200 && text.ends_with(" ... (truncated)"),
            "{label}: text={text:?} (len={})",
            text.len()
        );
    }

    // Unclipped <=200B anchor remains unmarked.
    let out_short = run_stdin(&["ci-slice", "--format", "ir"], b"Summary [12345 failed\n");
    let ss = String::from_utf8(out_short.stdout).unwrap();
    assert_eq!(jq_eval(&ss, ".anchors[0].text"), "Summary [12345 failed");
}

#[test]
fn ci_slice_r14_universal_left_boundary_for_prefix_and_embedded_anchors() {
    let cases: &[(&str, &[u8], &str)] = &[
        ("error_colon", b"error: issue ", "cargo_error"),
        ("error_code", b"error[E0308]: bad ", "cargo_error"),
        ("fatal_colon", b"fatal: boom ", "generic_error"),
        ("fail_pkg", b"FAIL pkg ", "test_failure"),
        ("value_error", b"ValueError: bad ", "py_error"),
        (
            "traceback",
            b"Traceback (most recent call last): ",
            "py_error",
        ),
        ("sigsegv", b"SIGSEGV ", "generic_error"),
    ];

    for (edge_label, prefix_len, tail_len) in [
        ("overlap_128", 16_256usize, 128usize),
        ("drain_2k", 16_384 + 2_048, 2_100),
    ] {
        for &(name, marker, expected_kind) in cases {
            // Glued to `'a'` or `'_'` (and `'/'` for prefix rules) MUST NOT fabricate a failure.
            for (glue_label, glue_byte) in [("alnum", b'a'), ("underscore", b'_'), ("slash", b'/')]
            {
                if name == "sigsegv" && glue_byte != b'a' {
                    continue;
                }
                let mut neg = vec![b'a'; prefix_len - 1];
                neg.push(glue_byte);
                neg.extend_from_slice(marker);
                neg.extend_from_slice(&vec![b'x'; tail_len]);
                neg.push(b'\n');
                let out = run_stdin(&["ci-slice", "--format", "ir"], &neg);
                let s = String::from_utf8(out.stdout).unwrap();
                assert_eq!(
                    jq_eval(&s, ".outcome"),
                    "unknown",
                    "{edge_label}/{name}/{glue_label}: {s}"
                );
                assert_eq!(
                    jq_eval(&s, ".anchors | length"),
                    "0",
                    "{edge_label}/{name}/{glue_label}: {s}"
                );
            }

            // Genuine space-separated marker at the exact same offset MUST classify as failure.
            let mut pos = vec![b'a'; prefix_len - 1];
            pos.push(b' ');
            pos.extend_from_slice(marker);
            pos.extend_from_slice(&vec![b'x'; tail_len]);
            pos.push(b'\n');
            let out = run_stdin(&["ci-slice", "--format", "ir"], &pos);
            let s = String::from_utf8(out.stdout).unwrap();
            assert_eq!(
                jq_eval(&s, ".outcome"),
                "failure",
                "{edge_label}/{name}/space: {s}"
            );
            assert_eq!(
                jq_eval(&s, ".anchors[0].kind"),
                expected_kind,
                "{edge_label}/{name}/space: {s}"
            );
        }
    }

    // TwoPartTracker also rejects glued prefix tokens (`aSummary [`, `aFound `) across long drains.
    for (label, glued) in [
        ("glued_summary", b"Summary [1 ".as_slice()),
        ("glued_found", b"Found 1 "),
    ] {
        let mut neg = vec![b'a'; 16_256];
        neg.extend_from_slice(glued);
        neg.extend_from_slice(&vec![b' '; 6_000]);
        neg.extend_from_slice(if label == "glued_summary" {
            b"failed\n"
        } else {
            b"errors\n"
        });
        let out = run_stdin(&["ci-slice", "--format", "ir"], &neg);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "unknown", "{label}: {s}");
        assert_eq!(jq_eval(&s, ".anchors | length"), "0", "{label}: {s}");
    }
}

#[test]
fn ci_slice_r15_leading_bom_preserves_long_two_part_anchors() {
    let cases: &[(&str, &[u8], &[u8], &str)] = &[
        ("summary", b"Summary [1", b"failed\n", "test_failure"),
        ("found", b"Found 1", b"errors\n", "generic_error"),
        (
            "thread",
            b"thread 'worker'",
            b" panicked at src/lib.rs:1:1\n",
            "rust_panic",
        ),
        ("test", b"test my_case", b" ... FAILED\n", "test_failure"),
        (
            "test_result",
            b"test result: ok. 0 passed; 1",
            b"failed\n",
            "test_failure",
        ),
        (
            "pytest_eq",
            b"=== 1",
            b"failed in 0.1s ===\n",
            "test_failure",
        ),
    ];

    // Leading UTF-8 BOM at byte 0 of a >16 KiB line.
    for &(label, head, tail, expected_kind) in cases {
        let mut payload = b"\xef\xbb\xbf".to_vec();
        payload.extend_from_slice(head);
        payload.extend_from_slice(&vec![b' '; 17_000]);
        payload.extend_from_slice(tail);
        let out = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "failure", "bom/{label}: {s}");
        assert_eq!(
            jq_eval(&s, ".anchors[0].kind"),
            expected_kind,
            "bom/{label}: {s}"
        );
    }

    // Leading UTF-8 BOM immediately after `\r` in an overflow segment.
    for &(label, head, tail, expected_kind) in cases {
        let mut payload = vec![b'x'; 16_384];
        payload.extend_from_slice(b"\r\xef\xbb\xbf");
        payload.extend_from_slice(head);
        payload.extend_from_slice(&vec![b' '; 6_000]);
        payload.extend_from_slice(tail);
        let out = run_stdin(&["ci-slice", "--format", "ir"], &payload);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(jq_eval(&s, ".outcome"), "failure", "cr_bom/{label}: {s}");
        assert_eq!(
            jq_eval(&s, ".anchors[0].kind"),
            expected_kind,
            "cr_bom/{label}: {s}"
        );
    }

    // Lone leading BOM drained at exact 128B overlap edge still allows deferred 16 KiB anchor.
    let mut bom_131 = vec![b'x'; 16_384 - 131];
    bom_131.push(b'\r');
    bom_131.extend_from_slice(b"\xef\xbb\xbfSummary [1");
    bom_131.extend_from_slice(&[b' '; 131 - 1 - 3 - 10 - 6]);
    bom_131.extend_from_slice(b"failed \n");
    let out_b131 = run_stdin(&["ci-slice", "--format", "ir"], &bom_131);
    let sb131 = String::from_utf8(out_b131.stdout).unwrap();
    assert_eq!(jq_eval(&sb131, ".outcome"), "failure", "{sb131}");
    assert_eq!(
        jq_eval(&sb131, ".anchors[0].kind"),
        "test_failure",
        "{sb131}"
    );

    // Mid-line BOM glued after non-whitespace (`a\u{FEFF}Summary [`) still rejected like short line.
    let mut mid_bom = vec![b'a'; 16_256];
    mid_bom.extend_from_slice(b"\xef\xbb\xbfSummary [1");
    mid_bom.extend_from_slice(&vec![b' '; 6_000]);
    mid_bom.extend_from_slice(b"failed\n");
    let out_mb = run_stdin(&["ci-slice", "--format", "ir"], &mid_bom);
    let smb = String::from_utf8(out_mb.stdout).unwrap();
    assert_eq!(jq_eval(&smb, ".outcome"), "unknown", "{smb}");
    assert_eq!(jq_eval(&smb, ".anchors | length"), "0", "{smb}");
}
