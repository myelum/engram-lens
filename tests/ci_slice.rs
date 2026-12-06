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
    assert_eq!(
        jq_eval(&stdout, ".failure.failing_test"),
        "unix_stage_dir_cleanup"
    );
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
fn ci_slice_archetype_3_green_log_with_harmless_warning_is_stage0_clean() {
    let log = "\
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

    let out = run_stdin(&["ci-slice", "--format", "ir"], log.as_bytes());
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(jq_eval(&stdout, ".stage0_resolved"), "true");
    assert_eq!(jq_eval(&stdout, ".outcome"), "clean");
    assert_eq!(jq_eval(&stdout, ".failure.error_code"), "null");
    assert_eq!(jq_eval(&stdout, ".failure.primary_file"), "null");
    assert_eq!(jq_eval(&stdout, ".failure.line_number"), "null");
    assert_eq!(jq_eval(&stdout, ".failure.failing_test"), "null");
}

#[test]
fn ci_slice_archetype_4_cargo_message_format_json_short_circuits() {
    let cargo_json = r#"{"reason":"compiler-artifact","package_id":"path+file:///w#demo@0.1.0","target":{"name":"demo"}}
{"reason":"compiler-message","package_id":"path+file:///w#demo@0.1.0","target":{"name":"demo"},"message":{"rendered":"warning: unused variable: `x`\n --> src/lib.rs:5:9\n","code":{"code":"unused_variables","explanation":null},"level":"warning","message":"unused variable: `x`","spans":[{"file_name":"src/lib.rs","line_start":5,"line_end":5,"column_start":9,"column_end":10,"is_primary":true}]}}
{"reason":"compiler-message","package_id":"path+file:///w#demo@0.1.0","target":{"name":"demo"},"message":{"rendered":"error[E0308]: mismatched types\n --> crates/navo-fs/src/durable_replace_unix.rs:142:21\n  |\n141 | fn unix_stage_dir_cleanup() {\n142 |     let fd: i32 = \"bad\";\n  |                   ^^^^^ expected `i32`, found `&str`\n","code":{"code":"E0308","explanation":"Expected type did not match."},"level":"error","message":"mismatched types","spans":[{"file_name":"crates/navo-fs/src/durable_replace_unix.rs","line_start":142,"line_end":142,"column_start":21,"column_end":26,"is_primary":true}]}}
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
    assert_eq!(
        jq_eval(&stdout, ".failure.failing_test"),
        "unix_stage_dir_cleanup"
    );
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
fn ci_slice_caps_max_lines_at_300_and_rejects_missing_or_directory_paths() {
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
    assert!(kept <= 300, "kept_lines={kept} must be hard-capped at 300");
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
