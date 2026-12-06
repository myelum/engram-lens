//! CLI tests for `doctor [--json]` and cross-platform tool binary fallbacks.

#![cfg(unix)]

use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

fn engram_lens() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-lens"));
    cmd.stdin(Stdio::null());
    cmd
}

fn stub(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn doctor_json_reports_all_tools_and_validates_as_json() {
    let output = engram_lens().args(["doctor", "--json"]).output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let raw = String::from_utf8(output.stdout).unwrap();

    // Parse with engram-lens's own json backend to guarantee strict JSON validity.
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram-lens"))
        .args([
            "json",
            "-r",
            "[.os, (.tools | length), (.ok | tostring)] | join(\":\")",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(raw.as_bytes())
        .unwrap();
    let parsed = child.wait_with_output().unwrap();
    assert!(
        parsed.status.success(),
        "doctor --json output was not valid JSON: {}",
        String::from_utf8_lossy(&parsed.stderr)
    );
    let summary = String::from_utf8(parsed.stdout).unwrap();
    assert!(
        summary.starts_with(&format!("{}:14:", std::env::consts::OS)),
        "unexpected doctor summary: {summary}"
    );
}

#[test]
fn doctor_with_partial_path_reports_fallbacks_and_install_hints() {
    let dir = tempfile::tempdir().unwrap();
    stub(dir.path(), "fdfind", "exit 0");
    stub(dir.path(), "jq", "exit 0");
    stub(
        dir.path(),
        "sg",
        "if [ \"$1\" = '--version' ]; then printf 'ast-grep 0.40.0\\n'; exit 0; fi",
    );

    let json_out = engram_lens()
        .env("PATH", dir.path())
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let json = String::from_utf8(json_out.stdout).unwrap();
    assert!(json.contains("\"ok\": false,"));
    assert!(json.contains("\"resolved_name\": \"fdfind\","));
    assert!(json.contains("\"resolved_name\": \"jq\","));
    assert!(json.contains("\"resolved_name\": \"sg\","));
    assert!(json.contains("\"install_hint\": \""));

    let human_out = engram_lens()
        .env("PATH", dir.path())
        .args(["doctor"])
        .output()
        .unwrap();
    assert!(human_out.status.success());
    let human = String::from_utf8(human_out.stdout).unwrap();
    assert!(human.contains("ok (fdfind)"));
    assert!(human.contains("ok (jq)"));
    assert!(human.contains("ok (sg)"));
    assert!(human.contains("Summary: 3/14 tools available."));
    assert!(human.contains("Install hints for missing tools:"));
}

#[test]
fn files_falls_back_to_fdfind_and_json_falls_back_to_jq() {
    let dir = tempfile::tempdir().unwrap();
    stub(dir.path(), "fdfind", "printf 'via-fdfind:%s\\n' \"$*\"");
    stub(dir.path(), "jq", "printf 'via-jq:%s\\n' \"$*\"");

    let files = engram_lens()
        .current_dir(dir.path())
        .env("PATH", dir.path())
        .args(["files", "needle"])
        .output()
        .unwrap();
    assert!(files.status.success());
    let files_stdout = String::from_utf8(files.stdout).unwrap();
    assert!(files_stdout.starts_with("via-fdfind:"));
    assert!(files_stdout.contains("needle"));

    let sample = dir.path().join("sample.json");
    fs::write(&sample, "{\"k\":1}\n").unwrap();
    let json = engram_lens()
        .current_dir(dir.path())
        .env("PATH", dir.path())
        .args(["json", "-r", ".k", "sample.json"])
        .output()
        .unwrap();
    assert!(json.status.success());
    let json_stdout = String::from_utf8(json.stdout).unwrap();
    assert!(json_stdout.starts_with("via-jq:"));
    assert!(json_stdout.contains("--raw-output"));
    assert!(json_stdout.contains(".k"));
}

#[test]
fn ast_falls_back_to_ast_grep_sg_and_rejects_non_ast_grep_sg() {
    let good_dir = tempfile::tempdir().unwrap();
    stub(
        good_dir.path(),
        "sg",
        "if [ \"$1\" = '--version' ]; then printf 'ast-grep 0.40.0\\n'; exit 0; fi\nprintf 'via-sg:%s\\n' \"$*\"",
    );
    let ok = engram_lens()
        .current_dir(good_dir.path())
        .env("PATH", good_dir.path())
        .args(["ast", "--lang", "rust", "fn $F()"])
        .output()
        .unwrap();
    assert!(ok.status.success());
    assert!(
        String::from_utf8(ok.stdout)
            .unwrap()
            .starts_with("via-sg:run ")
    );

    let shadow_dir = tempfile::tempdir().unwrap();
    stub(
        shadow_dir.path(),
        "sg",
        "printf 'Usage: sg [-] [group]\\n' >&2\nexit 1",
    );
    let missing = engram_lens()
        .current_dir(shadow_dir.path())
        .env("PATH", shadow_dir.path())
        .args(["ast", "--lang", "rust", "fn $F()"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("ast-grep is not on PATH"));
}
