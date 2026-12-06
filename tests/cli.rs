//! End-to-end contracts for bounded agent-facing output and backend exit codes.

use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn engram_lens() -> Command {
    Command::new(env!("CARGO_BIN_EXE_engram-lens"))
}

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("one.txt"),
        "red needle\nneedle blue\nother\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("script.rs"),
        "fn demo() { println!(\"hello\"); }\n",
    )
    .unwrap();
    dir
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn search_distinguishes_hit_no_hit_and_backend_error() {
    let dir = fixture();
    for (pattern, code) in [("needle", 0), ("absent", 1), ("[", 2)] {
        let output = engram_lens()
            .args(["search", pattern])
            .arg(dir.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "pattern {pattern:?}");
    }
}

#[test]
fn search_supports_stdin_and_a_literal_that_starts_with_dash() {
    let mut child = engram_lens()
        .args(["search", "--stdin", "--fixed", "--", "--hello"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"--hello\nworld\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("--hello"));
    assert!(!stdout(&output).contains("world"));
}

#[test]
fn read_uses_inclusive_numbered_ranges_and_preserves_a_missing_final_newline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("range.txt");
    fs::write(&path, "zero\r\none\r\ntwo").unwrap();
    let output = engram_lens()
        .args(["read", "--from", "2", "--to", "3"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(stdout(&output), "2: one\r\n3: two");
    assert!(output.stderr.is_empty());
}

#[test]
fn read_caps_huge_lines_without_reading_to_a_newline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("long.txt");
    fs::write(&path, vec![b'x'; 2_000_000]).unwrap();
    let output = engram_lens()
        .args(["--max-bytes", "20", "read"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), 20);
    assert!(String::from_utf8_lossy(&output.stderr).contains("stdout truncated"));
}

#[test]
fn capture_marks_only_output_above_the_line_limit() {
    let dir = fixture();
    for limit in [1, 2, 3] {
        let output = engram_lens()
            .args(["--max-lines", &limit.to_string(), "search", "needle"])
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(stdout(&output).lines().count(), limit.min(2));
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).contains("stdout truncated"),
            limit < 2
        );
    }
}

#[test]
fn files_are_not_searched_when_the_directory_does_not_exist() {
    let dir = fixture();
    let output = engram_lens()
        .args(["files", "one"])
        .arg(dir.path().join("missing"))
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn files_returns_matching_paths() {
    let dir = fixture();
    let output = engram_lens()
        .args(["files", "one"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("one.txt"));
    assert!(!stdout(&output).contains("script.rs"));
}

#[test]
fn json_selects_fields_without_printing_the_rest() {
    let dir = fixture();
    let path = dir.path().join("data.json");
    fs::write(&path, r#"{"selected":42,"unused":"not selected"}"#).unwrap();
    let output = engram_lens()
        .args(["json", ".selected"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(stdout(&output), "42\n");
}

#[test]
fn replace_preview_does_not_change_the_source_file() {
    let dir = fixture();
    let path = dir.path().join("one.txt");
    let original = fs::read(&path).unwrap();
    let output = engram_lens()
        .args(["replace-preview", "--fixed", "needle", "replacement"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(stdout(&output).contains("replacement"));
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn structural_diff_keeps_difftastic_difference_exit_code() {
    let dir = fixture();
    let old = dir.path().join("script.rs");
    let new = dir.path().join("new.rs");
    fs::write(&new, "fn demo() { println!(\"different\"); }\n").unwrap();
    let same = engram_lens()
        .arg("diff")
        .arg(&old)
        .arg(&old)
        .output()
        .unwrap();
    assert!(same.status.success());
    let changed = engram_lens()
        .arg("diff")
        .arg(old)
        .arg(new)
        .output()
        .unwrap();
    assert_eq!(changed.status.code(), Some(1));
    assert!(stdout(&changed).contains("different"));
}

#[cfg(unix)]
#[test]
fn timeout_handles_a_backend_writing_on_both_pipes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("rg");
    fs::write(
        &fake,
        "#!/bin/sh\nwhile :; do printf 'abc\\n'; printf 'diagnostic\\n' >&2; done\n",
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let output = engram_lens()
        .env("PATH", dir.path())
        .args(["--timeout-ms", "500", "--max-bytes", "128", "search", "x"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(124));
    assert!(output.stdout.len() <= 128);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("timed out"));
    assert!(err.contains("stderr truncated"));
}
