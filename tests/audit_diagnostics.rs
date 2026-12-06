//! Isolated CLI checks for status, hostname validation, and pinned PDF input.

#![cfg(unix)]

use std::{
    fs,
    os::{
        fd::OwnedFd,
        unix::{fs::PermissionsExt, net::UnixStream},
    },
    path::Path,
    process::{Command, Stdio},
};

fn engram_lens(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-lens"));
    cmd.current_dir(dir).env("PATH", dir).stdin(Stdio::null());
    cmd
}

fn stub(dir: &Path, binary: &str, body: &str) {
    let path = dir.join(binary);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn closed_stderr_preserves_backend_status() {
    let fixture = tempfile::tempdir().unwrap();
    stub(
        fixture.path(),
        "rg",
        "printf 'first\\nsecond\\n' >&2\nexit 17",
    );
    let (reader, writer) = UnixStream::pair().unwrap();
    drop(reader);
    let status = engram_lens(fixture.path())
        .args(["--max-lines", "1", "search", "needle"])
        .stdout(Stdio::null())
        .stderr(Stdio::from(OwnedFd::from(writer)))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(17));
}

#[test]
fn missing_getent_exits_127_but_missing_pdf_does_not() {
    let fixture = tempfile::tempdir().unwrap();
    let output = engram_lens(fixture.path())
        .args(["http-probe", "https://fixture.test/"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&output.stderr).contains("getent is not on PATH"));
    let missing_pdf = engram_lens(fixture.path())
        .args(["pdf-info", "missing.pdf"])
        .output()
        .unwrap();
    assert_eq!(missing_pdf.status.code(), Some(2));
}

#[test]
fn a_non_ldh_hostname_never_reaches_getent() {
    let fixture = tempfile::tempdir().unwrap();
    stub(
        fixture.path(),
        "getent",
        "printf 'called' > resolver-marker\nprintf '127.0.0.1 STREAM fixture\\n'",
    );
    let output = engram_lens(fixture.path())
        .args(["http-probe", "https://fixture_name.test/"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        !fixture.path().join("resolver-marker").exists(),
        "invalid input reached the resolver"
    );
}

#[test]
fn pdfinfo_receives_the_open_descriptor_not_the_source_path() {
    let fixture = tempfile::tempdir().unwrap();
    fs::write(fixture.path().join("document.pdf"), "fixture bytes\n").unwrap();
    stub(
        fixture.path(),
        "pdfinfo",
        "[ \"$#\" = 1 ] && [ \"$1\" = '-' ] || exit 87\nIFS= read -r line\nprintf '%s\\n' \"$line\"",
    );
    let output = engram_lens(fixture.path())
        .args(["pdf-info", "document.pdf"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"fixture bytes\n");
}
