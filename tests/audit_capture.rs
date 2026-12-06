//! Process-lifecycle regressions through the CLI, using only short-lived fixture children.

#![cfg(unix)]

use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn fixture(script: &str) -> (tempfile::TempDir, Command) {
    let root = tempfile::tempdir().unwrap();
    let stub = root.path().join("rg");
    fs::write(&stub, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(stub, fs::Permissions::from_mode(0o700)).unwrap();
    let path = env::join_paths([root.path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-lens"));
    cmd.env("PATH", path).current_dir(root.path());
    (root, cmd)
}

#[test]
fn returns_after_exit_while_a_descendant_holds_the_pipe() {
    let (_root, mut cmd) = fixture("printf 'hello\\n'; sleep 10 & exit 7");
    let started = Instant::now();
    let output = cmd.args(["search", "needle"]).output().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "capture outlived the direct child"
    );
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(output.stdout, b"hello\n");
}

#[test]
fn returns_after_timeout_while_a_descendant_holds_the_pipe() {
    let (_root, mut cmd) = fixture("printf 'begin\\n'; sleep 10 & wait");
    let started = Instant::now();
    let output = cmd
        .args(["--timeout-ms", "500", "search", "needle"])
        .output()
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "capture outlived its deadline"
    );
    assert_eq!(output.status.code(), Some(124));
    assert_eq!(output.stdout, b"begin\n");
}

#[cfg(target_os = "linux")]
#[test]
fn interrupt_stops_an_ordinary_backend() {
    use rustix::process::{Pid, Signal, kill_process};
    use std::{process::Stdio, thread};

    let (root, mut cmd) = fixture("printf 'ready' > ready; sleep 6 & wait");
    let child = cmd
        .args(["search", "needle"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !root.path().join("ready").is_file() {
        assert!(Instant::now() < deadline, "backend did not start");
        thread::sleep(Duration::from_millis(10));
    }
    kill_process(Pid::from_child(&child), Signal::INT).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(130));
    assert!(String::from_utf8_lossy(&output.stderr).contains("rg cancelled"));
}
