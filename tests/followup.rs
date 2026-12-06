//! Contracts for batch reads, read-only Git inspection, and owned build processes.

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn engram_lens() -> Command {
    Command::new(env!("CARGO_BIN_EXE_engram-lens"))
}

fn ok(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn read_batches_files_and_returns_union_of_numbered_ranges() {
    let root = tempfile::tempdir().unwrap();
    for name in ["a", "b"] {
        fs::write(root.path().join(name), "one\ntwo\nthree\nfour\nfive\n").unwrap();
    }
    let out = ok(engram_lens()
        .current_dir(root.path())
        .args([
            "read", "--range", "4:5", "--range", "1:2", "--range", "2:2", "a", "b",
        ])
        .output()
        .unwrap());
    assert_eq!(
        out,
        "== a ==\n1: one\n2: two\n4: four\n5: five\n== b ==\n1: one\n2: two\n4: four\n5: five\n"
    );
}

#[test]
fn read_batches_share_the_line_cap_and_label_truncation() {
    let root = tempfile::tempdir().unwrap();
    for name in ["a", "b"] {
        fs::write(root.path().join(name), "one\ntwo\n").unwrap();
    }
    let output = engram_lens()
        .current_dir(root.path())
        .args(["--max-lines", "4", "read", "a", "b"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "== a ==\n1: one\n2: two\n== b ==\n"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("stdout truncated"));
}

#[test]
fn invalid_or_conflicting_read_ranges_fail_without_output() {
    for args in [
        vec!["read", "--range", "4:2", "missing"],
        vec!["read", "--from", "3", "--range", "1:2", "missing"],
    ] {
        let output = engram_lens().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("--range"));
    }
}

fn git(root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd
}

#[test]
fn git_state_reports_staged_files_without_changing_the_index() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    ok(git(path).args(["init", "-q"]).output().unwrap());
    fs::write(path.join("one.txt"), "hello\n").unwrap();
    ok(git(path).args(["add", "--", "one.txt"]).output().unwrap());
    let index = fs::read(path.join(".git/index")).unwrap();
    let status = ok(engram_lens()
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["git-state", "--path"])
        .arg(path)
        .output()
        .unwrap());
    assert!(status.contains("# branch.head"));
    assert!(status.contains("one.txt"));
    let staged = ok(engram_lens()
        .args(["git-state", "--mode", "staged", "--path"])
        .arg(path)
        .output()
        .unwrap());
    assert!(staged.contains("one.txt"));
    assert_eq!(fs::read(path.join(".git/index")).unwrap(), index);
}

#[cfg(target_os = "linux")]
fn fake_cargo(script: &str) -> (tempfile::TempDir, Command) {
    use std::{env, os::unix::fs::PermissionsExt};
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let tool = bin.join("cargo");
    fs::write(&tool, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root.path().join("Cargo.toml"), "[workspace]\n").unwrap();
    let child_path =
        env::join_paths([bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let mut cmd = engram_lens();
    cmd.env("PATH", child_path).current_dir(root.path());
    (root, cmd)
}

#[cfg(target_os = "linux")]
#[test]
fn run_check_keeps_failure_tail_and_the_backend_exit_code() {
    let (_root, mut cmd) = fake_cargo(
        "[ \"$*\" = 'test --locked --offline' ] || exit 87\nprintf 'first\\nsecond\\nlast stdout\\n'\nprintf 'old diagnostic\\nfailed assertion\\n' >&2\nexit 101",
    );
    let output = cmd
        .args(["--max-lines", "1", "run-check", "test"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(101));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "last stdout\n");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("failed assertion"));
    assert!(!stderr.contains("old diagnostic"));
    assert!(stderr.contains("stderr truncated") && stderr.contains("exit 101"));
}

#[cfg(target_os = "linux")]
#[test]
fn run_check_timeout_stops_a_descendant_holding_the_pipes() {
    let (root, mut cmd) = fake_cargo("sleep 30 &\nprintf '%s' \"$!\" > child.pid\nwait");
    let output = cmd
        .args(["--timeout-ms", "1000", "run-check", "build"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(124));
    let pid: u32 = fs::read_to_string(root.path().join("child.pid"))
        .unwrap()
        .parse()
        .unwrap();
    wait_inactive(pid);
}

#[cfg(target_os = "linux")]
#[test]
fn run_check_reaps_the_backend_after_cleaning_leftover_descendants() {
    let (root, mut cmd) =
        fake_cargo("sleep 30 &\nprintf '%s' \"$!\" > child.pid\nprintf 'done\\n'\nexit 0");
    let out = ok(cmd.args(["run-check", "build"]).output().unwrap());
    assert_eq!(out, "done\n");
    let pid = fs::read_to_string(root.path().join("child.pid"))
        .unwrap()
        .parse()
        .unwrap();
    wait_inactive(pid);
}

#[cfg(target_os = "linux")]
#[test]
fn run_check_handles_interrupt_without_leaving_its_process_group() {
    use rustix::process::{Pid, Signal, kill_process, kill_process_group};
    use std::{
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };

    let (root, mut cmd) = fake_cargo(
        "sleep 30 &\nprintf '%s' \"$$\" > cargo.pid\nprintf '%s' \"$!\" > child.pid\nwait",
    );
    let child = cmd
        .args(["--timeout-ms", "5000", "run-check", "build"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let pid_path = root.path().join("child.pid");
    let pid = loop {
        if let Ok(pid) = fs::read_to_string(&pid_path)
            .and_then(|line| line.parse::<u32>().map_err(std::io::Error::other))
        {
            break pid;
        }
        assert!(
            Instant::now() < deadline,
            "fake Cargo did not start its child"
        );
        thread::sleep(Duration::from_millis(10));
    };
    kill_process(Pid::from_child(&child), Signal::INT).unwrap();
    let output = child.wait_with_output().unwrap();
    if output.status.code() != Some(130) {
        // Defensive cleanup for the red test: this group belongs to the sleeping fixture.
        let raw = fs::read_to_string(root.path().join("cargo.pid"))
            .unwrap()
            .parse()
            .unwrap();
        let _ = kill_process_group(Pid::from_raw(raw).unwrap(), Signal::KILL);
    }
    wait_inactive(pid);
    assert_eq!(output.status.code(), Some(130));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cancelled"));
}

#[cfg(target_os = "linux")]
fn wait_inactive(pid: u32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let active = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|line| {
                line.rsplit_once(") ")
                    .map(|(_, rest)| !rest.starts_with('Z'))
            })
            .unwrap_or(false);
        if !active {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "owned descendant {pid} is still active"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
