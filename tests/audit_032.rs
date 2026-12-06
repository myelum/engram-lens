//! Regression and coverage tests for engram-lens v0.3.2 audit fixes and previously untested subcommands.

#![cfg(unix)]

use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn engram_lens() -> Command {
    Command::new(env!("CARGO_BIN_EXE_engram-lens"))
}

fn stub(dir: &Path, binary: &str, body: &str) {
    let path = dir.join(binary);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn path_with_sys(dir: &Path) -> std::ffi::OsString {
    env::join_paths([dir, Path::new("/usr/bin"), Path::new("/bin")]).unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn inherited_sigchld_ignore_preserves_backend_exit_status() {
    let dir = tempfile::tempdir().unwrap();
    stub(dir.path(), "rg", "printf 'matched\\n'\nexit 17");
    let output = Command::new("python3")
        .args([
            "-c",
            "import os, signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); os.execv(sys.argv[1], sys.argv[1:])",
            env!("CARGO_BIN_EXE_engram-lens"),
            "search",
            "needle",
        ])
        .env("PATH", path_with_sys(dir.path()))
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(17),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"matched\n");
}

#[test]
fn real_closed_fd2_and_unwritable_stderr_preserve_backend_exit_status() {
    let dir = tempfile::tempdir().unwrap();
    stub(dir.path(), "rg", "printf 'line1\\nline2\\n' >&2\nexit 17");
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            r#""$1" --max-lines 1 search needle 2>&-"#,
            "_",
            env!("CARGO_BIN_EXE_engram-lens"),
        ])
        .env("PATH", path_with_sys(dir.path()))
        .current_dir(dir.path())
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(17));

    // Also verify a non-BrokenPipe stderr write error (ENOSPC via /dev/full) preserves exit 17.
    if let Ok(dev_full) = fs::OpenOptions::new().write(true).open("/dev/full") {
        let status = engram_lens()
            .env("PATH", path_with_sys(dir.path()))
            .current_dir(dir.path())
            .args(["--max-lines", "1", "search", "needle"])
            .stdout(Stdio::null())
            .stderr(Stdio::from(dev_full))
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(17));
    }
}

#[test]
fn stderr_diagnostics_are_framed_after_unterminated_backend_stderr() {
    let dir = tempfile::tempdir().unwrap();
    stub(dir.path(), "rg", "printf 'partial-err' >&2\nexit 1");

    // Truncated backend stderr without trailing newline gets a separating newline before `engram-lens:`.
    let clipped = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .current_dir(dir.path())
        .args(["--max-bytes", "7", "search", "needle"])
        .output()
        .unwrap();
    assert_eq!(clipped.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&clipped.stderr),
        "partial\nengram-lens: stderr truncated; kept 7 bytes\n"
    );

    // Unclipped backend stderr without trailing newline is NOT mutated when no notice follows.
    let clean = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .current_dir(dir.path())
        .args(["search", "needle"])
        .output()
        .unwrap();
    assert_eq!(clean.status.code(), Some(1));
    assert_eq!(clean.stderr, b"partial-err");

    // Timeout error emitted by main() after unterminated backend stderr is also framed.
    stub(dir.path(), "rg", "printf 'hanging' >&2\nsleep 5");
    let timed_out = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .current_dir(dir.path())
        .args(["--timeout-ms", "150", "search", "needle"])
        .output()
        .unwrap();
    assert_eq!(timed_out.status.code(), Some(124));
    let err = String::from_utf8_lossy(&timed_out.stderr);
    assert!(err.starts_with("hanging\nengram-lens: "), "got: {err:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn late_child_completion_after_expired_deadline_exits_124() {
    use rustix::process::{Pid, Signal, kill_process};

    let dir = tempfile::tempdir().unwrap();
    stub(
        dir.path(),
        "rg",
        "printf 'started' > started\nwhile [ ! -f go ]; do sleep 0.01; done\nprintf 'late\\n'\nexit 0",
    );
    let child = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .current_dir(dir.path())
        .args(["--timeout-ms", "150", "search", "needle"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !dir.path().join("started").is_file() {
        assert!(Instant::now() < deadline, "stub rg did not start");
        thread::sleep(Duration::from_millis(5));
    }
    let pid = Pid::from_child(&child);
    // Pause supervisor past its 150ms deadline while letting the child finish cleanly.
    kill_process(pid, Signal::STOP).unwrap();
    thread::sleep(Duration::from_millis(200));
    fs::write(dir.path().join("go"), b"1").unwrap();
    thread::sleep(Duration::from_millis(60));
    kill_process(pid, Signal::CONT).unwrap();

    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(124),
        "expected deadline 124, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn interactive_controlling_tty_stdin_is_rejected_without_sigttin() {
    for sub_args in [
        r#"["--timeout-ms", "3000", "search", "--stdin", "--fixed", "needle"]"#,
        r#"["--timeout-ms", "3000", "json", "."]"#,
    ] {
        let script = format!(
            r#"
import fcntl, os, pty, subprocess, sys, termios
master, slave = pty.openpty()
def set_ctty():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
proc = subprocess.Popen(
    [sys.argv[1]] + {sub_args},
    stdin=slave,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    preexec_fn=set_ctty,
)
os.close(slave)
out, err = proc.communicate(timeout=3)
os.close(master)
sys.stdout.buffer.write(out)
sys.stderr.buffer.write(err)
sys.exit(proc.returncode)
"#
        );
        let output = Command::new("python3")
            .args(["-c", &script, env!("CARGO_BIN_EXE_engram-lens")])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "sub_args={sub_args}, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("interactive terminal stdin is not supported"),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn timeout_reaps_direct_child_that_left_its_process_group() {
    let dir = tempfile::tempdir().unwrap();
    stub(
        dir.path(),
        "rg",
        r#"exec python3 -c 'import os, time; os.setpgid(0, os.getpgid(os.getppid())); open("moved", "w").close(); time.sleep(30)'"#,
    );
    let started = Instant::now();
    let output = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .current_dir(dir.path())
        .args(["--timeout-ms", "250", "search", "needle"])
        .output()
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "timeout hung waiting for child that changed PGID ({:?})",
        started.elapsed()
    );
    assert_eq!(output.status.code(), Some(124));
    assert!(dir.path().join("moved").is_file());
}

#[cfg(target_os = "linux")]
#[test]
fn sigterm_terminates_engram_lens_while_blocked_emitting_stdout() {
    use rustix::process::{Pid, Signal, kill_process};
    use std::os::unix::process::ExitStatusExt;

    let dir = tempfile::tempdir().unwrap();
    stub(
        dir.path(),
        "rg",
        r#"python3 -c 'import sys; sys.stdout.write("x" * 200000); sys.stdout.flush()' && printf 'done' > rg-done"#,
    );
    let mut child = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .current_dir(dir.path())
        .args([
            "--max-bytes",
            "200000",
            "--max-lines",
            "10000",
            "search",
            "needle",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !dir.path().join("rg-done").is_file() {
        assert!(Instant::now() < deadline, "stub rg did not finish");
        thread::sleep(Duration::from_millis(5));
    }
    // Give engram-lens time to reap rg and block in emit_stdout() on the undrained 64 KiB pipe.
    thread::sleep(Duration::from_millis(60));
    kill_process(Pid::from_child(&child), Signal::TERM).unwrap();
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= wait_deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("engram-lens ignored SIGTERM while blocked emitting stdout");
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "expected termination by SIGTERM, got {status:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn sigint_during_http_curl_version_check_exits_130() {
    use rustix::process::{Pid, Signal, kill_process};

    let dir = tempfile::tempdir().unwrap();
    stub(dir.path(), "curl", "printf 'ready' > ready\nsleep 5");
    let child = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .current_dir(dir.path())
        .args(["http-probe", "--loopback", "http://127.0.0.1:1/"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !dir.path().join("ready").is_file() {
        assert!(Instant::now() < deadline, "stub curl did not start");
        thread::sleep(Duration::from_millis(10));
    }
    kill_process(Pid::from_child(&child), Signal::INT).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(130));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("curl cancelled"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn http_probe_timeout_consistently_exits_124_not_28() {
    for _ in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hang", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                thread::sleep(Duration::from_millis(600));
            }
        });
        let output = engram_lens()
            .args(["--timeout-ms", "200", "http-probe", "--loopback", &url])
            .output()
            .unwrap();
        let _ = server.join();
        assert_eq!(
            output.status.code(),
            Some(124),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("http_status=none"), "stderr: {stderr}");
        assert!(stderr.contains("timed out"), "stderr: {stderr}");
    }
}

#[test]
fn http_probe_handles_relative_tmpdir_starting_with_append_redirect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/ok", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&mut client);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() > 0 {
            if line == "\r\n" {
                break;
            }
            line.clear();
        }
        client
            .write_all(
                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\nclean-body",
            )
            .unwrap();
    });
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join(">>dir")).unwrap();
    let output = engram_lens()
        .current_dir(root.path())
        .env("TMPDIR", ">>dir")
        .args(["http-probe", "--loopback", &url])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"clean-body");
    assert!(String::from_utf8_lossy(&output.stderr).contains("http_status=200"));
    assert!(!root.path().join("dir").exists());
}

#[test]
fn http_probe_rejects_curl_8_3_and_dev_versions_before_connecting() {
    let dir = tempfile::tempdir().unwrap();
    stub(
        dir.path(),
        "curl",
        "if [ \"$1\" = '--version' ]; then printf 'curl 8.3.0 (fixture)\\n'; exit 0; fi\nexit 99",
    );
    let output = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .args(["http-probe", "--loopback", "http://127.0.0.1:1/test"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("curl 8.4 or newer is required (found 8.3.0)"),
        "stderr: {stderr}"
    );

    stub(
        dir.path(),
        "curl",
        "if [ \"$1\" = '--version' ]; then printf 'curl 8.4.0-DEV (fixture)\\n'; exit 0; fi\nexit 99",
    );
    let dev = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .args(["http-probe", "--loopback", "http://127.0.0.1:1/test"])
        .output()
        .unwrap();
    assert_eq!(dev.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&dev.stderr).contains("could not verify curl 8.4 or newer"));
}

#[test]
fn http_probe_rejects_long_tmpdir_and_reserved_3ffe_ipv6() {
    // >= 512-byte canonical TMPDIR must be rejected cleanly before curl without leaking to stdout.
    let root = tempfile::tempdir().unwrap();
    let mut long = root.path().to_path_buf();
    while long.to_string_lossy().len() < 520 {
        long.push("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    }
    fs::create_dir_all(&long).unwrap();
    let output = engram_lens()
        .env("TMPDIR", &long)
        .args(["http-probe", "--loopback", "http://127.0.0.1:1/test"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("temporary path is unsupported by curl write-out")
    );

    // 3ffe::1 is IANA-reserved and must be rejected before checking for curl on PATH.
    let empty = tempfile::tempdir().unwrap();
    let reserved = engram_lens()
        .env("PATH", empty.path())
        .args(["http-probe", "https://[3ffe::1]/"])
        .output()
        .unwrap();
    assert_eq!(reserved.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&reserved.stderr).contains("not a public IP address"));
}

#[cfg(target_os = "linux")]
#[test]
fn http_probe_preserves_pre_deadline_curl_exit_28_across_post_exit_drain() {
    let dir = tempfile::tempdir().unwrap();
    // Spawn a setsid helper holding stdout open so post-exit drain runs for 50ms past the deadline,
    // while curl itself exits 28 BEFORE the deadline. engram-lens must preserve exit 28, not flip to 124.
    stub(
        dir.path(),
        "curl",
        r#"if [ "$1" = '--version' ]; then printf 'curl 8.4.0 (fixture)\n'; exit 0; fi
setsid sleep 0.2 </dev/null &
sleep 0.16
exit 28"#,
    );
    let output = engram_lens()
        .env("PATH", path_with_sys(dir.path()))
        .args([
            "--timeout-ms",
            "200",
            "http-probe",
            "--loopback",
            "http://127.0.0.1:1/test",
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(28),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn read_handles_many_paths_under_low_rlimit_nofile() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sample.txt");
    fs::write(&file, "alpha\nbeta\n").unwrap();
    let output = Command::new("python3")
        .args([
            "-c",
            r#"
import os, resource, sys
resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
os.execv(sys.argv[1], [sys.argv[1], "--max-lines", "5", "read"] + [sys.argv[2]] * 30)
"#,
            env!("CARGO_BIN_EXE_engram-lens"),
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1: alpha"));
}

#[test]
fn read_validates_trailing_paths_and_avoids_synthetic_newline_on_truncation() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a"), "hi").unwrap();
    fs::write(dir.path().join("b"), "there\n").unwrap();

    // Missing trailing path must fail with exit 2 and name the path even under --max-lines 1.
    let missing = engram_lens()
        .current_dir(dir.path())
        .args(["--max-lines", "1", "read", "a", "no-such-file.txt"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("no-such-file.txt"));

    // Directory input must fail with exit 2 and name the path.
    let sub = dir.path().join("subdir");
    fs::create_dir(&sub).unwrap();
    let dir_read = engram_lens()
        .current_dir(dir.path())
        .args(["read", "subdir"])
        .output()
        .unwrap();
    assert_eq!(dir_read.status.code(), Some(2));
    let err = String::from_utf8_lossy(&dir_read.stderr);
    assert!(
        err.contains("subdir") && err.contains("regular file"),
        "{err}"
    );

    // Unterminated file `a` must not get a synthetic `\n` when `b` cannot start within --max-lines 2.
    let capped = engram_lens()
        .current_dir(dir.path())
        .args(["--max-lines", "2", "read", "a", "b"])
        .output()
        .unwrap();
    assert!(capped.status.success());
    assert_eq!(String::from_utf8_lossy(&capped.stdout), "== a ==\n1: hi");
    assert!(String::from_utf8_lossy(&capped.stderr).contains("stdout truncated"));
}

#[test]
fn previously_untested_subcommands_and_modes_work() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("lib.rs"), "fn alpha() {}\nfn BETA() {}\n").unwrap();

    // tree, disk, loc, ast
    let tree = engram_lens()
        .args(["tree"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(tree.status.success(), "{:?}", tree.stderr);
    assert!(String::from_utf8_lossy(&tree.stdout).contains("lib.rs"));

    let disk = engram_lens()
        .args(["disk"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(disk.status.success(), "{:?}", disk.stderr);
    assert!(!disk.stdout.is_empty());

    let loc = engram_lens()
        .args(["loc"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(loc.status.success(), "{:?}", loc.stderr);
    assert!(String::from_utf8_lossy(&loc.stdout).contains("Rust"));

    let ast = engram_lens()
        .args(["ast", "--lang", "rust", "fn $NAME() {}"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(ast.status.success(), "{:?}", ast.stderr);
    assert!(String::from_utf8_lossy(&ast.stdout).contains("alpha"));

    // search modes: files, count, exists, --ignore-case, --glob
    for (args, expected) in [
        (vec!["search", "--mode", "files", "alpha"], "lib.rs"),
        (
            vec!["search", "--mode", "count", "--ignore-case", "beta"],
            ":1",
        ),
    ] {
        let out = engram_lens().args(args).arg(dir.path()).output().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains(expected));
    }
    let exists = engram_lens()
        .args(["search", "--mode", "exists", "--glob", "*.rs", "alpha"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(exists.status.success());
    assert!(exists.stdout.is_empty());

    // json --raw --exit-status via stdin
    let mut jchild = engram_lens()
        .args(["json", "--raw", "--exit-status", ".msg"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    jchild
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"msg":"hi"}"#)
        .unwrap();
    let jout = jchild.wait_with_output().unwrap();
    assert!(jout.status.success());
    assert_eq!(jout.stdout, b"hi\n");

    // git-state --mode diff & --mode worktrees
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(dir.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "admin")
            .env("GIT_AUTHOR_EMAIL", "admin@example.test")
            .env("GIT_COMMITTER_NAME", "admin")
            .env("GIT_COMMITTER_EMAIL", "admin@example.test")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(git(&["init", "-q"]).status.success());
    assert!(git(&["add", "lib.rs"]).status.success());
    assert!(git(&["commit", "-q", "-m", "init"]).status.success());
    fs::write(dir.path().join("lib.rs"), "fn alpha() {}\nfn gamma() {}\n").unwrap();
    let diff = engram_lens()
        .args(["git-state", "--mode", "diff", "--path"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(diff.status.success());
    assert!(String::from_utf8_lossy(&diff.stdout).contains("lib.rs"));
    let wt = engram_lens()
        .args(["git-state", "--mode", "worktrees", "--path"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(wt.status.success());
    assert!(String::from_utf8_lossy(&wt.stdout).contains("worktree "));

    // missing backend returns 127
    let empty = tempfile::tempdir().unwrap();
    let missing_rg = engram_lens()
        .env("PATH", empty.path())
        .args(["search", "alpha"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(missing_rg.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&missing_rg.stderr).contains("rg is not on PATH"));
}

#[cfg(target_os = "linux")]
#[test]
fn run_check_supports_check_and_clippy_and_rejects_missing_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let no_manifest = engram_lens()
        .args(["run-check", "check", "--path"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(no_manifest.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&no_manifest.stderr).contains("Cargo.toml"));

    let bin = dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    stub(&bin, "cargo", "printf '%s\\n' \"$*\"");
    fs::write(dir.path().join("Cargo.toml"), "[workspace]\n").unwrap();
    for recipe in ["check", "clippy"] {
        let out = engram_lens()
            .env("PATH", path_with_sys(&bin))
            .args(["run-check", recipe, "--path"])
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{recipe} --locked --offline\n")
        );
    }
}
