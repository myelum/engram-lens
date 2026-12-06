//! End-to-end contracts for PDF and allowlisted, bounded HTTP inspection.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

fn engram_lens() -> Command {
    Command::new(env!("CARGO_BIN_EXE_engram-lens"))
}

fn success(output: Output) -> (String, String) {
    let diagnostics = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{diagnostics}");
    (String::from_utf8(output.stdout).unwrap(), diagnostics)
}

fn sample_pdf(path: &Path) {
    write_pdf(
        path,
        &["FIRST PAGE", "SECOND PAGE", "THIRD PAGE", "FOURTH PAGE"],
    );
}

fn write_pdf(path: &Path, titles: &[&str]) {
    let count = titles.len();
    let kids: Vec<String> = (0..count).map(|i| format!("{} 0 R", i + 3)).collect();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {count} >>",
            kids.join(" ")
        ),
    ];
    for i in 0..count {
        objects.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {} 0 R >> >> /Contents {} 0 R >>", count + 3, count + 4 + i));
    }
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_owned());
    for title in titles {
        let body = if title.is_empty() {
            String::new()
        } else {
            format!("BT /F1 14 Tf 50 700 Td ({title}) Tj ET")
        };
        objects.push(format!(
            "<< /Length {} >>\nstream\n{body}\nendstream",
            body.len()
        ));
    }
    let mut output = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(output.len());
        writeln!(output, "{} 0 obj\n{obj}\nendobj", i + 1).unwrap();
    }
    let xref = output.len();
    writeln!(output, "xref\n0 {}\n0000000000 65535 f ", objects.len() + 1).unwrap();
    for offset in offsets {
        writeln!(output, "{offset:010} 00000 n ").unwrap();
    }
    writeln!(
        output,
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF",
        objects.len() + 1
    )
    .unwrap();
    fs::write(path, output).unwrap();
}

#[test]
fn pdf_text_labels_blank_middle_and_final_pages_within_byte_caps() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("blanks.pdf");
    write_pdf(&path, &["FIRST PAGE", "", "THIRD PAGE", ""]);
    let pages = ["--from", "1", "--to", "4"];
    let (text, _) = success(
        engram_lens()
            .args(["pdf-text"])
            .args(pages)
            .arg(&path)
            .output()
            .unwrap(),
    );
    let labels: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("== page "))
        .collect();
    assert_eq!(
        labels,
        [
            "== page 1 ==",
            "== page 2 ==",
            "== page 3 ==",
            "== page 4 =="
        ]
    );
    assert!(text.contains("FIRST PAGE") && text.contains("THIRD PAGE"));
    let exact = text.len().to_string();
    let (uncut, _) = success(
        engram_lens()
            .args(["--max-bytes", &exact, "pdf-text"])
            .args(pages)
            .arg(&path)
            .output()
            .unwrap(),
    );
    assert_eq!(uncut, text);
    let over = (text.len() - 1).to_string();
    let (cut, err) = success(
        engram_lens()
            .args(["--max-bytes", &over, "pdf-text"])
            .args(pages)
            .arg(&path)
            .output()
            .unwrap(),
    );
    assert!(cut.len() < text.len() && text.starts_with(&cut));
    assert!(err.contains("truncated"));
}

#[test]
fn pdf_info_reads_the_page_count_from_a_local_file_named_like_a_flag() {
    let fixture = tempfile::tempdir().unwrap();
    sample_pdf(&fixture.path().join("-sample.pdf"));
    let (text, _) = success(
        engram_lens()
            .current_dir(fixture.path())
            .args(["pdf-info", "--", "-sample.pdf"])
            .output()
            .unwrap(),
    );
    assert!(text.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, value)| key == "Pages" && value.trim() == "4")
    }));
}

#[test]
fn pdf_text_returns_requested_pages_with_numbered_labels() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("sample.pdf");
    sample_pdf(&path);
    let (text, _) = success(
        engram_lens()
            .args(["pdf-text", "--from", "2", "--to", "2"])
            .arg(&path)
            .output()
            .unwrap(),
    );
    assert!(text.starts_with("== page 2 ==\n") && text.contains("SECOND PAGE"));
    assert!(!text.contains("FIRST PAGE") && !text.contains("== page 3 =="));
    let (default, _) = success(engram_lens().arg("pdf-text").arg(path).output().unwrap());
    assert!(default.contains("== page 3 ==") && !default.contains("FOURTH PAGE"));
}

#[test]
fn pdf_text_counts_page_labels_against_the_line_limit() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("sample.pdf");
    sample_pdf(&path);
    let (text, err) = success(
        engram_lens()
            .args(["--max-lines", "1", "pdf-text"])
            .arg(path)
            .output()
            .unwrap(),
    );
    assert_eq!(text, "== page 1 ==\n");
    assert!(err.contains("stdout truncated"));
}

#[test]
fn http_probe_rejects_nonpublic_or_unencrypted_targets_by_default() {
    for url in [
        "https://127.0.0.1:1/",
        "https://[::1]:1/",
        "https://[::ffff:127.0.0.1]/",
        "https://192.168.10.1/",
        "https://169.254.169.254/",
        "https://2130706433/",
        "http://example.test/",
        "https://user:pass@example.test/",
    ] {
        let result = engram_lens().args(["http-probe", url]).output().unwrap();
        assert_eq!(result.status.code(), Some(2), "{url}");
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            error.starts_with("engram-lens: ") && !error.contains("user:pass"),
            "{error}"
        );
    }
}

#[cfg(unix)]
#[test]
fn http_probe_rejects_localhost_native_dns_before_invoking_curl() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let curl = root.path().join("curl");
    fs::write(&curl, "#!/bin/sh\nprintf 'called' > curl-marker\nexit 0\n").unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();

    let result = engram_lens()
        .current_dir(root.path())
        .env("PATH", root.path())
        .args(["http-probe", "https://localhost/"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("not a public IP address"));
    assert!(
        !root.path().join("curl-marker").exists(),
        "localhost must be rejected before invoking curl"
    );
}

fn local_response(response: &'static str) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/fixture", listener.local_addr().unwrap());
    let task = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut client, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "expected a local request");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("fixture listener: {e}"),
            }
        };
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(&mut client);
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        client.write_all(response.as_bytes()).unwrap();
        request
    });
    (url, task)
}

#[test]
fn http_probe_keeps_404_distinct_from_transport_failure_and_omits_headers() {
    let (url, server) = local_response(
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 7\r\nSet-Cookie: synthetic-proof\r\n\r\nmissing",
    );
    let (body, err) = success(
        engram_lens()
            .args(["http-probe", "--loopback", &url])
            .output()
            .unwrap(),
    );
    assert!(server.join().unwrap().starts_with("GET /fixture"));
    assert_eq!(body, "missing");
    assert!(err.contains("http_status=404") && !err.contains("synthetic-proof"));
}

#[test]
fn http_probe_head_does_not_follow_redirects_or_print_response_headers() {
    let (url, server) = local_response(
        "HTTP/1.1 302 Found\r\nConnection: close\r\nContent-Length: 0\r\nLocation: http://127.0.0.1:1/not-followed\r\n\r\n",
    );
    let (body, err) = success(
        engram_lens()
            .args(["http-probe", "--loopback", "--head", &url])
            .output()
            .unwrap(),
    );
    assert!(server.join().unwrap().starts_with("HEAD /fixture"));
    assert!(body.is_empty() && err.contains("http_status=302"));
}

#[test]
fn http_probe_rejects_an_oversize_response_but_still_reports_status() {
    let (url, server) =
        local_response("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10000000\r\n\r\n");
    let output = engram_lens()
        .args(["http-probe", "--loopback", &url])
        .output()
        .unwrap();
    assert!(server.join().unwrap().starts_with("GET /fixture"));
    assert_eq!(output.status.code(), Some(63));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("http_status=200"));
}

#[test]
fn http_probe_blocks_egress_when_decide_offline_env_is_set() {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let marker = {
        use std::os::unix::fs::PermissionsExt;
        let curl = root.path().join("curl");
        fs::write(&curl, "#!/bin/sh\nprintf 'called' > curl-marker\nexit 0\n").unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
        root.path().join("curl-marker")
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let loopback_url = format!("http://{}/blocked", listener.local_addr().unwrap());

    for (var, val) in [
        ("DECIDE_OFFLINE", "1"),
        ("DECIDE_OFFLINE", "true"),
        ("DECIDE_OFFLINE", "YES"),
        ("DECIDE_OFFLINE", " on "),
        ("ENGRAM_RERANK_OFFLINE", "1"),
    ] {
        let mut loopback_cmd = engram_lens();
        loopback_cmd
            .current_dir(root.path())
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .env(var, val)
            .args(["http-probe", "--loopback", &loopback_url]);
        #[cfg(unix)]
        loopback_cmd.env("PATH", root.path());
        let output = loopback_cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{var}={val}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with("engram-lens: ") && stderr.contains(var),
            "{var}={val}: {stderr}"
        );

        let mut domain_cmd = engram_lens();
        domain_cmd
            .current_dir(root.path())
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .env(var, val)
            .args(["http-probe", "https://example.invalid/"]);
        #[cfg(unix)]
        domain_cmd.env("PATH", root.path());
        let domain_out = domain_cmd.output().unwrap();
        assert_eq!(domain_out.status.code(), Some(2), "domain {var}={val}");
        assert!(domain_out.stdout.is_empty());
        let domain_err = String::from_utf8_lossy(&domain_out.stderr);
        assert!(
            domain_err.contains("offline mode") && domain_err.contains(var),
            "domain {var}={val} must fail before DNS: {domain_err}"
        );
    }

    assert!(matches!(
        listener.accept(),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
    ));
    #[cfg(unix)]
    assert!(
        !marker.exists(),
        "curl must not be invoked when offline env is active"
    );

    // Falsy values must not trigger offline mode.
    for falsy in ["0", "false", ""] {
        let (ok_url, server) =
            local_response("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
        let (body, _) = success(
            engram_lens()
                .current_dir(root.path())
                .env_remove("ENGRAM_RERANK_OFFLINE")
                .env("DECIDE_OFFLINE", falsy)
                .args(["http-probe", "--loopback", &ok_url])
                .output()
                .unwrap(),
        );
        assert!(server.join().unwrap().starts_with("GET /fixture"));
        assert_eq!(body, "ok");
    }
}

#[test]
fn http_probe_blocks_egress_on_no_egress_sentinel_in_cwd_and_ancestors() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("protected-repo");
    let nested = repo.join("crates/sub");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join(".engram")).unwrap();
    fs::write(repo.join(".engram/no-egress"), "").unwrap();
    fs::create_dir_all(&nested).unwrap();

    #[cfg(unix)]
    let (fake_bin, marker) = {
        use std::os::unix::fs::PermissionsExt;
        let bin_dir = root.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let marker = root.path().join("curl-marker");
        let curl = bin_dir.join("curl");
        fs::write(
            &curl,
            format!(
                "#!/bin/sh\nprintf 'called' > '{}'\nexit 0\n",
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
        (bin_dir, marker)
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let loopback_url = format!("http://{}/blocked", listener.local_addr().unwrap());

    for dir in [&repo, &nested] {
        for args in [
            vec!["http-probe", "--loopback", loopback_url.as_str()],
            vec!["http-probe", "https://example.invalid/"],
        ] {
            let mut cmd = engram_lens();
            cmd.current_dir(dir)
                .env_remove("DECIDE_OFFLINE")
                .env_remove("ENGRAM_RERANK_OFFLINE")
                .args(&args);
            #[cfg(unix)]
            cmd.env("PATH", &fake_bin);
            let output = cmd.output().unwrap();
            assert_eq!(output.status.code(), Some(2), "{dir:?} {args:?}");
            assert!(output.stdout.is_empty());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.starts_with("engram-lens: ") && stderr.contains("no-egress"),
                "{dir:?} {args:?}: {stderr}"
            );
        }
    }

    assert!(matches!(
        listener.accept(),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
    ));
    #[cfg(unix)]
    assert!(
        !marker.exists(),
        "curl must not be invoked when .engram/no-egress is active"
    );

    // An independent nested git repo stops at its own .git root (parity with engram-reflex).
    let child_repo = repo.join("independent-repo");
    let child_sub = child_repo.join("src");
    fs::create_dir_all(child_repo.join(".git")).unwrap();
    fs::create_dir_all(&child_sub).unwrap();
    let (ok_url, server) =
        local_response("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
    let (body, _) = success(
        engram_lens()
            .current_dir(&child_sub)
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .args(["http-probe", "--loopback", &ok_url])
            .output()
            .unwrap(),
    );
    assert!(server.join().unwrap().starts_with("GET /fixture"));
    assert_eq!(body, "ok");
}

#[cfg(unix)]
#[test]
fn http_probe_fails_closed_on_unreadable_engram_symlink_pwd_and_non_utf8_env() {
    use std::ffi::OsString;
    use std::os::unix::{
        ffi::OsStringExt,
        fs::{PermissionsExt, symlink},
    };

    let root = tempfile::tempdir().unwrap();
    let bin_dir = root.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let marker = root.path().join("curl-marker");
    let curl = bin_dir.join("curl");
    fs::write(
        &curl,
        format!(
            "#!/bin/sh\nprintf 'called' > '{}'\nexit 0\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. Unreadable `.engram` directory (mode 000) fails closed on non-root.
    let locked_repo = root.path().join("locked");
    let locked_engram = locked_repo.join(".engram");
    fs::create_dir_all(&locked_engram).unwrap();
    fs::set_permissions(&locked_engram, fs::Permissions::from_mode(0o000)).unwrap();
    let locked_out = engram_lens()
        .current_dir(&locked_repo)
        .env("PATH", &bin_dir)
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .args(["http-probe", "https://example.invalid/"])
        .output()
        .unwrap();
    fs::set_permissions(&locked_engram, fs::Permissions::from_mode(0o755)).unwrap();
    if std::env::var("USER").as_deref() != Ok("root") {
        assert_eq!(locked_out.status.code(), Some(2));
        assert!(locked_out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&locked_out.stderr);
        assert!(
            stderr.contains("fail-closed") && stderr.contains("zero-egress boundary"),
            "{stderr}"
        );
    }

    // 2. Active PWD through a symlink inside a protected repo pointing outward blocks egress.
    let protected = root.path().join("protected");
    let open = root.path().join("open");
    fs::create_dir_all(protected.join(".git")).unwrap();
    fs::create_dir_all(protected.join(".engram")).unwrap();
    fs::write(protected.join(".engram/no-egress"), "").unwrap();
    fs::create_dir_all(open.join(".git")).unwrap();
    let link_out = protected.join("link-open");
    symlink(&open, &link_out).unwrap();
    let pwd_out = engram_lens()
        .current_dir(&open)
        .env("PWD", &link_out)
        .env("PATH", &bin_dir)
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .args(["http-probe", "https://example.invalid/"])
        .output()
        .unwrap();
    assert_eq!(pwd_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&pwd_out.stderr).contains("no-egress"));

    // 3. Non-UTF-8 DECIDE_OFFLINE env value fails closed.
    let bad_env_out = engram_lens()
        .current_dir(&open)
        .env("PATH", &bin_dir)
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .env("DECIDE_OFFLINE", OsString::from_vec(vec![0xff]))
        .args(["http-probe", "https://example.invalid/"])
        .output()
        .unwrap();
    assert_eq!(bad_env_out.status.code(), Some(2));
    let bad_err = String::from_utf8_lossy(&bad_env_out.stderr);
    assert!(bad_err.contains("fail-closed") && bad_err.contains("DECIDE_OFFLINE"));

    // 4. Indeterminate PWD (nonexistent or relative) fails closed BEFORE URL parsing, DNS, or curl.
    for bad_pwd in ["/nonexistent/indeterminate-path", "relative/pwd"] {
        let indet_out = engram_lens()
            .current_dir(&open)
            .env("PWD", bad_pwd)
            .env("PATH", &bin_dir)
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .args(["http-probe", "not-a-valid-url"])
            .output()
            .unwrap();
        assert_eq!(indet_out.status.code(), Some(2), "bad_pwd={bad_pwd}");
        assert!(indet_out.stdout.is_empty());
        let indet_err = String::from_utf8_lossy(&indet_out.stderr);
        assert!(
            indet_err.contains("fail-closed")
                && indet_err.contains("PWD")
                && !indet_err.contains("invalid absolute URL"),
            "bad_pwd={bad_pwd} must fail closed before URL parsing: {indet_err}"
        );
    }

    assert!(
        !marker.exists(),
        "curl must never be invoked on fail-closed cases"
    );
}

#[test]
fn http_probe_fails_closed_on_indeterminate_pwd_cross_platform() {
    let root = tempfile::tempdir().unwrap();
    let open = root.path().join("open");
    let regular_file = root.path().join("plain-file");
    let missing = root.path().join("missing-pwd-dir");
    fs::create_dir_all(open.join(".git")).unwrap();
    fs::write(&regular_file, "x").unwrap();

    for bad_pwd in [
        std::ffi::OsString::from("relative/pwd"),
        missing.as_os_str().to_os_string(),
        regular_file.as_os_str().to_os_string(),
    ] {
        let indet_out = engram_lens()
            .current_dir(&open)
            .env("PWD", &bad_pwd)
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .args(["http-probe", "not-a-valid-url"])
            .output()
            .unwrap();
        assert_eq!(indet_out.status.code(), Some(2), "bad_pwd={bad_pwd:?}");
        assert!(indet_out.stdout.is_empty());
        let indet_err = String::from_utf8_lossy(&indet_out.stderr);
        assert!(
            indet_err.contains("fail-closed")
                && indet_err.contains("PWD")
                && !indet_err.contains("invalid absolute URL"),
            "bad_pwd={bad_pwd:?} must fail closed before URL parsing: {indet_err}"
        );
    }
}
