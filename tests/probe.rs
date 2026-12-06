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
fn stub_backends(dns: &str) -> (tempfile::TempDir, Command) {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let resolver = root.path().join("getent");
    let curl = root.path().join("curl");
    fs::write(&resolver, format!("#!/bin/sh\nprintf '%s' '{dns}'\n")).unwrap();
    fs::write(
        &curl,
        r#"#!/bin/sh
if [ "$1" = '--version' ]; then
    printf 'curl 8.4.0 (fixture)\n'
    exit 0
fi
printf '%s\n' "$@"
while [ "$#" -gt 0 ]; do
    if [ "$1" = '--write-out' ]; then
        shift
        path=${1##*'%output{'}
        path=${path%%'}'*}
        printf '200' > "$path"
        exit 0
    fi
    shift
done
exit 87
"#,
    )
    .unwrap();
    for path in [resolver, curl] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut cmd = engram_lens();
    cmd.env("PATH", root.path());
    (root, cmd)
}

#[cfg(unix)]
#[test]
fn http_probe_pins_public_dns_answers_instead_of_resolving_again() {
    let (_fixture, mut cmd) =
        stub_backends("93.184.216.34 STREAM fixture\n2606:4700:4700::1111 STREAM fixture\n");
    let (args, err) = success(
        cmd.args(["http-probe", "https://fixture.test/"])
            .output()
            .unwrap(),
    );
    assert!(args.contains("--resolve\nfixture.test:443:93.184.216.34,[2606:4700:4700::1111]\n"));
    assert!(args.contains("--noproxy\n*\n") && !args.contains("--location"));
    assert!(err.contains("http_status=200"));
}

#[cfg(unix)]
#[test]
fn http_probe_rejects_mixed_public_and_private_dns_answers_before_curl() {
    let (_fixture, mut cmd) =
        stub_backends("93.184.216.34 STREAM fixture\n127.0.0.1 STREAM fixture\n");
    let result = cmd
        .args(["http-probe", "https://fixture.test/"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("not a public IP address"));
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
