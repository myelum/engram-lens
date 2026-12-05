//! Opt-in HTTP inspection with pinned public destinations or explicit literal loopback.

use crate::capture::{self, End, Limits};
use clap::Args;
use std::{
    collections::BTreeSet,
    io::{self, Read},
    net::IpAddr,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;
use url::{Host, Url};

/// Only two methods are available; no custom headers, proxy or redirect passthrough.
#[derive(Args)]
pub(crate) struct HttpProbe {
    url: String,
    /// Request headers without printing them or downloading the response body.
    #[arg(long)]
    head: bool,
    /// Permit HTTP or HTTPS to a literal loopback IP, not to a hostname.
    #[arg(long)]
    loopback: bool,
}

/// Prepared curl invocation. The private file receives only a numeric status, not headers.
pub(crate) struct Request {
    url: Url,
    pinned: Option<String>,
    status: NamedTempFile,
    head: bool,
    deadline: Instant,
}

impl Request {
    /// Validate before launching curl; DNS and transport share one deadline.
    pub(crate) fn prepare(args: &HttpProbe, timeout: Duration) -> io::Result<Self> {
        let deadline = Instant::now() + timeout;
        let url = parse_url(&args.url, args.loopback)?;
        let host = url.host().ok_or_else(|| invalid("URL must have a host"))?;
        let pinned = match host {
            Host::Ipv4(ip) => {
                verify_ip(ip.into(), args.loopback)?;
                None
            }
            Host::Ipv6(ip) => {
                verify_ip(ip.into(), args.loopback)?;
                None
            }
            Host::Domain(_) if args.loopback => {
                return Err(invalid("--loopback requires a literal loopback IP"));
            }
            Host::Domain(name) => {
                validate_dns(name)?;
                Some(resolve(
                    name,
                    url.port().unwrap_or(443),
                    remaining(deadline)?,
                )?)
            }
        };
        Ok(Self {
            url,
            pinned,
            status: NamedTempFile::new().map_err(|error| {
                io::Error::other(format!("could not create a temporary status file: {error}"))
            })?,
            head: args.head,
            deadline,
        })
    }

    /// Disable user curl config and proxies; capture status independently of capped body output.
    pub(crate) fn command(&self, limits: Limits) -> io::Result<(Command, Duration)> {
        let time = remaining(self.deadline)?;
        let path = self
            .status
            .path()
            .to_str()
            .filter(|s| {
                !s.chars()
                    .any(|c| matches!(c, '{' | '}' | '%') || c.is_control())
            })
            .ok_or_else(|| invalid("temporary path is unsupported by curl write-out"))?;
        let mut cmd = Command::new("curl");
        cmd.args([
            "--disable",
            "--silent",
            "--show-error",
            "--globoff",
            "--noproxy",
            "*",
            "--max-redirs",
            "0",
        ])
        .args([
            "--proto",
            "=http,https",
            "--max-time",
            &format!("{:.3}", time.as_secs_f64().max(0.001)),
        ])
        .args([
            "--write-out",
            &format!("%output{{{path}}}%{{response_code}}"),
        ]);
        if let Some(record) = &self.pinned {
            cmd.args(["--resolve", record]);
        }
        if self.head {
            cmd.args([
                "--head",
                "--output",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            ]);
        } else {
            cmd.args(["--max-filesize", &limits.bytes.max(65_536).to_string()]);
        }
        cmd.args(["--url", self.url.as_str()]);
        Ok((cmd, time))
    }

    /// `None` means curl did not receive an HTTP response.
    pub(crate) fn status(&self) -> io::Result<Option<u16>> {
        let mut raw = String::new();
        self.status.reopen()?.take(8).read_to_string(&mut raw)?;
        Ok(raw
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|code| (100..=999).contains(code)))
    }
}

fn parse_url(input: &str, loopback: bool) -> io::Result<Url> {
    if input.len() > 4096 || input.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid("URL is too long or contains whitespace"));
    }
    let url = Url::parse(input).map_err(|_| invalid("invalid absolute URL"))?;
    if url.scheme() != "https" && !(loopback && url.scheme() == "http") {
        return Err(invalid(
            "HTTPS is required; HTTP is allowed only with --loopback",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("credentials in URLs are not supported"));
    }
    Ok(url)
}

fn verify_ip(ip: IpAddr, loopback: bool) -> io::Result<()> {
    if (loopback && ip.is_loopback()) || (!loopback && public_address(ip)) {
        return Ok(());
    }
    Err(invalid(if loopback {
        "--loopback requires a literal loopback IP"
    } else {
        "destination is not a public IP address"
    }))
}

// Conservative Internet-unicast allowlist: reject local and special-use ranges, including embedded IPv4 forms.
fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (a & 0xe000) == 0x2000
                && !matches!(a, 0x2002 | 0x3fff)
                && !(a == 0x2001 && (b <= 0x01ff || b == 0x0db8))
        }
    }
}

// Resolve once, reject mixed public/private answers, and pin the approved answers in curl.
fn resolve(host: &str, port: u16, time: Duration) -> io::Result<String> {
    resolve_with("getent", host, port, time)
}

fn resolve_with(resolver: &str, host: &str, port: u16, time: Duration) -> io::Result<String> {
    validate_dns(host)?;
    let mut cmd = Command::new(resolver);
    cmd.args(["--", "ahosts", host]).stdin(Stdio::null());
    let result = capture::run(
        &mut cmd,
        Limits {
            bytes: 16_384,
            lines: 256,
        },
        time,
    )
    .map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::new(
                io::ErrorKind::NotFound,
                "public HTTPS hostname resolution requires getent on PATH",
            )
        } else {
            io::Error::other("public HTTPS hostname resolution requires getent")
        }
    })?;
    match result.end {
        End::Exited(status) if status.success() && !result.stdout.truncated => {}
        End::TimedOut => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "hostname resolution timed out",
            ));
        }
        _ => return Err(invalid("could not resolve a bounded address list")),
    }
    let output =
        std::str::from_utf8(&result.stdout.data).map_err(|_| invalid("invalid resolver output"))?;
    let mut addresses = BTreeSet::new();
    for line in output.lines() {
        let ip: IpAddr = line
            .split_whitespace()
            .next()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| invalid("invalid resolver address"))?;
        verify_ip(ip, false)?;
        addresses.insert(if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        });
    }
    if addresses.is_empty() {
        return Err(invalid("hostname has no address records"));
    }
    Ok(format!(
        "{host}:{port}:{}",
        addresses.into_iter().collect::<Vec<_>>().join(",")
    ))
}

/// `url` has already applied IDNA, so only ASCII LDH labels are meaningful here.
fn validate_dns(name: &str) -> io::Result<()> {
    let rejected = || {
        invalid(
            "hostname must use ASCII letters, digits and hyphens: 1-63 byte labels, at most 253 bytes, no trailing dot",
        )
    };
    if name.is_empty() || name.len() > 253 || name.ends_with('.') {
        return Err(rejected());
    }
    let valid = |label: &str| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    };
    if name.split('.').all(valid) {
        Ok(())
    } else {
        Err(rejected())
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let time = deadline.saturating_duration_since(Instant::now());
    if time.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP probe timed out",
        ));
    }
    Ok(time)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(url: &str) -> io::Result<Request> {
        Request::prepare(
            &HttpProbe {
                url: url.to_owned(),
                head: true,
                loopback: false,
            },
            Duration::from_secs(5),
        )
    }

    #[test]
    fn valid_and_invalid_dns_names() {
        let long = "a".repeat(63);
        let longest = format!("{long}.{long}.{long}.{}", "b".repeat(61));
        assert_eq!(longest.len(), 253);
        for name in [
            "example.com",
            "a",
            "a-b",
            "a--b",
            "9",
            "xn--bcher-kva.example",
            long.as_str(),
            longest.as_str(),
        ] {
            assert!(validate_dns(name).is_ok(), "rejected {name}");
        }
        for name in [
            "",
            "example.com.",
            "example..com",
            ".example.com",
            "-example.com",
            "example-.com",
            "ex_ample.com",
            "exämple.com",
            "ex/ample.com",
            "ex ample.com",
        ] {
            assert!(validate_dns(name).is_err(), "accepted {name}");
        }
        assert!(validate_dns(&"a".repeat(64)).is_err());
        assert!(validate_dns(&format!("{longest}a")).is_err());
    }

    #[test]
    fn invalid_dns_names_fail_before_resolution() {
        let overlong = format!("https://{}.example/", "a".repeat(64));
        for url in [
            "https://example.com./",
            "https://-example.com/",
            "https://example-.com/",
            "https://example..com/",
            overlong.as_str(),
        ] {
            match probe(url) {
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{url}");
                    let message = error.to_string();
                    assert!(
                        message.contains("hostname must")
                            || message.contains("invalid absolute URL"),
                        "{url}: {message}"
                    );
                }
                Ok(_) => panic!("accepted {url}"),
            }
        }
    }

    #[test]
    fn absent_resolver_reports_not_found() {
        let error = resolve_with(
            "finrod-absent-resolver",
            "example.com",
            443,
            Duration::from_secs(5),
        )
        .expect_err("absent resolver");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("getent"));
    }
}
