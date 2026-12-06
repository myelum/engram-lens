//! Opt-in HTTP inspection with pinned public destinations or explicit literal loopback.

use crate::{
    capture::{self, End, Limits},
    egress,
};
use clap::Args;
use std::{
    collections::BTreeSet,
    io::{self, Read},
    net::{IpAddr, ToSocketAddrs},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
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

const MAX_CURL_WRITEOUT_PATH: usize = 500;
const MAX_RESOLVED_ADDRESSES: usize = 256;

/// Prepared curl invocation. The private file receives only a numeric status, not headers.
pub(crate) struct Request {
    url: Url,
    pinned: Option<String>,
    status: NamedTempFile,
    head: bool,
    loopback: bool,
    deadline: Instant,
}

/// Typed preparation failures so missing backends and interrupts keep their exit statuses.
#[derive(Debug)]
pub(crate) enum PrepareError {
    MissingBackend(&'static str),
    #[cfg(target_os = "linux")]
    Cancelled {
        backend: &'static str,
        code: u8,
    },
    Io(io::Error),
}

impl From<io::Error> for PrepareError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

struct PrepareHooks<E, L, V> {
    egress: E,
    lookup: L,
    verify_curl: V,
}

impl Request {
    /// Validate before launching curl; zero-egress, DNS, version gate, and transport share one deadline.
    pub(crate) fn prepare(args: &HttpProbe, deadline: Instant) -> Result<Self, PrepareError> {
        Self::prepare_with(
            args,
            deadline,
            PrepareHooks {
                egress: egress::check_egress_allowed,
                lookup: lookup_native,
                verify_curl: verify_curl_version,
            },
        )
    }

    fn prepare_with<E, L, V>(
        args: &HttpProbe,
        deadline: Instant,
        hooks: PrepareHooks<E, L, V>,
    ) -> Result<Self, PrepareError>
    where
        E: FnOnce() -> Result<(), String>,
        L: FnOnce(&str, u16, Instant) -> io::Result<Vec<IpAddr>>,
        V: FnOnce(&str, Instant) -> Result<(), PrepareError>,
    {
        if let Err(reason) = (hooks.egress)() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason).into());
        }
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
                return Err(invalid("--loopback requires a literal loopback IP").into());
            }
            Host::Domain(name) => Some(resolve_with(
                name,
                url.port().unwrap_or(443),
                deadline,
                hooks.lookup,
            )?),
        };
        (hooks.verify_curl)("curl", deadline)?;
        Ok(Self {
            url,
            pinned,
            status: NamedTempFile::new().map_err(|error| {
                io::Error::other(format!("could not create a temporary status file: {error}"))
            })?,
            head: args.head,
            loopback: args.loopback,
            deadline,
        })
    }

    /// Disable user curl config and proxies; capture status independently of capped body output.
    pub(crate) fn command(&self, limits: Limits) -> io::Result<Command> {
        // Canonicalize so a relative TMPDIR like `>>dir` cannot trigger curl's `%output{>>...}` append mode.
        let canonical = self.status.path().canonicalize().map_err(|error| {
            io::Error::other(format!("could not resolve temporary status file: {error}"))
        })?;
        // Reject paths near curl 8.4's 512-byte `%output{}` buffer limit or containing write-out metacharacters.
        let path = canonical
            .to_str()
            .filter(|s| {
                s.len() <= MAX_CURL_WRITEOUT_PATH
                    && !s.starts_with('>')
                    && !s
                        .chars()
                        .any(|c| matches!(c, '{' | '}' | '%') || c.is_control())
            })
            .ok_or_else(|| invalid("temporary path is unsupported by curl write-out"))?;
        let time = remaining(self.deadline)?;
        // Give curl slight slack above engram-lens's supervisor deadline so expiry consistently exits 124
        // while still preserving any genuine pre-deadline curl exit code (including 28).
        let curl_max_time = time.saturating_add(Duration::from_secs(1));
        let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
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
            if self.loopback {
                "=http,https"
            } else {
                "=https"
            },
            "--max-time",
            &format!("{:.3}", curl_max_time.as_secs_f64()),
        ])
        .args([
            "--write-out",
            // Direct fallback output to null_sink so an unopenable status path never leaks onto stdout.
            &format!("%output{{{null_sink}}}%output{{{path}}}%{{response_code}}"),
        ]);
        if let Some(record) = &self.pinned {
            cmd.args(["--resolve", record]);
        }
        if self.head {
            cmd.args(["--head", "--output", null_sink]);
        } else {
            cmd.args(["--max-filesize", &limits.bytes.max(65_536).to_string()]);
        }
        cmd.args(["--url", self.url.as_str()]);
        Ok(cmd)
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
    if url.port() == Some(0) {
        return Err(invalid("URL port must be between 1 and 65535"));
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
                && !matches!(a, 0x2000 | 0x2002 | 0x3ffe | 0x3fff)
                && !(a == 0x2001 && (b <= 0x01ff || b == 0x0db8))
        }
    }
}

/// Enforce curl 8.4.0+ explicitly (`%output{}` landed in 8.3.0, while chunked `--max-filesize` landed in 8.4.0).
fn verify_curl_version(binary: &str, deadline: Instant) -> Result<(), PrepareError> {
    let _ = remaining(deadline)?;
    let mut cmd = Command::new(binary);
    cmd.arg("--version").stdin(Stdio::null());
    let result = capture::run(
        &mut cmd,
        Limits {
            bytes: 4096,
            lines: 8,
        },
        deadline,
    )
    .map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            PrepareError::MissingBackend("curl")
        } else {
            PrepareError::Io(error)
        }
    })?;
    match result.end {
        End::Exited(status) if status.success() => {}
        End::TimedOut => {
            return Err(
                io::Error::new(io::ErrorKind::TimedOut, "curl version check timed out").into(),
            );
        }
        #[cfg(target_os = "linux")]
        End::Cancelled(code) => {
            return Err(PrepareError::Cancelled {
                backend: "curl",
                code,
            });
        }
        End::Exited(_) => {
            return Err(io::Error::other("could not verify curl 8.4 or newer").into());
        }
    }
    let Some((major, minor, patch)) = parse_curl_version(&result.stdout.data) else {
        return Err(io::Error::other("could not verify curl 8.4 or newer").into());
    };
    if (major, minor, patch) < (8, 4, 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("curl 8.4 or newer is required (found {major}.{minor}.{patch})"),
        )
        .into());
    }
    Ok(())
}

fn parse_curl_version(output: &[u8]) -> Option<(u32, u32, u32)> {
    let text = std::str::from_utf8(output).ok()?;
    let line = text.lines().next()?;
    let version = line.strip_prefix("curl ")?.split_whitespace().next()?;
    let mut parts = version.split('.');
    let major = parse_digits(parts.next()?)?;
    let minor = parse_digits(parts.next()?)?;
    let patch = parse_digits(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_digits(part: &str) -> Option<u32> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

// Resolve once via native OS DNS, reject mixed public/private answers, and pin in curl.
fn lookup_native(host: &str, port: u16, deadline: Instant) -> io::Result<Vec<IpAddr>> {
    let timeout = remaining(deadline)?;
    let host_owned = host.to_owned();
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("engram-lens-dns".to_owned())
        .spawn(move || {
            let result = (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>());
            let _ = tx.send(result);
        })
        .map_err(|error| {
            io::Error::other(format!("public HTTPS hostname resolution failed: {error}"))
        })?;
    match rx.recv_timeout(timeout) {
        Ok(Ok(ips)) => Ok(ips),
        Ok(Err(error)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("could not resolve a bounded address list: {error}"),
        )),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "hostname resolution timed out",
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(invalid("could not resolve a bounded address list"))
        }
    }
}

fn resolve_with<F>(
    host: &str,
    port: u16,
    deadline: Instant,
    lookup: F,
) -> Result<String, PrepareError>
where
    F: FnOnce(&str, u16, Instant) -> io::Result<Vec<IpAddr>>,
{
    validate_dns(host)?;
    let _ = remaining(deadline)?;
    let ips = lookup(host, port, deadline)?;
    if ips.len() > MAX_RESOLVED_ADDRESSES {
        return Err(invalid("could not resolve a bounded address list").into());
    }
    let mut addresses = BTreeSet::new();
    for ip in ips {
        verify_ip(ip, false)?;
        addresses.insert(if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        });
    }
    if addresses.is_empty() {
        return Err(invalid("hostname has no address records").into());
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

    fn probe(url: &str) -> Result<Request, PrepareError> {
        Request::prepare(
            &HttpProbe {
                url: url.to_owned(),
                head: true,
                loopback: false,
            },
            Instant::now() + Duration::from_secs(5),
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
                Err(PrepareError::Io(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{url}");
                    let message = error.to_string();
                    assert!(
                        message.contains("hostname must")
                            || message.contains("invalid absolute URL"),
                        "{url}: {message}"
                    );
                }
                Err(other) => panic!("unexpected error for {url}: {other:?}"),
                Ok(_) => panic!("accepted {url}"),
            }
        }
    }

    #[test]
    fn resolve_with_pins_public_ipv4_and_ipv6_and_rejects_mixed_private() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let pinned = resolve_with("fixture.test", 443, deadline, |_, _, _| {
            Ok(vec![
                "2606:4700:4700::1111".parse().unwrap(),
                "93.184.216.34".parse().unwrap(),
                "93.184.216.34".parse().unwrap(),
            ])
        })
        .expect("public answers should pin");
        assert_eq!(
            pinned,
            "fixture.test:443:93.184.216.34,[2606:4700:4700::1111]"
        );

        for private_ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
        ] {
            let err = resolve_with("fixture.test", 443, deadline, |_, _, _| {
                Ok(vec![
                    "93.184.216.34".parse().unwrap(),
                    private_ip.parse().unwrap(),
                ])
            })
            .expect_err(&format!("mixed public + {private_ip} must fail"));
            match err {
                PrepareError::Io(io_err) => {
                    assert_eq!(io_err.kind(), io::ErrorKind::InvalidInput);
                    assert!(
                        io_err.to_string().contains("not a public IP address"),
                        "{private_ip}: {io_err}"
                    );
                }
                other => panic!("unexpected error for {private_ip}: {other:?}"),
            }
        }
    }

    #[test]
    fn resolve_with_rejects_empty_oversized_and_expired_deadlines() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let empty = resolve_with("fixture.test", 443, deadline, |_, _, _| Ok(Vec::new()))
            .expect_err("empty records must fail");
        assert!(matches!(
            empty,
            PrepareError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput
        ));

        let too_many = resolve_with("fixture.test", 443, deadline, |_, _, _| {
            Ok(vec![
                "93.184.216.34".parse().unwrap();
                MAX_RESOLVED_ADDRESSES + 1
            ])
        })
        .expect_err("oversized records must fail");
        assert!(matches!(
            too_many,
            PrepareError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput
        ));

        let mut called = false;
        let bad_name = resolve_with("bad_host.test", 443, deadline, |_, _, _| {
            called = true;
            Ok(vec!["93.184.216.34".parse().unwrap()])
        })
        .expect_err("invalid hostname must fail before lookup");
        assert!(!called);
        assert!(matches!(
            bad_name,
            PrepareError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput
        ));

        let expired = Instant::now() - Duration::from_secs(1);
        let timed_out = resolve_with("localhost", 443, expired, lookup_native)
            .expect_err("expired deadline must timeout");
        assert!(matches!(
            timed_out,
            PrepareError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn request_command_pins_resolved_addresses_without_proxy_or_redirects() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let pinned = resolve_with("fixture.test", 443, deadline, |_, _, _| {
            Ok(vec![
                "93.184.216.34".parse().unwrap(),
                "2606:4700:4700::1111".parse().unwrap(),
            ])
        })
        .unwrap();
        let req = Request {
            url: Url::parse("https://fixture.test/").unwrap(),
            pinned: Some(pinned),
            status: NamedTempFile::new().unwrap(),
            head: false,
            loopback: false,
            deadline,
        };
        let cmd = req
            .command(Limits {
                bytes: 12_000,
                lines: 100,
            })
            .unwrap();
        let args: Vec<String> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(args.windows(2).any(|w| {
            w[0] == "--resolve" && w[1] == "fixture.test:443:93.184.216.34,[2606:4700:4700::1111]"
        }));
        assert!(args.windows(2).any(|w| w[0] == "--noproxy" && w[1] == "*"));
        assert!(!args.iter().any(|arg| arg == "--location"));
    }

    #[test]
    fn native_dns_blocks_localhost_and_literal_private_targets() {
        for url in [
            "https://localhost/",
            "https://127.0.0.1/",
            "https://10.0.0.1/",
            "https://172.16.0.1/",
            "https://192.168.1.1/",
            "https://169.254.169.254/",
            "https://[::1]/",
            "https://[fc00::1]/",
        ] {
            match probe(url) {
                Err(PrepareError::Io(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{url}");
                    assert!(
                        error.to_string().contains("not a public IP address"),
                        "{url}: {error}"
                    );
                }
                Err(other) => panic!("unexpected error for {url}: {other:?}"),
                Ok(_) => panic!("accepted non-public target {url}"),
            }
        }
    }

    #[test]
    fn public_address_enforces_ipv4_and_ipv6_allowlist_boundaries() {
        let non_public = [
            // IPv4 special-use & private ranges
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            // IPv6 loopback, unspecified, mapped IPv4, NAT64, discard, IANA reserved,
            // Teredo, benchmarking, ORCHID/ORCHIDv2, docs, 6to4, 6bone, SRv6, ULA, link-local, multicast
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:93.184.216.34",
            "64:ff9b::93.184.216.34",
            "100::1",
            "2000::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:1ff:ffff::1",
            "2001:db8::1",
            "2002:5db8:d822::1",
            "3ffe::1",
            "3fff::1",
            "5f00::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "ff02::1",
        ];
        for raw in non_public {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!public_address(ip), "expected non-public: {raw}");
        }

        let public = [
            // IPv4 public & boundary neighbors just outside special ranges
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.1",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.0.1.1",
            "192.0.3.1",
            "192.167.255.255",
            "192.169.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.254",
            // Active IPv6 global unicast (2000::/3 excluding IANA special/reserved blocks)
            "2001:200::1",
            "2001:4860:4860::8888",
            "2003::1",
            "2400::1",
            "2606:4700:4700::1111",
            "2a00:1450:4001::1",
            "2c00::1",
        ];
        for raw in public {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(public_address(ip), "expected public: {raw}");
        }
    }

    #[test]
    fn parse_curl_version_enforces_strict_release_triples() {
        assert_eq!(
            parse_curl_version(b"curl 8.3.0 (x86_64-pc-linux-gnu)\n"),
            Some((8, 3, 0))
        );
        assert_eq!(
            parse_curl_version(b"curl 8.4.0 (x86_64-pc-linux-gnu)\n"),
            Some((8, 4, 0))
        );
        assert_eq!(
            parse_curl_version(b"curl 8.23.0 (x86_64-pc-linux-gnu) libcurl/8.23.0\n"),
            Some((8, 23, 0))
        );
        assert_eq!(parse_curl_version(b"curl 9.0.1\n"), Some((9, 0, 1)));
        for invalid in [
            b"curl 8.4.0-DEV (x86_64-pc-linux-gnu)\n".as_slice(),
            b"curl 8.4 (x86_64-pc-linux-gnu)\n",
            b"curl 8.4.x\n",
            b"curl 8.4.0.1\n",
            b"curl +8.4.0\n",
            b"not-curl 8.4.0\n",
            b"",
        ] {
            assert_eq!(
                parse_curl_version(invalid),
                None,
                "should reject {:?}",
                String::from_utf8_lossy(invalid)
            );
        }
    }

    #[test]
    fn prepare_with_blocks_before_dns_and_curl_when_egress_is_denied() {
        let deadline = Instant::now() + Duration::from_secs(5);
        for (url, loopback, reason) in [
            (
                "https://example.com/",
                false,
                "offline mode enabled via DECIDE_OFFLINE=1",
            ),
            (
                "http://127.0.0.1:8080/health",
                true,
                "offline mode: zero-egress sentinel found at /repo/.engram/no-egress",
            ),
            (
                "https://example.com/",
                false,
                "offline mode (fail-closed): cannot verify zero-egress boundary",
            ),
        ] {
            let mut dns_called = false;
            let mut curl_called = false;
            let Err(err) = Request::prepare_with(
                &HttpProbe {
                    url: url.to_owned(),
                    head: true,
                    loopback,
                },
                deadline,
                PrepareHooks {
                    egress: || Err(reason.to_owned()),
                    lookup: |_: &str, _: u16, _: Instant| {
                        dns_called = true;
                        Ok(vec!["93.184.216.34".parse().unwrap()])
                    },
                    verify_curl: |_: &str, _: Instant| {
                        curl_called = true;
                        Ok(())
                    },
                },
            ) else {
                panic!("offline guard must block before DNS and curl");
            };
            assert!(!dns_called, "DNS must never run when egress is blocked");
            assert!(!curl_called, "curl must never run when egress is blocked");
            match err {
                PrepareError::Io(io_err) => {
                    assert_eq!(io_err.kind(), io::ErrorKind::PermissionDenied);
                    assert_eq!(io_err.to_string(), reason);
                }
                other => panic!("unexpected error variant: {other:?}"),
            }
        }
    }
}
