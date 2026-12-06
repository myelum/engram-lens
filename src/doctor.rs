//! Environment diagnostics (`doctor`) and cross-platform backend binary resolution.

use crate::capture::{self, End, Limits};
use clap::Args;
use std::{
    env,
    ffi::OsStr,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Primary + fallback executable names shared between CLI dispatch and `doctor`.
pub(crate) const FD_CANDIDATES: &[&str] = &["fd", "fdfind"];
pub(crate) const JSON_CANDIDATES: &[&str] = &["jaq", "jq"];
pub(crate) const AST_GREP_CANDIDATES: &[&str] = &["ast-grep", "sg"];

const SG_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Check availability of external backends, fallback binaries, and OS capabilities.
#[derive(Args)]
pub(crate) struct DoctorArgs {
    /// Emit machine-readable JSON instead of a human-readable table.
    #[arg(long)]
    pub json: bool,
}

const TOOLS: &[(&str, &str, &[&str], &str)] = &[
    (
        "rg",
        "search",
        &["rg"],
        "brew/apt/pacman: ripgrep | cargo install ripgrep",
    ),
    (
        "fd",
        "files",
        FD_CANDIDATES,
        "brew: fd | apt: fd-find | cargo install fd-find",
    ),
    (
        "eza",
        "tree",
        &["eza"],
        "brew/apt/pacman: eza | cargo install eza",
    ),
    (
        "dust",
        "disk",
        &["dust"],
        "brew/pacman: dust | cargo install du-dust",
    ),
    (
        "tokei",
        "loc",
        &["tokei"],
        "brew/pacman: tokei | cargo install tokei",
    ),
    (
        "ast-grep",
        "ast",
        AST_GREP_CANDIDATES,
        "brew: ast-grep | cargo install ast-grep",
    ),
    (
        "jaq",
        "json",
        JSON_CANDIDATES,
        "brew/pacman: jaq (or jq) | apt: jq | cargo install jaq",
    ),
    (
        "difft",
        "diff",
        &["difft"],
        "brew/pacman: difftastic | cargo install difftastic",
    ),
    (
        "sd",
        "replace-preview",
        &["sd"],
        "brew/pacman: sd | cargo install sd",
    ),
    ("git", "git-state", &["git"], "brew/apt/pacman/winget: git"),
    (
        "pdfinfo",
        "pdf-info",
        &["pdfinfo"],
        "brew/pacman: poppler | apt: poppler-utils",
    ),
    (
        "pdftotext",
        "pdf-text",
        &["pdftotext"],
        "brew/pacman: poppler | apt: poppler-utils",
    ),
    (
        "curl",
        "http-probe",
        &["curl"],
        "brew/apt/pacman/winget: curl (8.4+ required)",
    ),
    (
        "cargo",
        "run-check",
        &["cargo"],
        "https://rustup.rs (run-check is Linux-only)",
    ),
];

struct ToolReport {
    name: &'static str,
    command: &'static str,
    candidates: &'static [&'static str],
    resolved_name: Option<&'static str>,
    path: Option<PathBuf>,
    install_hint: Option<&'static str>,
}

struct Capabilities {
    native_dns: bool,
    process_group_supervision: bool,
    run_check: bool,
}

struct DoctorReport {
    ok: bool,
    os: &'static str,
    arch: &'static str,
    capabilities: Capabilities,
    tools: Vec<ToolReport>,
}

/// Resolve the first available executable in `candidates`, falling back to `candidates[0]`
/// so missing-backend diagnostics always report the primary tool name with exit status 127.
pub(crate) fn resolve_backend(candidates: &'static [&'static str]) -> PathBuf {
    let path_env = env::var_os("PATH");
    resolve_in_path(candidates, path_env.as_deref())
        .map(|(_, path)| path)
        .unwrap_or_else(|| PathBuf::from(candidates[0]))
}

/// Probe the current environment and format the report as JSON or a human table.
pub(crate) fn run(args: &DoctorArgs) -> String {
    let path_env = env::var_os("PATH");
    let report = probe(path_env.as_deref());
    if args.json {
        render_json(&report)
    } else {
        render_human(&report)
    }
}

fn probe(path_env: Option<&OsStr>) -> DoctorReport {
    let tools: Vec<ToolReport> = TOOLS
        .iter()
        .map(|&(name, command, candidates, hint)| {
            let resolved = resolve_in_path(candidates, path_env);
            let (resolved_name, path, install_hint) = match resolved {
                Some((found, path)) => (Some(found), Some(path), None),
                None => (None, None, Some(hint)),
            };
            ToolReport {
                name,
                command,
                candidates,
                resolved_name,
                path,
                install_hint,
            }
        })
        .collect();
    let ok = tools.iter().all(|tool| tool.path.is_some());
    DoctorReport {
        ok,
        os: env::consts::OS,
        arch: env::consts::ARCH,
        capabilities: Capabilities {
            native_dns: true,
            process_group_supervision: cfg!(target_os = "linux"),
            run_check: cfg!(target_os = "linux"),
        },
        tools,
    }
}

fn resolve_in_path(
    candidates: &'static [&'static str],
    path_env: Option<&OsStr>,
) -> Option<(&'static str, PathBuf)> {
    let path_env = path_env?;
    let primary = candidates.first().copied().unwrap_or_default();
    for &candidate in candidates {
        let verify_ast_grep_sg = primary == "ast-grep" && candidate == "sg";
        if let Some(found) = find_executable(candidate, path_env, verify_ast_grep_sg) {
            return Some((candidate, found));
        }
    }
    None
}

fn find_executable(name: &str, path_env: &OsStr, verify_ast_grep_sg: bool) -> Option<PathBuf> {
    for dir in env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for candidate in candidate_paths(&dir, name) {
            if is_executable_file(&candidate) && (!verify_ast_grep_sg || is_ast_grep_sg(&candidate))
            {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn candidate_paths(dir: &Path, name: &str) -> Vec<PathBuf> {
    vec![dir.join(name)]
}

#[cfg(windows)]
fn candidate_paths(dir: &Path, name: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let direct = dir.join(name);
    if direct.extension().is_some() {
        paths.push(direct);
        return paths;
    }
    let pathext = env::var_os("PATHEXT")
        .and_then(|v| v.into_string().ok())
        .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_owned());
    for ext in pathext.split(';').filter(|ext| !ext.is_empty()) {
        paths.push(dir.join(format!("{name}{ext}")));
    }
    paths.push(direct);
    paths
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Distinguish ast-grep's `sg` binary from Linux's `shadow` group-switch `/usr/bin/sg`.
fn is_ast_grep_sg(path: &Path) -> bool {
    let mut cmd = Command::new(path);
    cmd.arg("--version").stdin(Stdio::null());
    let result = capture::run(
        &mut cmd,
        Limits {
            bytes: 512,
            lines: 8,
        },
        Instant::now() + SG_PROBE_TIMEOUT,
    );
    let Ok(output) = result else {
        return false;
    };
    if !matches!(output.end, End::Exited(status) if status.success()) {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout.data);
    stdout
        .lines()
        .next()
        .is_some_and(|line| line.trim().to_ascii_lowercase().starts_with("ast-grep"))
}

fn render_human(report: &DoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "engram-lens doctor ({}/{})", report.os, report.arch);
    let _ = writeln!(
        out,
        "capabilities: native_dns={} process_group_supervision={} run_check={}",
        yes_no(report.capabilities.native_dns),
        yes_no(report.capabilities.process_group_supervision),
        yes_no(report.capabilities.run_check),
    );
    out.push('\n');
    let _ = writeln!(
        out,
        "{:<10} {:<16} {:<14} RESOLVED",
        "TOOL", "COMMANDS", "STATUS"
    );
    let mut missing = Vec::new();
    for tool in &report.tools {
        let (status, resolved) = match (tool.resolved_name, &tool.path) {
            (Some(found), Some(path)) if found == tool.name => {
                ("ok".to_owned(), path.display().to_string())
            }
            (Some(found), Some(path)) => (format!("ok ({found})"), path.display().to_string()),
            _ => {
                missing.push(tool);
                ("missing".to_owned(), "-".to_owned())
            }
        };
        let _ = writeln!(
            out,
            "{:<10} {:<16} {:<14} {}",
            tool.name, tool.command, status, resolved
        );
    }
    let available = report.tools.len() - missing.len();
    let _ = writeln!(
        out,
        "\nSummary: {}/{} tools available.",
        available,
        report.tools.len()
    );
    if !missing.is_empty() {
        out.push_str("\nInstall hints for missing tools:\n");
        for tool in missing {
            if let Some(hint) = tool.install_hint {
                let _ = writeln!(out, "  {:<10} {}", tool.name, hint);
            }
        }
    }
    out
}

fn yes_no(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

fn render_json(report: &DoctorReport) -> String {
    let mut out = String::new();
    let caps = &report.capabilities;
    let _ = write!(
        out,
        "{{\n  \"ok\": {},\n  \"os\": {},\n  \"arch\": {},\n  \"capabilities\": {{\n    \"native_dns\": {},\n    \"process_group_supervision\": {},\n    \"run_check\": {}\n  }},\n  \"tools\": [\n",
        report.ok,
        json_str(report.os),
        json_str(report.arch),
        caps.native_dns,
        caps.process_group_supervision,
        caps.run_check,
    );
    for (idx, tool) in report.tools.iter().enumerate() {
        let path_str = tool.path.as_ref().map(|p| p.to_string_lossy());
        let sep = if idx + 1 < report.tools.len() {
            ","
        } else {
            ""
        };
        let _ = write!(
            out,
            "    {{\n      \"name\": {},\n      \"commands\": {},\n      \"candidates\": {},\n      \"available\": {},\n      \"resolved_name\": {},\n      \"path\": {},\n      \"install_hint\": {}\n    }}{sep}\n",
            json_str(tool.name),
            json_str_array(&[tool.command]),
            json_str_array(tool.candidates),
            tool.path.is_some(),
            json_opt_str(tool.resolved_name),
            json_opt_str(path_str.as_deref()),
            json_opt_str(tool.install_hint),
        );
    }
    out.push_str("  ]\n}\n");
    out
}

fn json_opt_str(value: Option<&str>) -> String {
    match value {
        Some(text) => json_str(text),
        None => "null".to_owned(),
    }
}

fn json_str_array(items: &[&str]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_str(item));
    }
    out.push(']');
    out
}

pub(crate) fn json_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn make_stub(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn fallback_resolution_prefers_primary_and_falls_back_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path_env = dir.path().as_os_str();

        // Neither present -> None
        assert_eq!(resolve_in_path(FD_CANDIDATES, Some(path_env)), None);
        assert_eq!(resolve_in_path(JSON_CANDIDATES, Some(path_env)), None);

        // Only fallbacks present -> resolves to fdfind / jq
        let fdfind = make_stub(dir.path(), "fdfind", "exit 0");
        let jq = make_stub(dir.path(), "jq", "exit 0");
        assert_eq!(
            resolve_in_path(FD_CANDIDATES, Some(path_env)),
            Some(("fdfind", fdfind))
        );
        assert_eq!(
            resolve_in_path(JSON_CANDIDATES, Some(path_env)),
            Some(("jq", jq))
        );

        // Primary added -> primary wins over fallback
        let fd = make_stub(dir.path(), "fd", "exit 0");
        let jaq = make_stub(dir.path(), "jaq", "exit 0");
        assert_eq!(
            resolve_in_path(FD_CANDIDATES, Some(path_env)),
            Some(("fd", fd))
        );
        assert_eq!(
            resolve_in_path(JSON_CANDIDATES, Some(path_env)),
            Some(("jaq", jaq))
        );
    }

    #[cfg(unix)]
    #[test]
    fn ast_grep_fallback_accepts_ast_grep_sg_and_rejects_shadow_sg() {
        let shadow_dir = tempfile::tempdir().unwrap();
        make_stub(
            shadow_dir.path(),
            "sg",
            "printf 'Usage: sg [-] [group]\\n' >&2\nexit 1",
        );
        assert_eq!(
            resolve_in_path(AST_GREP_CANDIDATES, Some(shadow_dir.path().as_os_str())),
            None
        );

        let ast_dir = tempfile::tempdir().unwrap();
        let ast_sg = make_stub(
            ast_dir.path(),
            "sg",
            "if [ \"$1\" = '--version' ]; then printf 'ast-grep 0.40.0\\n'; exit 0; fi",
        );
        let combined = env::join_paths([shadow_dir.path(), ast_dir.path()]).unwrap();
        assert_eq!(
            resolve_in_path(AST_GREP_CANDIDATES, Some(combined.as_os_str())),
            Some(("sg", ast_sg))
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_skips_directories_and_non_executable_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("rg")).unwrap();
        let non_exec = dir.path().join("fd");
        fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();

        let report = probe(Some(dir.path().as_os_str()));
        assert!(!report.ok);
        let rg = report.tools.iter().find(|t| t.name == "rg").unwrap();
        assert!(rg.path.is_none());
        let fd = report.tools.iter().find(|t| t.name == "fd").unwrap();
        assert!(fd.path.is_none());
    }

    #[test]
    fn doctor_json_contains_expected_fields_and_escapes_special_chars() {
        let empty = OsStr::new("");
        let report = probe(Some(empty));
        assert!(!report.ok);
        assert_eq!(report.os, env::consts::OS);
        let json = render_json(&report);
        assert!(json.contains("\"ok\": false,"));
        assert!(json.contains(&format!("\"os\": \"{}\",", env::consts::OS)));
        assert!(json.contains("\"tools\": ["));
        for required in [
            "rg",
            "fd",
            "eza",
            "jaq",
            "tokei",
            "ast-grep",
            "difft",
            "sd",
            "pdftotext",
            "dust",
        ] {
            assert!(
                json.contains(&format!("\"name\": \"{required}\"")),
                "missing tool {required} in doctor JSON"
            );
        }
        assert_eq!(
            json_str("a\"b\\c\nd\te\u{07}"),
            "\"a\\\"b\\\\c\\nd\\te\\u0007\""
        );
    }
}
