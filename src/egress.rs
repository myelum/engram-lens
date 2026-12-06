//! Zero-egress offline guard for `http-probe`.
//!
//! Enforces `DECIDE_OFFLINE` / `ENGRAM_RERANK_OFFLINE` environment flags and
//! per-repository `.engram/no-egress` sentinels (OS-accurate symlink-before-`..`
//! plus lexical ancestry up to the enclosing `.git` root, fail-closed on
//! indeterminate filesystem or CWD errors).

use std::{
    ffi::OsString,
    fs,
    io::{self, ErrorKind},
    path::{Component, Path, PathBuf},
};

/// Environment variable forcing zero-egress offline mode across Engram and Decide tools.
pub(crate) const DECIDE_OFFLINE_ENV: &str = "DECIDE_OFFLINE";

/// Alias environment variable used by Engram hooks to force zero-egress offline mode.
pub(crate) const ENGRAM_RERANK_OFFLINE_ENV: &str = "ENGRAM_RERANK_OFFLINE";

/// Maximum symlink hops followed during filesystem-aware path resolution (matches Linux SYMLOOP_MAX).
const MAX_SYMLINK_HOPS: usize = 40;

/// Result of checking a path's OS-resolved and lexical ancestry for `.engram/no-egress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SentinelCheck {
    /// A `.engram/no-egress` sentinel was found at the given path.
    Found(PathBuf),
    /// Filesystem metadata, symlink resolution, or CWD lookup failed (fail closed).
    Indeterminate { path: PathBuf, reason: String },
    /// Both OS-resolved and lexical ancestry up to `.git` root were verified clear.
    Clear,
}

impl SentinelCheck {
    /// Return a human-readable offline reason if this check enforces zero-egress.
    pub(crate) fn offline_reason(&self) -> Option<String> {
        match self {
            Self::Found(path) => Some(format!(
                "offline mode: zero-egress sentinel found at {}",
                path.display()
            )),
            Self::Indeterminate { path, reason } => Some(format!(
                "offline mode (fail-closed): cannot verify zero-egress boundary at {}: {reason}",
                path.display()
            )),
            Self::Clear => None,
        }
    }
}

/// Enforce shared zero-egress offline controls before any DNS resolution or HTTP execution.
pub(crate) fn check_egress_allowed() -> Result<(), String> {
    check_egress_allowed_with(|name| std::env::var_os(name), std::env::current_dir())
}

/// Injectable variant of `check_egress_allowed` for deterministic unit testing.
pub(crate) fn check_egress_allowed_with<F>(
    env_lookup: F,
    cwd_result: io::Result<PathBuf>,
) -> Result<(), String>
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(reason) = offline_env_reason_with_env(&env_lookup) {
        return Err(reason);
    }
    let cwd = cwd_result
        .map_err(|err| format!("offline mode (fail-closed): failed to read current_dir: {err}"))?;
    if let Some(reason) = check_no_egress_sentinel(&cwd).offline_reason() {
        return Err(reason);
    }
    if let Some(pwd_os) = env_lookup("PWD")
        && !pwd_os.is_empty()
    {
        if pwd_os.to_str().is_none() {
            return Err("offline mode (fail-closed): PWD is not valid UTF-8".to_owned());
        }
        let pwd = PathBuf::from(pwd_os);
        if !pwd.is_absolute() {
            return Err(format!(
                "offline mode (fail-closed): cannot verify relative PWD {}",
                pwd.display()
            ));
        }
        match compare_directories(&pwd, &cwd) {
            DirCompare::Same => {
                if let Some(reason) = check_no_egress_sentinel(&pwd).offline_reason() {
                    return Err(reason);
                }
            }
            DirCompare::Different => {}
            DirCompare::Indeterminate(reason) => {
                return Err(format!(
                    "offline mode (fail-closed): cannot verify PWD {}: {reason}",
                    pwd.display()
                ));
            }
        }
    }
    Ok(())
}

/// Return `true` when an environment flag value represents an enabled boolean (`1`, `true`, `yes`, `on`),
/// matching `engram-reflex`'s `is_truthy_flag` semantics.
pub(crate) fn is_truthy_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Return a human-readable reason if an offline environment variable is enabled or non-UTF-8.
pub(crate) fn offline_env_reason_with_env<F>(env_lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<OsString>,
{
    for var in [DECIDE_OFFLINE_ENV, ENGRAM_RERANK_OFFLINE_ENV] {
        let Some(raw_os) = env_lookup(var) else {
            continue;
        };
        let Some(raw) = raw_os.to_str() else {
            return Some(format!(
                "offline mode (fail-closed): {var} is not valid UTF-8"
            ));
        };
        if is_truthy_flag(raw) {
            return Some(format!("offline mode enabled via {var}=1"));
        }
    }
    None
}

/// Check BOTH OS-accurate component-by-component resolved ancestry (following symlinks
/// before collapsing `..`) AND lexical ancestry of `start_path` for `.engram/no-egress`,
/// stopping at `.git` root and failing closed on indeterminate filesystem errors.
pub(crate) fn check_no_egress_sentinel(start_path: &Path) -> SentinelCheck {
    let raw_abs = if start_path.is_absolute() {
        start_path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(start_path),
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: start_path.to_path_buf(),
                    reason: format!("failed to read current_dir: {err}"),
                };
            }
        }
    };

    let lexical = normalize_lexical(&raw_abs);
    match walk_ancestors_for_sentinel(&lexical) {
        SentinelCheck::Clear => {}
        triggered => return triggered,
    }

    let mut hops = 0usize;
    let mut visited_points = Vec::new();
    let fs_resolved = match resolve_fs_aware(&raw_abs, &mut hops, &mut visited_points) {
        Ok(resolved) => resolved,
        Err((path, reason)) => return SentinelCheck::Indeterminate { path, reason },
    };

    for candidate in visited_points
        .into_iter()
        .chain(std::iter::once(fs_resolved))
    {
        match walk_ancestors_for_sentinel(&candidate) {
            SentinelCheck::Clear => {}
            triggered => return triggered,
        }
    }

    SentinelCheck::Clear
}

fn resolve_fs_aware(
    path: &Path,
    hops: &mut usize,
    visited: &mut Vec<PathBuf>,
) -> Result<PathBuf, (PathBuf, String)> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.as_os_str().is_empty() {
                    visited.push(cur.clone());
                }
                let _ = cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                cur = resolve_normal_component(cur, hops, visited)?;
            }
        }
    }
    Ok(cur)
}

fn resolve_normal_component(
    cur: PathBuf,
    hops: &mut usize,
    visited: &mut Vec<PathBuf>,
) -> Result<PathBuf, (PathBuf, String)> {
    match fs::symlink_metadata(&cur) {
        Ok(meta) if meta.file_type().is_symlink() => {
            *hops += 1;
            if *hops > MAX_SYMLINK_HOPS {
                return Err((cur, "symlink loop detected (too many hops)".to_owned()));
            }
            visited.push(cur.clone());
            let target = fs::read_link(&cur)
                .map_err(|err| (cur.clone(), format!("read_link failed: {err}")))?;
            let next_path = if target.is_absolute() {
                target
            } else {
                cur.parent().unwrap_or_else(|| Path::new("")).join(target)
            };
            let resolved = resolve_fs_aware(&next_path, hops, visited)?;
            visited.push(resolved.clone());
            Ok(resolved)
        }
        Ok(_) => Ok(cur),
        Err(err) if is_absent_error(&err) => Ok(cur),
        Err(err) => Err((cur, err.to_string())),
    }
}

fn walk_ancestors_for_sentinel(start: &Path) -> SentinelCheck {
    for dir in start.ancestors() {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let dir_is_symlink = match fs::symlink_metadata(dir) {
            Ok(meta) => meta.file_type().is_symlink(),
            Err(err) if is_absent_error(&err) => false,
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: dir.to_path_buf(),
                    reason: err.to_string(),
                };
            }
        };
        let sentinel = dir.join(".engram").join("no-egress");
        match fs::symlink_metadata(&sentinel) {
            Ok(_) => return SentinelCheck::Found(sentinel),
            Err(err) if is_absent_error(&err) => {}
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: sentinel,
                    reason: err.to_string(),
                };
            }
        }

        if dir_is_symlink {
            continue;
        }
        let git_marker = dir.join(".git");
        match fs::symlink_metadata(&git_marker) {
            Ok(_) => break,
            Err(err) if is_absent_error(&err) => {}
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: git_marker,
                    reason: err.to_string(),
                };
            }
        }
    }
    SentinelCheck::Clear
}

fn is_absent_error(err: &io::Error) -> bool {
    matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum DirCompare {
    Same,
    Different,
    Indeterminate(String),
}

fn compare_directories(pwd: &Path, cwd: &Path) -> DirCompare {
    let mp = match fs::metadata(pwd) {
        Ok(m) => m,
        Err(err) => return DirCompare::Indeterminate(format!("metadata failed: {err}")),
    };
    if !mp.is_dir() {
        return DirCompare::Indeterminate("path is not a directory".to_owned());
    }
    let mc = match fs::metadata(cwd) {
        Ok(m) => m,
        Err(err) => {
            return DirCompare::Indeterminate(format!(
                "metadata failed for current_dir {}: {err}",
                cwd.display()
            ));
        }
    };
    if !mc.is_dir() {
        return DirCompare::Indeterminate(format!(
            "current_dir {} is not a directory",
            cwd.display()
        ));
    }
    compare_verified_dirs(pwd, &mp, cwd, &mc)
}

#[cfg(unix)]
fn compare_verified_dirs(
    _pwd: &Path,
    mp: &fs::Metadata,
    _cwd: &Path,
    mc: &fs::Metadata,
) -> DirCompare {
    use std::os::unix::fs::MetadataExt;
    if mp.dev() == mc.dev() && mp.ino() == mc.ino() {
        DirCompare::Same
    } else {
        DirCompare::Different
    }
}

#[cfg(not(unix))]
fn compare_verified_dirs(
    pwd: &Path,
    _mp: &fs::Metadata,
    cwd: &Path,
    _mc: &fs::Metadata,
) -> DirCompare {
    compare_by_canonicalize(pwd, cwd)
}

#[cfg(any(not(unix), test))]
fn compare_by_canonicalize(pwd: &Path, cwd: &Path) -> DirCompare {
    let cp = match fs::canonicalize(pwd) {
        Ok(p) => p,
        Err(err) => return DirCompare::Indeterminate(format!("canonicalize failed: {err}")),
    };
    let cc = match fs::canonicalize(cwd) {
        Ok(p) => p,
        Err(err) => {
            return DirCompare::Indeterminate(format!(
                "canonicalize failed for current_dir {}: {err}",
                cwd.display()
            ));
        }
    };
    if cp == cc {
        DirCompare::Same
    } else {
        DirCompare::Different
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn truthy_and_falsy_offline_env_values_match_engram_reflex() {
        for truthy in ["1", "true", "TRUE", " yes ", "On", "\t1\n"] {
            assert!(is_truthy_flag(truthy), "expected truthy: {truthy:?}");
            let reason = offline_env_reason_with_env(|name| {
                (name == DECIDE_OFFLINE_ENV).then(|| OsString::from(truthy))
            });
            assert_eq!(
                reason.as_deref(),
                Some("offline mode enabled via DECIDE_OFFLINE=1")
            );
        }

        let alias_reason = offline_env_reason_with_env(|name| {
            (name == ENGRAM_RERANK_OFFLINE_ENV).then(|| OsString::from("true"))
        });
        assert_eq!(
            alias_reason.as_deref(),
            Some("offline mode enabled via ENGRAM_RERANK_OFFLINE=1")
        );

        for falsy in ["", "   ", "0", "false", "FALSE", "no", "off", "enabled"] {
            assert!(!is_truthy_flag(falsy), "expected falsy: {falsy:?}");
            let reason = offline_env_reason_with_env(|name| {
                (name == DECIDE_OFFLINE_ENV).then(|| OsString::from(falsy))
            });
            assert!(
                reason.is_none(),
                "unexpected offline for {falsy:?}: {reason:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_offline_env_fails_closed() {
        use std::os::unix::ffi::OsStringExt;
        let reason = offline_env_reason_with_env(|name| {
            (name == DECIDE_OFFLINE_ENV).then(|| OsString::from_vec(vec![0xff]))
        })
        .expect("non-UTF-8 env var must fail closed");
        assert!(reason.contains("fail-closed") && reason.contains(DECIDE_OFFLINE_ENV));
    }

    #[test]
    fn sentinel_walks_ancestors_and_respects_git_root_boundaries() {
        let tmp = TempDir::new().expect("tempdir");
        let outer = tmp.path().join("outer");
        let nested = outer.join("crates/sub");
        fs::create_dir_all(outer.join(".git")).expect("outer .git");
        fs::create_dir_all(outer.join(".engram")).expect("outer .engram");
        fs::write(outer.join(".engram/no-egress"), "").expect("sentinel");
        fs::create_dir_all(&nested).expect("nested");

        assert!(matches!(
            check_no_egress_sentinel(&outer),
            SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
        ));
        assert!(matches!(
            check_no_egress_sentinel(&nested),
            SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
        ));

        let child_repo = outer.join("independent-repo");
        let child_sub = child_repo.join("src");
        fs::create_dir_all(child_repo.join(".git")).expect("child .git");
        fs::create_dir_all(&child_sub).expect("child src");
        assert_eq!(check_no_egress_sentinel(&child_sub), SentinelCheck::Clear);

        // Without any .git marker between subdir and ancestor sentinel, walk reaches ancestor.
        let plain_root = tmp.path().join("plain-root");
        let plain_deep = plain_root.join("a/b/c");
        fs::create_dir_all(plain_root.join(".engram")).expect("plain .engram");
        fs::write(plain_root.join(".engram/no-egress"), "").expect("plain sentinel");
        fs::create_dir_all(&plain_deep).expect("plain deep");
        assert!(matches!(
            check_no_egress_sentinel(&plain_deep),
            SentinelCheck::Found(_)
        ));
    }

    #[test]
    fn missing_cwd_fails_closed() {
        let err = check_egress_allowed_with(
            |_| None,
            Err(io::Error::new(ErrorKind::NotFound, "cwd removed")),
        )
        .expect_err("missing CWD must fail closed");
        assert!(err.contains("fail-closed") && err.contains("current_dir"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_loops_and_unreadable_engram_dir_fail_closed() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new().expect("tempdir");
        let open = tmp.path().join("open");
        let protected = tmp.path().join("protected");
        let prot_sub = protected.join("sub");
        fs::create_dir_all(open.join(".git")).expect("open .git");
        fs::create_dir_all(protected.join(".git")).expect("prot .git");
        fs::create_dir_all(protected.join(".engram")).expect("prot .engram");
        fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
        fs::create_dir_all(&prot_sub).expect("prot sub");

        // Symlink inside protected repo pointing outward (even to a repo with its own `.git`
        // or deeper nested `.git`) -> lexical + visited-point ancestry catches it.
        let nested_open = open.join("nested-repo/src");
        fs::create_dir_all(open.join("nested-repo/.git")).expect("nested .git");
        fs::create_dir_all(&nested_open).expect("nested src");
        let link_out = protected.join("link-out");
        symlink(&open, &link_out).expect("symlink out");
        assert!(matches!(
            check_no_egress_sentinel(&link_out),
            SentinelCheck::Found(_)
        ));
        assert!(matches!(
            check_no_egress_sentinel(&link_out.join("nested-repo/src")),
            SentinelCheck::Found(_)
        ));

        // Symlink outside pointing into protected repo with `..` after symlink -> OS-aware resolution catches it.
        let link_in = open.join("link-in");
        symlink(&prot_sub, &link_in).expect("symlink in");
        let via_parent = link_in.join("..").join("sibling");
        assert!(matches!(
            check_no_egress_sentinel(&via_parent),
            SentinelCheck::Found(_)
        ));

        // Dangling symlink named `no-egress` still triggers Found via symlink_metadata.
        let dangling_repo = tmp.path().join("dangling");
        fs::create_dir_all(dangling_repo.join(".engram")).expect("dangling .engram");
        symlink(
            "/nonexistent/target",
            dangling_repo.join(".engram/no-egress"),
        )
        .expect("dangling symlink");
        assert!(matches!(
            check_no_egress_sentinel(&dangling_repo),
            SentinelCheck::Found(_)
        ));

        // Symlink loop -> Indeterminate (fail-closed).
        let loop_a = tmp.path().join("loop-a");
        let loop_b = tmp.path().join("loop-b");
        symlink(&loop_b, &loop_a).expect("loop a");
        symlink(&loop_a, &loop_b).expect("loop b");
        assert!(matches!(
            check_no_egress_sentinel(&loop_a),
            SentinelCheck::Indeterminate { .. }
        ));

        // Mode 0o000 `.engram` directory -> Indeterminate on non-root.
        let locked_repo = tmp.path().join("locked");
        let locked_engram = locked_repo.join(".engram");
        fs::create_dir_all(&locked_engram).expect("locked .engram");
        fs::set_permissions(&locked_engram, fs::Permissions::from_mode(0o000)).expect("chmod 0");
        let check = check_no_egress_sentinel(&locked_repo);
        fs::set_permissions(&locked_engram, fs::Permissions::from_mode(0o755)).expect("restore");
        if std::env::var("USER").as_deref() != Ok("root") {
            assert!(
                matches!(check, SentinelCheck::Indeterminate { .. }),
                "expected Indeterminate on EACCES, got {check:?}"
            );
        }
    }

    #[test]
    fn pwd_validation_and_canonicalize_compare_fail_closed_cross_platform() {
        let tmp = TempDir::new().expect("tempdir");
        let open = tmp.path().join("open");
        let other_open = tmp.path().join("other-open");
        let protected = tmp.path().join("protected");
        let regular_file = tmp.path().join("plain-file");
        fs::create_dir_all(open.join(".git")).expect("open .git");
        fs::create_dir_all(other_open.join(".git")).expect("other .git");
        fs::create_dir_all(protected.join(".git")).expect("prot .git");
        fs::create_dir_all(protected.join(".engram")).expect("prot .engram");
        fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
        fs::write(&regular_file, "x").expect("regular file");

        // Empty PWD and stale PWD pointing elsewhere do not falsely block.
        assert!(
            check_egress_allowed_with(
                |name| (name == "PWD").then(|| OsString::from("")),
                Ok(other_open.clone()),
            )
            .is_ok()
        );
        assert!(
            check_egress_allowed_with(
                |name| (name == "PWD").then(|| protected.as_os_str().to_os_string()),
                Ok(other_open.clone()),
            )
            .is_ok()
        );

        // Relative, nonexistent, and regular-file PWD fail closed on ALL targets.
        let missing = tmp.path().join("does-not-exist-pwd");
        for bad_pwd in [
            OsString::from("relative/pwd"),
            missing.as_os_str().to_os_string(),
            regular_file.as_os_str().to_os_string(),
        ] {
            let err = check_egress_allowed_with(
                |name| (name == "PWD").then(|| bad_pwd.clone()),
                Ok(other_open.clone()),
            )
            .expect_err("indeterminate PWD must fail closed");
            assert!(
                err.contains("fail-closed") && err.contains("PWD"),
                "bad_pwd={bad_pwd:?}: {err}"
            );
        }

        // Canonicalize comparison path (used on non-Unix/Windows) matches Same/Different/Indeterminate.
        assert_eq!(compare_by_canonicalize(&open, &open), DirCompare::Same);
        assert_eq!(
            compare_by_canonicalize(&open, &other_open),
            DirCompare::Different
        );
        assert!(matches!(
            compare_by_canonicalize(&missing, &open),
            DirCompare::Indeterminate(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn pwd_symlink_and_non_utf8_fail_closed() {
        use std::os::unix::{ffi::OsStringExt, fs::symlink};

        let tmp = TempDir::new().expect("tempdir");
        let open = tmp.path().join("open");
        let other_open = tmp.path().join("other-open");
        let protected = tmp.path().join("protected");
        fs::create_dir_all(open.join(".git")).expect("open .git");
        fs::create_dir_all(other_open.join(".git")).expect("other .git");
        fs::create_dir_all(protected.join(".git")).expect("prot .git");
        fs::create_dir_all(protected.join(".engram")).expect("prot .engram");
        fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");

        let link_out = protected.join("link-open");
        symlink(&open, &link_out).expect("symlink");

        // Canonicalize comparison also sees symlinked PWD == CWD.
        assert_eq!(compare_by_canonicalize(&link_out, &open), DirCompare::Same);

        // Active PWD through protected symlink to `open` MUST block.
        let blocked = check_egress_allowed_with(
            |name| (name == "PWD").then(|| link_out.as_os_str().to_os_string()),
            Ok(open.clone()),
        )
        .expect_err("PWD via protected symlink must block");
        assert!(blocked.contains("no-egress"), "{blocked}");

        // Non-UTF-8 and symlink-loop PWD MUST fail closed.
        let loop_a = tmp.path().join("pwd-loop-a");
        let loop_b = tmp.path().join("pwd-loop-b");
        symlink(&loop_b, &loop_a).expect("loop a");
        symlink(&loop_a, &loop_b).expect("loop b");
        assert!(matches!(
            compare_by_canonicalize(&loop_a, &open),
            DirCompare::Indeterminate(_)
        ));
        for bad_pwd in [
            OsString::from_vec(vec![0xff]),
            loop_a.as_os_str().to_os_string(),
        ] {
            let err = check_egress_allowed_with(
                |name| (name == "PWD").then(|| bad_pwd.clone()),
                Ok(other_open.clone()),
            )
            .expect_err("non-UTF-8 or loop PWD must fail closed");
            assert!(
                err.contains("fail-closed") && err.contains("PWD"),
                "bad_pwd={bad_pwd:?}: {err}"
            );
        }
    }
}
