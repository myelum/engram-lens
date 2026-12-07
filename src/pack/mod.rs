//! Deterministic AST-folded context packer (`engram-lens pack`).
//!
//! 100% offline, zero-ML, zero-network: emits full target symbols while folding sibling items
//! and caller files to exact 1-line tree-sitter signatures under a strict token budget.

mod args;
mod budget;
mod fold;
mod fold_js;
mod fold_py;
mod fold_rust;
mod sig;
mod trivia;

pub(crate) use args::PackArgs;

use crate::read::open_regular;
use args::PackFormat;
use budget::{PackedSection, assemble_within_budget, render_json};
use fold::{FileMode, check_deadline, pack_file};
use std::{
    collections::BTreeSet,
    env,
    io::{self, Read},
    path::{Path, PathBuf},
    time::Instant,
};

const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;

struct TargetPlan {
    canon: PathBuf,
    display: String,
    whole_file: bool,
    symbols: BTreeSet<String>,
}

struct CallerPlan {
    canon: PathBuf,
    display: String,
}

/// Run `engram-lens pack` in-process with root confinement, AST folding, and strict token budget.
pub(crate) fn run(args: &PackArgs, deadline: Instant) -> io::Result<String> {
    check_deadline(deadline)?;
    if args.targets.is_empty() && args.callers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at least one --target or --caller path is required",
        ));
    }

    let explicit_root = match &args.root {
        Some(dir) => {
            let canon = dir
                .canonicalize()
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?;
            if !canon.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("{}: --root must be a directory", dir.display()),
                ));
            }
            Some(canon)
        }
        None => None,
    };
    let cwd = env::current_dir()?.canonicalize()?;
    let (target_plans, caller_plans) = build_plans(args, explicit_root.as_deref(), &cwd, deadline)?;

    let mut raw_bytes = 0usize;
    let mut target_sections = Vec::with_capacity(target_plans.len());
    for plan in target_plans {
        let source = read_source(&plan.canon, deadline)?;
        raw_bytes = raw_bytes.saturating_add(source.len());
        let emitted = if !plan.symbols.is_empty() {
            let checked = pack_file(
                &plan.display,
                &plan.canon,
                &source,
                FileMode::TargetSymbols(&plan.symbols),
                deadline,
            )?;
            for wanted in &plan.symbols {
                if !checked.found_symbols.contains(wanted) {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("symbol '{wanted}' not found in {}", plan.display),
                    ));
                }
            }
            if plan.whole_file {
                pack_file(
                    &plan.display,
                    &plan.canon,
                    &source,
                    FileMode::FullFile,
                    deadline,
                )?
            } else {
                checked
            }
        } else {
            pack_file(
                &plan.display,
                &plan.canon,
                &source,
                FileMode::FullFile,
                deadline,
            )?
        };
        target_sections.push(PackedSection {
            display: plan.display,
            language: emitted.language.as_str(),
            symbols: plan.symbols.into_iter().collect(),
            raw_bytes: source.len(),
            blocks: emitted.blocks,
        });
    }

    let mut caller_sections = Vec::with_capacity(caller_plans.len());
    for plan in caller_plans {
        let source = read_source(&plan.canon, deadline)?;
        raw_bytes = raw_bytes.saturating_add(source.len());
        let folded = pack_file(
            &plan.display,
            &plan.canon,
            &source,
            FileMode::FoldAll,
            deadline,
        )?;
        caller_sections.push(PackedSection {
            display: plan.display,
            language: folded.language.as_str(),
            symbols: Vec::new(),
            raw_bytes: source.len(),
            blocks: folded.blocks,
        });
    }

    check_deadline(deadline)?;
    let outcome = assemble_within_budget(
        target_sections,
        caller_sections,
        raw_bytes,
        args.budget_tokens as usize,
    );
    Ok(match args.format {
        PackFormat::Text => outcome.text,
        PackFormat::Json => render_json(&outcome),
    })
}

fn build_plans(
    args: &PackArgs,
    explicit_root: Option<&Path>,
    cwd: &Path,
    deadline: Instant,
) -> io::Result<(Vec<TargetPlan>, Vec<CallerPlan>)> {
    let mut targets: Vec<TargetPlan> = Vec::new();
    for spec in &args.targets {
        check_deadline(deadline)?;
        let (canon, display, symbol) = if spec.symbol.is_some()
            && let Ok((raw_canon, raw_display)) =
                resolve_path(Path::new(&spec.raw), explicit_root, cwd)
            && raw_canon.is_file()
        {
            (raw_canon, raw_display, None)
        } else {
            let (c, d) = resolve_path(&spec.path, explicit_root, cwd)?;
            (c, d, spec.symbol.as_deref())
        };
        if let Some(existing) = targets.iter_mut().find(|t| t.canon == canon) {
            match symbol {
                Some(sym) => {
                    existing.symbols.insert(sym.to_owned());
                }
                None => {
                    existing.whole_file = true;
                }
            }
        } else {
            let mut symbols = BTreeSet::new();
            let whole_file = match symbol {
                Some(sym) => {
                    symbols.insert(sym.to_owned());
                    false
                }
                None => true,
            };
            targets.push(TargetPlan {
                canon,
                display,
                whole_file,
                symbols,
            });
        }
    }

    let mut callers: Vec<CallerPlan> = Vec::new();
    for path in &args.callers {
        check_deadline(deadline)?;
        let (canon, display) = resolve_path(path, explicit_root, cwd)?;
        if targets.iter().any(|t| t.canon == canon) || callers.iter().any(|c| c.canon == canon) {
            continue;
        }
        callers.push(CallerPlan { canon, display });
    }
    Ok((targets, callers))
}

fn resolve_path(
    raw: &Path,
    explicit_root: Option<&Path>,
    cwd: &Path,
) -> io::Result<(PathBuf, String)> {
    let root = explicit_root.unwrap_or(cwd);
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        root.join(raw)
    };
    let canon = candidate
        .canonicalize()
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", raw.display())))?;
    if !canon.starts_with(root) {
        let scope = if explicit_root.is_some() {
            "--root"
        } else {
            "working directory"
        };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: path resolves outside {scope}", raw.display()),
        ));
    }
    let display = canon.strip_prefix(root).map_or_else(
        |_| canon.to_string_lossy().replace('\\', "/"),
        |rel| rel.to_string_lossy().replace('\\', "/"),
    );
    Ok((canon, display))
}

fn read_source(canon: &Path, deadline: Instant) -> io::Result<String> {
    check_deadline(deadline)?;
    let file = open_regular(canon)?;
    let mut buf = Vec::new();
    file.take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SOURCE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: file exceeds {} MiB pack limit",
                canon.display(),
                MAX_SOURCE_BYTES / (1024 * 1024)
            ),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: input must be valid UTF-8", canon.display()),
        )
    })
}
