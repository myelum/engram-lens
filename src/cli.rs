//! Typed arguments and explicit backend commands for inspection and Cargo checks.

use crate::{
    ci_slice::CiSliceArgs,
    doctor::{self, AST_GREP_CANDIDATES, DoctorArgs, FD_CANDIDATES, JSON_CANDIDATES},
    http::HttpProbe,
    pack::PackArgs,
    pdf::{self, PdfText},
    read::ReadArgs,
};
use clap::{Args, Parser, Subcommand, ValueEnum, value_parser};
use std::{
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Parser)]
#[command(version, about)]
pub(crate) struct Cli {
    /// Maximum bytes retained separately for stdout and stderr (default: 12000, or 24000 for ci-slice).
    #[arg(long, global = true, value_parser = value_parser!(u32).range(1..=1_048_576))]
    pub max_bytes: Option<u32>,
    /// Maximum lines retained separately for stdout and stderr (default: 100, or 250 for ci-slice, max 250).
    #[arg(long, global = true, value_parser = value_parser!(u32).range(1..=10_000))]
    pub max_lines: Option<u32>,
    /// Deadline in milliseconds (default: 10000 for inspection, 120000 for Cargo).
    #[arg(long, global = true, value_parser = value_parser!(u64).range(1..=1_800_000))]
    pub timeout_ms: Option<u64>,
    #[command(subcommand)]
    pub action: Action,
}

/// Supported inspection operations; none forward arbitrary backend flags.
#[derive(Subcommand)]
pub(crate) enum Action {
    /// Search text with ripgrep; defaults to the current directory.
    Search(Search),
    /// Check backend tool availability, fallbacks, and OS capabilities.
    Doctor(DoctorArgs),
    /// Slice a CI, compiler, or test log into a bounded failure window (`ir.v1`).
    CiSlice(CiSliceArgs),
    /// Pack full target symbols and AST-folded caller signatures within a token budget.
    Pack(PackArgs),
    /// Read numbered line ranges from one or more regular files.
    Read(ReadArgs),
    /// Find paths with fd (or fdfind); defaults to all visible paths below the current directory.
    Files(Files),
    /// Show a bounded directory tree with eza.
    Tree {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Summarize disk usage with dust.
    Disk {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Count code by language with tokei.
    Loc {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Search source structure with ast-grep (or sg; no rewriting).
    Ast {
        #[arg(long)]
        lang: String,
        pattern: String,
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Select JSON values with jaq (or jq); reads stdin if no file is supplied.
    Json {
        #[arg(short, long)]
        raw: bool,
        #[arg(short = 'e', long)]
        exit_status: bool,
        filter: String,
        path: Option<PathBuf>,
    },
    /// Compare files structurally with difftastic.
    Diff { old: PathBuf, new: PathBuf },
    /// Preview an sd substitution without writing the file.
    ReplacePreview {
        #[arg(short = 'F', long)]
        fixed: bool,
        find: String,
        replace: String,
        path: PathBuf,
    },
    /// Inspect a trusted Git repository without updating its index.
    GitState {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, value_enum, default_value = "status")]
        mode: GitMode,
    },
    /// Show metadata for a local PDF (Poppler).
    PdfInfo { path: PathBuf },
    /// Extract a bounded range of numbered PDF pages (Poppler, no OCR).
    PdfText(PdfText),
    /// Perform an explicit GET or HEAD with curl and report HTTP status separately.
    HttpProbe(HttpProbe),
    /// Run a fixed Cargo recipe and keep the last diagnostics (Linux only).
    RunCheck {
        recipe: Recipe,
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
}

/// Text matching options intentionally shared across the four result modes.
#[derive(Args)]
pub(crate) struct Search {
    pattern: String,
    paths: Vec<PathBuf>,
    #[arg(long, conflicts_with = "paths")]
    pub stdin: bool,
    #[arg(short = 'F', long)]
    fixed: bool,
    #[arg(short = 'i', long)]
    ignore_case: bool,
    #[arg(long)]
    hidden: bool,
    #[arg(long)]
    no_ignore: bool,
    #[arg(long)]
    glob: Vec<String>,
    #[arg(long, value_enum, default_value = "matches")]
    mode: SearchMode,
}

#[derive(Clone, Copy, ValueEnum)]
enum SearchMode {
    Matches,
    Files,
    Count,
    Exists,
}

/// Read-only Git views, without arbitrary Git subcommands or flags.
#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum GitMode {
    Status,
    Diff,
    Staged,
    Worktrees,
}

/// Cargo subcommands that engram-lens can run in a trusted, explicitly selected project.
#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Recipe {
    Check,
    Test,
    Build,
    Clippy,
}

impl Recipe {
    fn name(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Test => "test",
            Self::Build => "build",
            Self::Clippy => "clippy",
        }
    }

    fn command(self, path: &Path) -> io::Result<Command> {
        let path = path.canonicalize()?;
        if !path.join("Cargo.toml").is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--path must contain Cargo.toml",
            ));
        }
        let mut cmd = Command::new("cargo");
        cmd.current_dir(path)
            .args([self.name(), "--locked", "--offline"]);
        Ok(cmd)
    }
}

impl GitMode {
    fn command(self, path: &Path) -> Command {
        let mut cmd = Command::new("git");
        cmd.args([
            "--no-pager",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-C",
        ])
        .arg(path);
        cmd.env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_TERMINAL_PROMPT", "0");
        for name in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
        ] {
            cmd.env_remove(name);
        }
        match self {
            Self::Status => cmd.args(["status", "--porcelain=v2", "--branch"]),
            Self::Diff | Self::Staged => {
                cmd.args([
                    "diff",
                    "--stat",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                ]);
                if matches!(self, Self::Staged) {
                    cmd.arg("--cached");
                }
                cmd.arg("--")
            }
            Self::Worktrees => cmd.args(["worktree", "list", "--porcelain"]),
        };
        cmd
    }
}

/// fd filters; choose regex by default or opt in to glob syntax.
#[derive(Args)]
pub(crate) struct Files {
    #[arg(default_value = ".")]
    pattern: String,
    roots: Vec<PathBuf>,
    #[arg(long)]
    glob: bool,
    #[arg(long)]
    hidden: bool,
    #[arg(long)]
    no_ignore: bool,
}

impl Action {
    /// Only explicit stream commands may inherit the caller's input.
    pub fn inherits_stdin(&self) -> bool {
        matches!(self, Self::Search(search) if search.stdin)
            || matches!(self, Self::Json { path: None, .. })
            || matches!(self, Self::CiSlice(args) if args.reads_stdin())
    }

    /// Build a backend command as an argument vector, never as shell source.
    pub fn backend(&self) -> io::Result<Command> {
        let cmd = match self {
            Self::Search(search) => search.command(),
            Self::Files(files) => files.command()?,
            Self::Tree { path } => at_path(
                "eza",
                &["--color=never", "--tree", "--level=2", "--git-ignore"],
                path,
            ),
            Self::Disk { path } => at_path(
                "dust",
                &[
                    "--no-progress",
                    "--ignore-hidden",
                    "--depth",
                    "2",
                    "--number-of-lines",
                    "30",
                ],
                path,
            ),
            Self::Loc { path } => at_path("tokei", &[], path),
            Self::Ast {
                lang,
                pattern,
                path,
            } => at_path(
                doctor::resolve_backend(AST_GREP_CANDIDATES),
                &[
                    "run",
                    "--custom-languages=ignore",
                    "--color=never",
                    &format!("--lang={lang}"),
                    &format!("--pattern={pattern}"),
                ],
                path,
            ),
            Self::Json {
                raw,
                exit_status,
                filter,
                path,
            } => {
                let mut cmd = Command::new(doctor::resolve_backend(JSON_CANDIDATES));
                cmd.args(["--monochrome-output", "--compact-output"]);
                if *raw {
                    cmd.arg("--raw-output");
                }
                if *exit_status {
                    cmd.arg("--exit-status");
                }
                cmd.arg("--").arg(filter).args(path);
                cmd
            }
            Self::Diff { old, new } => {
                let mut cmd = at_path(
                    "difft",
                    &[
                        "--color=never",
                        "--display=inline",
                        "--skip-unchanged",
                        "--exit-code",
                    ],
                    old,
                );
                cmd.arg(new);
                cmd
            }
            Self::ReplacePreview {
                fixed,
                find,
                replace,
                path,
            } => {
                let mut cmd = Command::new("sd");
                cmd.arg("--preview");
                if *fixed {
                    cmd.arg("--fixed-strings");
                }
                cmd.arg("--").args([find, replace]).arg(path);
                cmd
            }
            Self::GitState { path, mode } => mode.command(path),
            Self::RunCheck { recipe, path } => recipe.command(path)?,
            Self::PdfInfo { path } => pdf::info(path)?,
            Self::PdfText(args) => args.command()?,
            Self::Read(_)
            | Self::HttpProbe(_)
            | Self::Doctor(_)
            | Self::CiSlice(_)
            | Self::Pack(_) => {
                return Err(io::Error::other("action requires specialized preparation"));
            }
        };
        Ok(cmd)
    }
}

fn at_path(bin: impl AsRef<OsStr>, flags: &[&str], path: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.args(flags).arg("--").arg(path);
    cmd
}

impl Search {
    fn command(&self) -> Command {
        let mut cmd = Command::new("rg");
        cmd.args([
            "--no-config",
            "--color=never",
            "--no-heading",
            "--line-number",
        ]);
        for (on, flag) in [
            (self.fixed, "--fixed-strings"),
            (self.ignore_case, "--ignore-case"),
            (self.hidden, "--hidden"),
            (self.no_ignore, "--no-ignore"),
        ] {
            if on {
                cmd.arg(flag);
            }
        }
        for glob in &self.glob {
            cmd.arg(format!("--glob={glob}"));
        }
        match self.mode {
            SearchMode::Matches => {}
            SearchMode::Files => {
                cmd.arg("--files-with-matches");
            }
            SearchMode::Count => {
                cmd.arg("--count");
            }
            SearchMode::Exists => {
                cmd.arg("--quiet");
            }
        }
        cmd.arg("--").arg(&self.pattern);
        if self.stdin {
            cmd.arg("-");
        } else if self.paths.is_empty() {
            cmd.arg(".");
        } else {
            cmd.args(&self.paths);
        }
        cmd
    }
}

impl Files {
    fn command(&self) -> io::Result<Command> {
        let mut cmd = Command::new(doctor::resolve_backend(FD_CANDIDATES));
        cmd.args(["--color=never", "--no-follow"]);
        for (on, flag) in [
            (self.glob, "--glob"),
            (self.hidden, "--hidden"),
            (self.no_ignore, "--no-ignore"),
        ] {
            if on {
                cmd.arg(flag);
            }
        }
        for root in &self.roots {
            if !root.metadata()?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("{} is not a directory", root.display()),
                ));
            }
        }
        let pattern = if self.glob && self.pattern == "." {
            "*"
        } else {
            &self.pattern
        };
        cmd.arg("--").arg(pattern).args(&self.roots);
        Ok(cmd)
    }
}
