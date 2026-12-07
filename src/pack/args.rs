//! CLI arguments and target specification parsing for `engram-lens pack`.

use clap::{Args, ValueEnum, value_parser};
use std::{path::PathBuf, str::FromStr};

pub(crate) const DEFAULT_BUDGET_TOKENS: u32 = 2_500;

/// Pack target symbols and AST-folded caller signatures within a deterministic token budget.
#[derive(Args)]
pub(crate) struct PackArgs {
    /// Target file (`path`) or target symbol (`path:symbol`); repeatable.
    #[arg(long = "target", alias = "targets", value_name = "PATH[:SYMBOL]")]
    pub targets: Vec<TargetSpec>,
    /// Caller file whose items are folded to 1-line AST signatures; repeatable.
    #[arg(long = "caller", alias = "callers", value_name = "PATH")]
    pub callers: Vec<PathBuf>,
    /// Strict token budget (`ceil(bytes / 4)`); targets have priority over callers.
    #[arg(
        long = "budget-tokens",
        default_value_t = DEFAULT_BUDGET_TOKENS,
        value_parser = value_parser!(u32).range(1..=1_000_000),
    )]
    pub budget_tokens: u32,
    /// Output format: plain text (`text`) or structured JSON (`json`).
    #[arg(long, value_enum, default_value = "text")]
    pub format: PackFormat,
    /// Optional workspace root directory; rejects traversal and symlink escapes outside it.
    #[arg(long, value_name = "DIR")]
    pub root: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum PackFormat {
    Text,
    Json,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetSpec {
    pub raw: String,
    pub path: PathBuf,
    pub symbol: Option<String>,
}

impl FromStr for TargetSpec {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if raw.is_empty() {
            return Err("target specification cannot be empty".to_owned());
        }
        // Only split on a single `:` (not `::`) occurring after the last path separator so
        // Windows drive/verbatim prefixes (`C:\`, `\\?\C:\`), colon-containing directories
        // (`dir:v1/lib.rs:foo`), and 1-char Unix filenames (`a:foo`, `a:Engine::start`) all parse cleanly.
        let search_from = raw.rfind(['/', '\\']).map_or(0, |idx| idx + 1);
        let Some(rel_colon) = find_last_single_colon(&raw[search_from..]) else {
            return Ok(Self {
                raw: raw.to_owned(),
                path: PathBuf::from(raw),
                symbol: None,
            });
        };
        let colon = search_from + rel_colon;
        let path_part = &raw[..colon];
        let sym_part = &raw[colon + 1..];
        if path_part.is_empty() || path_part.ends_with(['/', '\\']) {
            return Err("target path before ':' cannot be empty".to_owned());
        }
        if sym_part.is_empty() {
            return Err("target symbol after ':' cannot be empty".to_owned());
        }
        Ok(Self {
            raw: raw.to_owned(),
            path: PathBuf::from(path_part),
            symbol: Some(sym_part.to_owned()),
        })
    }
}

fn find_last_single_colon(tail: &str) -> Option<usize> {
    let bytes = tail.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == b':' {
            let prev_colon = i > 0 && bytes[i - 1] == b':';
            let next_colon = i + 1 < bytes.len() && bytes[i + 1] == b':';
            if !prev_colon && !next_colon {
                return Some(i);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_spec_parses_file_symbol_qualified_and_windows_paths() {
        let whole: TargetSpec = "src/lib.rs".parse().unwrap();
        assert_eq!(whole.path, PathBuf::from("src/lib.rs"));
        assert_eq!(whole.symbol, None);

        let sym: TargetSpec = "src/lib.rs:compute".parse().unwrap();
        assert_eq!(sym.path, PathBuf::from("src/lib.rs"));
        assert_eq!(sym.symbol.as_deref(), Some("compute"));

        let qualified: TargetSpec = "src/lib.rs:Engine::start".parse().unwrap();
        assert_eq!(qualified.path, PathBuf::from("src/lib.rs"));
        assert_eq!(qualified.symbol.as_deref(), Some("Engine::start"));

        let win: TargetSpec = r"C:\work\app\src\main.rs:run".parse().unwrap();
        assert_eq!(win.path, PathBuf::from(r"C:\work\app\src\main.rs"));
        assert_eq!(win.symbol.as_deref(), Some("run"));

        assert!("src/lib.rs:".parse::<TargetSpec>().is_err());
        assert!(":symbol".parse::<TargetSpec>().is_err());
        assert!("".parse::<TargetSpec>().is_err());
    }

    #[test]
    fn target_spec_handles_one_char_files_colons_in_dirs_and_verbatim_paths() {
        let one_char: TargetSpec = "a:foo".parse().unwrap();
        assert_eq!(one_char.path, PathBuf::from("a"));
        assert_eq!(one_char.symbol.as_deref(), Some("foo"));

        let one_char_qual: TargetSpec = "a:Engine::start".parse().unwrap();
        assert_eq!(one_char_qual.path, PathBuf::from("a"));
        assert_eq!(one_char_qual.symbol.as_deref(), Some("Engine::start"));

        let verbatim: TargetSpec = r"\\?\C:\foo\bar.rs:sym".parse().unwrap();
        assert_eq!(verbatim.path, PathBuf::from(r"\\?\C:\foo\bar.rs"));
        assert_eq!(verbatim.symbol.as_deref(), Some("sym"));

        let verbatim_whole: TargetSpec = r"\\?\C:\foo\bar.rs".parse().unwrap();
        assert_eq!(verbatim_whole.path, PathBuf::from(r"\\?\C:\foo\bar.rs"));
        assert_eq!(verbatim_whole.symbol, None);

        let colon_dir: TargetSpec = "dir:v1/lib.rs:foo".parse().unwrap();
        assert_eq!(colon_dir.path, PathBuf::from("dir:v1/lib.rs"));
        assert_eq!(colon_dir.symbol.as_deref(), Some("foo"));

        let colon_dir_whole: TargetSpec = "dir:v1/lib.rs".parse().unwrap();
        assert_eq!(colon_dir_whole.path, PathBuf::from("dir:v1/lib.rs"));
        assert_eq!(colon_dir_whole.symbol, None);
    }
}
