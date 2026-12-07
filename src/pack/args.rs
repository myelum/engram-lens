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
    pub path: PathBuf,
    pub symbol: Option<String>,
}

impl FromStr for TargetSpec {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if raw.is_empty() {
            return Err("target specification cannot be empty".to_owned());
        }
        let bytes = raw.as_bytes();
        // Preserve Windows drive letter prefix like `C:\path\file.rs:sym`.
        let search_from = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        {
            2
        } else {
            0
        };
        let Some(rel_colon) = raw[search_from..].find(':') else {
            return Ok(Self {
                path: PathBuf::from(raw),
                symbol: None,
            });
        };
        let colon = search_from + rel_colon;
        let path_part = &raw[..colon];
        let sym_part = &raw[colon + 1..];
        if path_part.is_empty() {
            return Err("target path before ':' cannot be empty".to_owned());
        }
        if sym_part.is_empty() {
            return Err("target symbol after ':' cannot be empty".to_owned());
        }
        Ok(Self {
            path: PathBuf::from(path_part),
            symbol: Some(sym_part.to_owned()),
        })
    }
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
}
