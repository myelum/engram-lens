# engram-lens

engram-lens is a Rust CLI for inspecting a workspace and running selected Cargo checks without sending full command output to a coding agent. It reuses existing tools where their behavior fits. It does not replace commands on `PATH` or change aliases.

## Commands

| Instead of | Use | Backend |
| --- | --- | --- |
| `grep -n …`, `rg … \| head`, `grep -l/-c/-q …` | `engram-lens search [--mode matches\|files\|count\|exists] PATTERN [PATH…]` | `rg` |
| `cat`, `nl`, or `sed -n` for file excerpts | `engram-lens read --range 2:8 --range 30:45 src/main.rs src/cli.rs` | engram-lens |
| `find` for filenames | `engram-lens files --glob '*.rs' src` | `fd` (falls back to `fdfind`) |
| Recursive `ls` or a directory tree | `engram-lens tree src` | `eza`, two levels |
| `du` for a directory overview | `engram-lens disk .` | `dust`, two levels and up to 30 entries |
| `find … \| wc -l` for source counts | `engram-lens loc src` | `tokei`, totals by language |
| Regex for language-level structure | `engram-lens ast --lang rust 'fn $NAME($$$ARGS) { $$$BODY }' src` | `ast-grep` (falls back to `sg`) |
| `jq` or Python for a JSON projection | `engram-lens json '.summary' report.json` | `jaq` (falls back to `jq`) |
| `diff` for a code comparison | `engram-lens diff old.rs new.rs` | `difft`, inline structural diff |
| `sed`/Python for a proposed substitution | `engram-lens replace-preview -F before after file.txt` | `sd --preview`, never writes |
| Git status, diffstat or worktree inventory | `engram-lens git-state --path . --mode status` | `git`; modes `status`, `diff`, `staged`, `worktrees` |
| Cargo checks with compact diagnostics | `engram-lens run-check test --path .` | `cargo --locked --offline`; recipes `check`, `test`, `build`, `clippy` (Linux) |
| Page count and PDF metadata | `engram-lens pdf-info report.pdf` | Poppler `pdfinfo` |
| Text from selected PDF pages | `engram-lens pdf-text --from 2 --to 4 report.pdf` | Poppler `pdftotext`, labeled pages, no OCR |
| One bounded HTTP request | `engram-lens http-probe --head https://example.com/` | `curl` 8.4+; public HTTPS and explicit literal loopback |
| Verify installed backends & OS support | `engram-lens doctor [--json]` | engram-lens |
| Compress CI/compiler/test logs to a bounded failure window | `engram-lens ci-slice [--format ir\|json\|text] [LOG]` | engram-lens |

```sh
engram-lens doctor
engram-lens doctor --json
engram-lens ci-slice --format ir build.log
engram-lens --max-lines 20 search --glob '*.rs' 'fn main' src
engram-lens search --mode exists --fixed 'needle' src
engram-lens search --stdin --fixed -- '--flag' < log.txt
engram-lens json --raw '.items[0].name' < data.json
engram-lens --max-lines 30 pdf-text --from 3 report.pdf
engram-lens http-probe --loopback http://127.0.0.1:8080/health
```

`search` and `files` respect ignore files and skip hidden entries by default. Opt into `--hidden` or `--no-ignore` separately. `read` accepts one or more files under a shared cap. Repeat `--range START:END` to read the union of inclusive ranges, in file order. `--from` and `--to` still work for a single range and cannot be combined with `--range`. engram-lens is not a drop-in replacement for the underlying commands.

## Output contract

- Defaults: **12,000 bytes and 100 lines per stream** (for `ci-slice`: **24,000 bytes and 250 lines**, hard-capped at 250 lines), with a **10-second inspection deadline** or **120 seconds for `run-check`**. Override with `--max-bytes`, `--max-lines`, and `--timeout-ms`.
- The backend exit code is preserved after truncation. For `search`, ripgrep returns `0` for matches, `1` for none, and `2` for errors. `diff` returns `1` when difftastic finds a structural difference, or a byte difference for unsupported files. Wrapper statuses: `124` deadline, `127` missing backend, `130` Cargo interrupted, `143` Cargo terminated, `2` wrapper I/O or argument errors.

## `ci-slice` (Stage-0 CI Log Slicer)

- `engram-lens ci-slice [--format ir|json|text] [--max-lines N] [--max-bytes N] [--timeout-ms N] [LOG]` is 100% deterministic, zero-ML, and offline. It reads a regular file or piped stdin (omitted or `-`), rejecting interactive terminal stdin, directories, and non-regular paths with exit `2`, and enforces `--timeout-ms` across reading, scanning, serialization, and stdout delivery (returning exit `124` on expiry, including on an idle stdin pipe or stalled stdout pipe).
- **Formats:** `ir` (default, compact single-line `ir.v1` JSON), `json` (pretty-printed `ir.v1` JSON), and `text` (plain cleaned failure window with a compact metadata header; omits the header under `--max-lines 1` or tight `--max-bytes` so the primary failure anchor survives).
- **Limits, streaming & digest semantics:**
  - Streams incrementally in bounded O(1) memory with a **128 MiB input stream ceiling**, a **16 KiB raw-line cap** (lines past 16 KiB continue bounded sliding-tail and 128-byte boundary-overlap scanning to preserve both early and late anchors), and a **1 KiB per-retained-line cap** (clipped retained lines set `stats.truncated: true` with `"window"` in `truncation_reasons`).
  - `stats.input_sha256` and `stats.input_bytes` cover the entire raw input stream; when the 128 MiB ceiling is reached (`truncation_reasons` contains `"stream"`), they describe the scanned 128 MiB prefix only and the log never resolves as `clean` or `empty`.
  - Window lines are capped at `min(--max-lines, 250)` with anchor-first line and byte budgeting (an oversized primary anchor is truncated UTF-8-safely rather than dropped for context).
  - For `ir`/`json`, `--max-bytes` budgets **every** variable field (`window`, `anchors`, and `failure` strings) across the complete valid JSON envelope down to the empty-envelope floor (**~460–500 bytes** compact `ir`, **~585–630 bytes** pretty `json`; never emits invalid JSON). `stats.approx_emitted_tokens` reflects the actual serialized output bytes, and `stats.truncation_reasons` distinguishes `"stream"`, `"line"`, `"window"`, `"field"`, and `"envelope"`.
- **Outcomes & `stage0_resolved`:** `clean` (`stage0_resolved: true`) requires an ordered, uncontradicted terminal completion marker (`Finished ...`, `test result: ok.` with `0 failed`, `Summary [...] passed` with `0 failed`, or final `{"reason":"build-finished","success":true}`) with zero subsequent build/test work, zero unexplained lines, zero raw JSON/UTF-8 malformations, zero malformed ANSI/OSC escapes, and zero truncation. Warnings are strictly neutral. `failure` short-circuits (`stage0_resolved: true`) only for a single complete `cargo --message-format=json` error with usable diagnostic content and a terminal `build-finished: false` and no unresolved mixed output; otherwise `failure` and `unknown` return `stage0_resolved: false`. `failure.failing_test` is populated exclusively from explicit test-runner failure lines. Exit status is `0` on success, `2` on invalid input/I/O errors, and `124` on timeout.
- Truncation notices go to **stderr**. A clipped JSON value may be incomplete. `run-check` retains the **tail** of each stream and reports duration and status; other commands retain prefixes. The cap bounds retained output, not the work a backend performs. On Linux, backend subprocess groups are stopped on timeout or interrupt, interactive terminal stdin is rejected for stdin-reading commands (`search --stdin`, `json` without a file; pipe input or pass a file path), and inherited pipes cannot extend the final drain indefinitely. An already observed backend status is preserved.
- `git-state` uses Git porcelain or diffstat, disables optional locking, fsmonitor, lazy fetching and external diff drivers. Run it in trusted repositories; Git may still honor repository filters when inspecting the worktree.
- `run-check` uses `--locked --offline` and stops its owned Linux process group on timeout, SIGINT, SIGTERM, or when Cargo exits. A helper that deliberately leaves that group is not under engram-lens's control. Cargo builds and tests can run project code and write build artifacts; run them only in trusted projects. No arbitrary command passthrough is supported.

## PDF and HTTP

- PDF operations use regular local files, with no upload or OCR. `pdf-info` may show metadata from the file. `pdf-text` defaults to three pages from `--from`, accepts an inclusive `--to` (maximum 50 pages), and adds `== page N ==` labels inside the output cap by splitting Poppler's `-layout` output on `\x0c` form feeds (a PDF whose custom font map emits literal U+000C in text would also split a label). Poppler exit codes pass through unchanged.
- `http-probe` makes a single explicit GET or HEAD. It enforces shared zero-egress offline controls (`DECIDE_OFFLINE` / `ENGRAM_RERANK_OFFLINE` env flags and per-repository `.engram/no-egress` sentinels walked across CWD and ancestors up to `.git`, failing closed on unreadable or indeterminate boundaries) before any DNS lookup or `curl` execution, exiting `2` when blocked. It does not follow redirects, use proxies, accept credentials in URL userinfo, print response headers, or disable TLS verification. It requires public HTTPS by default; DNS hostnames must use valid ASCII DNS labels after IDNA conversion, without a trailing dot. Rust's native resolver (`ToSocketAddrs`) resolves the valid name cross-platform, mixed public/private answers are rejected, and approved IPs are pinned in curl. `--loopback` allows HTTP or HTTPS only for a literal loopback IP. Do not pass credential-bearing URLs.
- GET sends the bounded body to stdout; HEAD emits no body or headers. `engram-lens: http_status=…` on stderr is distinct from the curl exit code: a completed 404 can exit `0`; a TLS failure can exit `60` with `http_status=none`. GET also limits the transfer to `max(64 KiB, --max-bytes)`; curl can exit `63` on a response exceeding that limit. The wrapper does not implement retries or reuse connections.

## Build and work-laptop setup

Each subcommand requires only its own backend (`read` and `doctor` need no external executable). Compatible fallbacks are resolved automatically on `PATH`: `fd` -> `fdfind` (Debian/Ubuntu), `jaq` -> `jq`, and `ast-grep` -> `sg` (verified via `--version` so Linux's `shadow` `sg` is never misidentified).

Build and install on a fresh machine (Linux, macOS, or Windows):

```sh
cargo build --release --locked
cp target/release/engram-lens ~/.local/bin/engram-lens  # or any directory on PATH
engram-lens doctor
```

Run `engram-lens doctor` (or `engram-lens doctor --json` for automation) to inspect available backends, resolved paths, OS capabilities, and install hints for any missing tools. Inspection subcommands and `http-probe` work cross-platform; `run-check` is currently Linux-only.

Quality gate:

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo nextest run --locked
cargo deny --locked check
```

Use `engram-lens` from any harness that has the binary on `PATH`. Keep native patch/edit tools for applying changes, and use the underlying command when its complete output or options matter.
