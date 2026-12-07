//! Integration tests for `engram-lens pack` deterministic AST folding and budget packing.

use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::Instant,
};

fn engram_lens() -> Command {
    Command::new(env!("CARGO_BIN_EXE_engram-lens"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

/// Minimal strict JSON validator for zero-dev-dep test verification.
fn validate_json(input: &str) -> Result<(), String> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    parse_value(bytes, &mut pos)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(format!("trailing bytes at offset {pos}"));
    }
    Ok(())
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\n' | b'\r' | b'\t') {
        *pos += 1;
    }
}

fn parse_value(b: &[u8], pos: &mut usize) -> Result<(), String> {
    skip_ws(b, pos);
    let &ch = b.get(*pos).ok_or_else(|| "unexpected EOF".to_owned())?;
    match ch {
        b'{' => parse_object(b, pos),
        b'[' => parse_array(b, pos),
        b'"' => parse_string(b, pos),
        b't' => expect_lit(b, pos, b"true"),
        b'f' => expect_lit(b, pos, b"false"),
        b'n' => expect_lit(b, pos, b"null"),
        b'-' | b'0'..=b'9' => parse_number(b, pos),
        other => Err(format!("unexpected byte {other:?} at {}", *pos)),
    }
}

fn expect_lit(b: &[u8], pos: &mut usize, lit: &[u8]) -> Result<(), String> {
    if b.get(*pos..*pos + lit.len()) == Some(lit) {
        *pos += lit.len();
        Ok(())
    } else {
        Err(format!("expected literal at {}", *pos))
    }
}

fn parse_string(b: &[u8], pos: &mut usize) -> Result<(), String> {
    if b.get(*pos) != Some(&b'"') {
        return Err(format!("expected '\"' at {}", *pos));
    }
    *pos += 1;
    while *pos < b.len() {
        match b[*pos] {
            b'"' => {
                *pos += 1;
                return Ok(());
            }
            b'\\' => {
                *pos += 1;
                let esc = *b
                    .get(*pos)
                    .ok_or_else(|| "unterminated escape".to_owned())?;
                if esc == b'u' {
                    if *pos + 4 >= b.len() {
                        return Err("truncated \\u escape".to_owned());
                    }
                    *pos += 5;
                } else if matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                    *pos += 1;
                } else {
                    return Err(format!("invalid escape \\{}", esc as char));
                }
            }
            c if c < 0x20 => return Err(format!("unescaped control byte {c:#x} at {}", *pos)),
            _ => *pos += 1,
        }
    }
    Err("unterminated string".to_owned())
}

fn parse_number(b: &[u8], pos: &mut usize) -> Result<(), String> {
    if b.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    let start = *pos;
    while *pos < b.len() && b[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        return Err(format!("invalid number at {}", *pos));
    }
    if b.get(*pos) == Some(&b'.') {
        *pos += 1;
        let frac = *pos;
        while *pos < b.len() && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
        if *pos == frac {
            return Err(format!("invalid fraction at {}", *pos));
        }
    }
    Ok(())
}

fn parse_array(b: &[u8], pos: &mut usize) -> Result<(), String> {
    *pos += 1;
    skip_ws(b, pos);
    if b.get(*pos) == Some(&b']') {
        *pos += 1;
        return Ok(());
    }
    loop {
        parse_value(b, pos)?;
        skip_ws(b, pos);
        match b.get(*pos) {
            Some(&b',') => *pos += 1,
            Some(&b']') => {
                *pos += 1;
                return Ok(());
            }
            _ => return Err(format!("expected ',' or ']' at {}", *pos)),
        }
    }
}

fn parse_object(b: &[u8], pos: &mut usize) -> Result<(), String> {
    *pos += 1;
    skip_ws(b, pos);
    if b.get(*pos) == Some(&b'}') {
        *pos += 1;
        return Ok(());
    }
    loop {
        skip_ws(b, pos);
        parse_string(b, pos)?;
        skip_ws(b, pos);
        if b.get(*pos) != Some(&b':') {
            return Err(format!("expected ':' at {}", *pos));
        }
        *pos += 1;
        parse_value(b, pos)?;
        skip_ws(b, pos);
        match b.get(*pos) {
            Some(&b',') => *pos += 1,
            Some(&b'}') => {
                *pos += 1;
                return Ok(());
            }
            _ => return Err(format!("expected ',' or '}}' at {}", *pos)),
        }
    }
}

#[test]
fn target_symbol_keeps_full_body_while_folding_siblings_and_callers() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/core.rs",
        r#"/// Helper function that should be folded when not targeted.
pub fn helper_before(a: i32, b: i32) -> i32 {
    let sum = a + b;
    let doubled = sum * 2;
    let secret_body_marker_before = doubled + 1;
    secret_body_marker_before
}

/// Target symbol summary doc line.
/// Detailed second doc line kept in full target.
// SAFETY: caller ensures slice is non-empty and aligned.
#[must_use]
pub fn compute_target<T: Copy + Into<i64>>(
    items: &[T],
    scale: i64,
) -> i64 {
    let mut acc = 0i64;
    for item in items {
        let val: i64 = (*item).into();
        acc += val * scale;
    }
    acc
}

pub fn helper_after(x: usize) -> usize {
    let secret_body_marker_after = x.saturating_add(42);
    secret_body_marker_after
}
"#,
    );
    write_file(
        dir.path(),
        "src/caller.rs",
        r#"use crate::core::compute_target;

/// Runs a pipeline over input batches.
pub fn run_pipeline(data: &[i32]) -> i64 {
    let caller_internal_body_token = compute_target(data, 3);
    let adjusted = caller_internal_body_token + 10;
    adjusted
}
"#,
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/core.rs:compute_target",
            "--caller",
            "src/caller.rs",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);

    // Exact target body + doc + SAFETY + attribute + line-range header preserved.
    assert!(
        text.contains("// src/core.rs:9-23"),
        "expected exact target start-end header in:\n{text}"
    );
    assert!(text.contains("Detailed second doc line kept in full target."));
    assert!(text.contains("// SAFETY: caller ensures slice is non-empty and aligned."));
    assert!(text.contains("#[must_use]"));
    assert!(text.contains("let mut acc = 0i64;"));
    assert!(text.contains("acc += val * scale;"));

    // Sibling functions in target file folded to 1-line signatures with file:line headers.
    assert!(text.contains("// src/core.rs:2"));
    assert!(text.contains("pub fn helper_before(a: i32, b: i32) -> i32 { /* ..."));
    assert!(!text.contains("secret_body_marker_before"));
    assert!(text.contains("pub fn helper_after(x: usize) -> usize { /* ..."));
    assert!(!text.contains("secret_body_marker_after"));

    // Caller folded to 1-line signature with file:line header.
    assert!(text.contains("// src/caller.rs:4"));
    assert!(text.contains("/// Runs a pipeline over input batches."));
    assert!(text.contains("pub fn run_pipeline(data: &[i32]) -> i64 { /* ..."));
    assert!(!text.contains("caller_internal_body_token"));
}

#[test]
fn rust_folding_preserves_unsafe_extern_attributes_safety_docs_types_and_impls() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/ffi.rs",
        r#"/// C-compatible ABI header struct.
/// Second doc line omitted when folded.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AbiFrame {
    pub magic: u32,
    pub version: u16,
    pub flags: u16,
    pub payload_len: u64,
    pub checksum: u64,
    pub reserved: [u8; 32],
}

/// Exported C entrypoint for raw buffer transfer.
// SAFETY: `ptr` must point to `len` valid initialized bytes for the duration of the call.
#[no_mangle]
#[cfg(target_os = "linux")]
#[must_use]
pub unsafe extern "C" fn abi_transfer(
    ptr: *const u8,
    len: usize,
) -> i32 {
    let hidden_body_step_1 = ptr as usize;
    let hidden_body_step_2 = hidden_body_step_1.wrapping_add(len);
    (hidden_body_step_2 & 0x7fff) as i32
}

pub trait Engine: Send + Sync {
    /// Start the engine.
    fn start(&mut self) -> Result<(), String>;
    fn health_check(&self) -> bool {
        let hidden_default_body = true;
        hidden_default_body
    }
}

pub struct LiveEngine {
    id: u64,
}

impl Engine for LiveEngine {
    fn start(&mut self) -> Result<(), String> {
        let hidden_impl_body = self.id;
        if hidden_impl_body == 0 {
            return Err("zero".to_owned());
        }
        Ok(())
    }
}

pub(crate) async fn fetch_async<T>(
    key: &str,
) -> Option<T>
where
    T: Default,
{
    let _ = key;
    Some(T::default())
}
"#,
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--callers",
            "src/ffi.rs",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);

    assert!(text.contains("/// C-compatible ABI header struct."));
    assert!(!text.contains("Second doc line omitted when folded."));
    assert!(text.contains("#[repr(C)]"));
    assert!(text.contains("pub struct AbiFrame"));
    assert!(text.contains("magic"));

    assert!(text.contains("/// Exported C entrypoint for raw buffer transfer."));
    assert!(text.contains("// SAFETY: `ptr` must point to `len` valid initialized bytes"));
    assert!(text.contains("#[no_mangle]"));
    assert!(text.contains("#[cfg(target_os = \"linux\")]"));
    assert!(text.contains("#[must_use]"));
    assert!(
        text.contains(
            "pub unsafe extern \"C\" fn abi_transfer( ptr: *const u8, len: usize, ) -> i32 { /* ..."
        ) || text.contains(
            "pub unsafe extern \"C\" fn abi_transfer(ptr: *const u8, len: usize) -> i32 { /* ..."
        ),
        "expected collapsed 1-line unsafe extern C signature in:\n{text}"
    );
    assert!(!text.contains("hidden_body_step_1"));

    assert!(text.contains("pub trait Engine: Send + Sync {"));
    assert!(text.contains("fn start(&mut self) -> Result<(), String>;"));
    assert!(text.contains("fn health_check(&self) -> bool { /* ..."));
    assert!(!text.contains("hidden_default_body"));

    assert!(text.contains("impl Engine for LiveEngine {"));
    assert!(text.contains("fn start(&mut self) -> Result<(), String> { /* ..."));
    assert!(!text.contains("hidden_impl_body"));

    assert!(
        text.contains("pub(crate) async fn fetch_async<T>") && text.contains("where T: Default"),
        "expected pub(crate) async fn + where clause preserved in:\n{text}"
    );
}

#[test]
fn realistic_rust_caller_achieves_at_least_65_percent_token_reduction() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = String::new();
    for i in 0..24 {
        src.push_str(&format!(
            r#"/// Processes stage {i} records and updates running metrics.
pub fn process_stage_{i:02}(input: &[u64], multiplier: u64) -> Result<u64, String> {{
    if input.is_empty() {{
        return Err("empty input batch".to_owned());
    }}
    let mut total = 0u64;
    let mut peak = 0u64;
    for (idx, &value) in input.iter().enumerate() {{
        let weighted = value.wrapping_mul(multiplier).wrapping_add(idx as u64);
        if weighted > peak {{
            peak = weighted;
        }}
        total = total.saturating_add(weighted);
    }}
    let normalized = total / (input.len() as u64);
    Ok(normalized.saturating_add(peak / 4))
}}

"#
        ));
    }
    write_file(dir.path(), "src/pipeline.rs", &src);

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--caller",
            "src/pipeline.rs",
            "--budget-tokens",
            "10000",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let packed = stdout(&out);

    let raw_tokens = src.len().div_ceil(4);
    let emitted_tokens = packed.len().div_ceil(4);
    let reduction_pct = (1.0 - (emitted_tokens as f64 / raw_tokens as f64)) * 100.0;
    assert!(
        reduction_pct >= 65.0,
        "expected >= 65% reduction, got {reduction_pct:.1}% (raw={raw_tokens}, emitted={emitted_tokens})"
    );
    assert!(packed.contains("pub fn process_stage_00"));
    assert!(packed.contains("pub fn process_stage_23"));
    assert!(!packed.contains("empty input batch"));
}

#[test]
fn five_thousand_line_rust_file_packs_fast_and_deterministically() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = String::with_capacity(260_000);
    // 250 functions * 20 lines each = 5,000 lines.
    for i in 0..250 {
        src.push_str(&format!(
            "/// Doc summary for generated worker {i}.\n\
             pub fn worker_{i:03}(a: u64, b: u64, c: u64) -> u64 {{\n\
                 let mut x = a.wrapping_add(b);\n\
                 let mut y = b.wrapping_mul(c);\n\
                 for step in 0..4 {{\n\
                     x = x.rotate_left(3).wrapping_add(step);\n\
                     y = y.rotate_right(5).wrapping_add(x);\n\
                 }}\n\
                 let z = x ^ y;\n\
                 let w = z.wrapping_add({i});\n\
                 let p = w.wrapping_mul(31);\n\
                 let q = p ^ (w >> 7);\n\
                 let r = q.wrapping_add(a);\n\
                 let s = r.wrapping_sub(b);\n\
                 let t = s.wrapping_add(c);\n\
                 let u = t ^ 0x55AA;\n\
                 let v = u.wrapping_add(1);\n\
                 v\n\
             }}\n\n"
        ));
    }
    assert!(
        src.lines().count() >= 5_000,
        "generated {} lines",
        src.lines().count()
    );
    write_file(dir.path(), "src/big.rs", &src);

    let start = Instant::now();
    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--caller",
            "src/big.rs",
            "--budget-tokens",
            "20000",
        ])
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let packed = stdout(&out);
    assert!(packed.contains("pub fn worker_000"));
    assert!(packed.contains("pub fn worker_249"));
    assert!(!packed.contains("0x55AA"));

    let raw_tokens = src.len().div_ceil(4);
    let emitted_tokens = packed.len().div_ceil(4);
    let reduction = (1.0 - emitted_tokens as f64 / raw_tokens as f64) * 100.0;
    assert!(reduction >= 65.0, "got reduction {reduction:.1}%");

    // In release builds assert strict < 25ms (plus process spawn overhead is tiny);
    // in unoptimized debug builds allow generous ceiling while still catching quadratic regressions.
    let limit_ms = if cfg!(debug_assertions) { 250 } else { 25 };
    assert!(
        elapsed.as_millis() < limit_ms,
        "5,000-line pack took {elapsed:?} (limit {limit_ms}ms)"
    );
}

#[test]
fn python_and_typescript_folding_works_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "app/service.py",
        r#"# SAFETY: must run under the main event loop.
@lru_cache(maxsize=32)
async def fetch_records(
    tenant_id: str,
    limit: int = 50,
) -> list[dict]:
    rows = []
    for i in range(limit):
        rows.append({"tenant": tenant_id, "idx": i})
    return rows

class StoreClient:
    def connect(self, dsn: str) -> bool:
        secret_py_body = dsn.strip()
        return bool(secret_py_body)
"#,
    );
    write_file(
        dir.path(),
        "web/api.ts",
        r#"/** Fetches user profile from backend.
 * Detailed second line.
 */
// SAFETY: caller validates token expiry.
export async function loadProfile(
    userId: string,
    signal?: AbortSignal,
): Promise<UserProfile> {
    const secret_ts_body = `/api/profiles/${userId}`;
    const res = await fetch(secret_ts_body, { signal });
    return res.json();
}

export class ApiClient {
    public async ping(timeoutMs: number): Promise<boolean> {
        const secret_method_body = timeoutMs > 0;
        return secret_method_body;
    }
}
"#,
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--caller",
            "app/service.py",
            "--caller",
            "web/api.ts",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);

    // Python assertions
    assert!(text.contains("# SAFETY: must run under the main event loop."));
    assert!(text.contains("@lru_cache(maxsize=32)"));
    assert!(text.contains("async def fetch_records("));
    assert!(text.contains(": ... # "));
    assert!(text.contains("class StoreClient:"));
    assert!(text.contains("def connect(self, dsn: str) -> bool: ... # "));
    assert!(!text.contains("secret_py_body"));

    // TypeScript assertions
    assert!(text.contains("/** Fetches user profile from backend."));
    assert!(text.contains("// SAFETY: caller validates token expiry."));
    assert!(text.contains("export async function loadProfile("));
    assert!(text.contains("{ /* ... "));
    assert!(text.contains("export class ApiClient {"));
    assert!(text.contains("public async ping(timeoutMs: number): Promise<boolean> { /* ... "));
    assert!(!text.contains("secret_ts_body"));
    assert!(!text.contains("secret_method_body"));
}

#[test]
fn budget_tokens_prioritizes_targets_and_emits_truncated_callers_footer() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/target.rs",
        "pub fn must_keep_target() -> i32 {\n    let target_body_alive = 12345;\n    target_body_alive\n}\n",
    );
    for idx in 0..6 {
        let mut caller = String::new();
        for f in 0..10 {
            caller.push_str(&format!(
                "pub fn caller_{idx}_fn_{f}(alpha: usize, beta: usize) -> usize {{\n    alpha + beta + {f}\n}}\n"
            ));
        }
        write_file(dir.path(), &format!("src/caller_{idx}.rs"), &caller);
    }

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/target.rs:must_keep_target",
            "--caller",
            "src/caller_0.rs",
            "--caller",
            "src/caller_1.rs",
            "--caller",
            "src/caller_2.rs",
            "--caller",
            "src/caller_3.rs",
            "--caller",
            "src/caller_4.rs",
            "--caller",
            "src/caller_5.rs",
            "--budget-tokens",
            "120",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("target_body_alive = 12345"));
    assert!(
        text.contains("truncated_callers"),
        "expected truncated_callers footer in:\n{text}"
    );
    let emitted_tokens = text.len().div_ceil(4);
    assert!(
        emitted_tokens <= 120,
        "emitted {emitted_tokens} tokens exceeds budget 120:\n{text}"
    );
}

#[test]
fn json_format_emits_valid_json_with_expected_fields() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/lib.rs",
        "/// Escapes \"quotes\" and \\backslashes\\ and unicode 🚀.\npub fn alpha() -> &'static str {\n    \"hello\\nworld\"\n}\n",
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/lib.rs:alpha",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let raw = stdout(&out);
    validate_json(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{raw}"));
    assert!(raw.contains("\"schema\": \"engram-lens.pack.v1\""));
    assert!(raw.contains("\"budget_tokens\": 2500"));
    assert!(raw.contains("\"truncated_callers\": 0"));
    assert!(raw.contains("\"targets\": ["));
    assert!(raw.contains("\"callers\": ["));
    assert!(raw.contains("hello\\\\nworld"));
}

#[test]
fn errors_cleanly_on_missing_file_bad_symbol_and_root_escape() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/a.rs", "pub fn real_fn() {}\n");
    write_file(outside.path(), "secret.rs", "pub fn secret() {}\n");

    // 1. Missing file
    let missing = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/does_not_exist.rs",
        ])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("does_not_exist.rs"));

    // 2. Bad symbol
    let bad_sym = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/a.rs:missing_symbol",
        ])
        .output()
        .unwrap();
    assert!(!bad_sym.status.success());
    assert!(stderr(&bad_sym).contains("missing_symbol"));

    // 3. Path traversal outside --root
    let escape = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            outside.path().join("secret.rs").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!escape.status.success());
    assert!(stderr(&escape).contains("outside"));

    // 4. Symlink escape outside --root (unix)
    #[cfg(unix)]
    {
        let link = dir.path().join("src/escape_link.rs");
        std::os::unix::fs::symlink(outside.path().join("secret.rs"), &link).unwrap();
        let sym_escape = engram_lens()
            .args([
                "pack",
                "--root",
                dir.path().to_str().unwrap(),
                "--caller",
                "src/escape_link.rs",
            ])
            .output()
            .unwrap();
        assert!(!sym_escape.status.success());
        assert!(stderr(&sym_escape).contains("outside"));
    }

    // 5. No targets or callers
    let empty = engram_lens().args(["pack"]).output().unwrap();
    assert!(!empty.status.success());
}

#[test]
fn qualified_impl_method_target_keeps_method_body_and_folds_siblings() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/engine.rs",
        r#"pub struct Engine {
    id: u64,
}

impl Engine {
    pub fn start(&mut self) -> bool {
        let start_secret_body = self.id + 1;
        start_secret_body > 0
    }

    pub fn stop(&mut self) {
        let stop_secret_body = self.id;
        let _ = stop_secret_body;
    }
}
"#,
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--targets",
            "src/engine.rs:Engine::start",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);

    assert!(text.contains("impl Engine {"));
    assert!(text.contains("let start_secret_body = self.id + 1;"));
    assert!(text.contains("pub fn stop(&mut self) { /* ..."));
    assert!(!text.contains("stop_secret_body"));
}

#[test]
fn inner_safety_comments_cfg_test_folding_js_arrows_fallback_and_utf8_tiny_budget() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/unsafe_mod.rs",
        r#"pub unsafe fn write_byte(ptr: *mut u8, val: u8) {
    // SAFETY: caller guarantees ptr is valid for writes.
    *ptr = val;
}

#[cfg(test)]
mod tests {
    #[test]
    fn unit_one() {
        let hidden_unit_test_body = 999;
        assert_eq!(hidden_unit_test_body, 999);
    }
}
"#,
    );
    write_file(
        dir.path(),
        "web/util.js",
        r#"export const formatPrice = (cents, currency) => {
    const hidden_arrow_body = (cents / 100).toFixed(2);
    return `${currency} ${hidden_arrow_body}`;
};
"#,
    );
    write_file(
        dir.path(),
        "notes.txt",
        &(0..40)
            .map(|i| format!("line {i} 🚀 日本語 sample text"))
            .collect::<Vec<_>>()
            .join("\n"),
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--caller",
            "src/unsafe_mod.rs",
            "--caller",
            "web/util.js",
            "--caller",
            "notes.txt",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);

    // Inner SAFETY comment preserved even in folded body!
    assert!(text.contains("// SAFETY: caller guarantees ptr is valid for writes."));
    assert!(!text.contains("*ptr = val;"));
    // Non-targeted #[cfg(test)] mod tests folds cleanly.
    assert!(text.contains("#[cfg(test)]"));
    assert!(text.contains("mod tests { /* ..."));
    assert!(!text.contains("hidden_unit_test_body"));
    // JS arrow function folded cleanly.
    assert!(text.contains("export const formatPrice = (cents, currency) => { /* ..."));
    assert!(!text.contains("hidden_arrow_body"));
    // Unsupported extension fallback bounds lines safely.
    assert!(text.contains("// notes.txt:1-24"));
    assert!(text.contains("more lines */"));

    // Tiny budget with multi-byte UTF-8 never panics and strictly obeys token budget.
    for tiny in ["5", "15", "40"] {
        let bounded = engram_lens()
            .args([
                "pack",
                "--root",
                dir.path().to_str().unwrap(),
                "--target",
                "notes.txt",
                "--caller",
                "src/unsafe_mod.rs",
                "--budget-tokens",
                tiny,
            ])
            .output()
            .unwrap();
        assert!(bounded.status.success(), "stderr: {}", stderr(&bounded));
        let out_text = stdout(&bounded);
        let limit: usize = tiny.parse().unwrap();
        assert!(
            out_text.len().div_ceil(4) <= limit,
            "budget {limit} exceeded: {} tokens",
            out_text.len().div_ceil(4)
        );
    }

    // Symbol target on unsupported language fails cleanly.
    let bad_lang_sym = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "notes.txt:foo",
        ])
        .output()
        .unwrap();
    assert!(!bad_lang_sym.status.success());
    assert!(stderr(&bad_lang_sym).contains("unsupported language"));
}

#[test]
fn cwd_confinement_blocks_absolute_paths_without_root() {
    let inside = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    write_file(inside.path(), "src/ok.rs", "pub fn ok() -> i32 { 1 }\n");
    write_file(
        outside.path(),
        "secret.rs",
        "pub fn secret() -> i32 { 2 }\n",
    );

    // Absolute path outside CWD must be rejected even when --root is omitted.
    let abs_escape = engram_lens()
        .current_dir(inside.path())
        .args([
            "pack",
            "--target",
            outside.path().join("secret.rs").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !abs_escape.status.success(),
        "expected absolute path outside CWD to fail, stdout:\n{}",
        stdout(&abs_escape)
    );
    assert!(stderr(&abs_escape).contains("outside"));

    // Absolute path inside CWD without --root succeeds.
    let abs_ok = engram_lens()
        .current_dir(inside.path())
        .args([
            "pack",
            "--target",
            inside.path().join("src/ok.rs").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(abs_ok.status.success(), "stderr: {}", stderr(&abs_ok));

    // Symlink inside CWD pointing outside, referenced via absolute path, must also fail.
    #[cfg(unix)]
    {
        let link = inside.path().join("src/abs_escape_link.rs");
        std::os::unix::fs::symlink(outside.path().join("secret.rs"), &link).unwrap();
        let sym_escape = engram_lens()
            .current_dir(inside.path())
            .args(["pack", "--caller", link.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!sym_escape.status.success());
        assert!(stderr(&sym_escape).contains("outside"));
    }
}

#[test]
fn colon_paths_and_whole_file_plus_missing_symbol_validation() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "dir:v1/lib.rs", "pub fn foo() -> i32 { 7 }\n");
    write_file(
        dir.path(),
        "src/v1:draft.rs",
        "pub fn keep_me() -> i32 { 9 }\n",
    );
    write_file(dir.path(), "src/a.rs", "pub fn real_fn() -> i32 { 1 }\n");

    let colon_dir = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "dir:v1/lib.rs:foo",
            "--target",
            "src/v1:draft.rs",
        ])
        .output()
        .unwrap();
    assert!(colon_dir.status.success(), "stderr: {}", stderr(&colon_dir));
    let colon_text = stdout(&colon_dir);
    assert!(colon_text.contains("pub fn foo() -> i32 { 7 }"));
    assert!(colon_text.contains("pub fn keep_me() -> i32 { 9 }"));

    let colon_file_sym = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/v1:draft.rs:keep_me",
        ])
        .output()
        .unwrap();
    assert!(
        colon_file_sym.status.success(),
        "stderr: {}",
        stderr(&colon_file_sym)
    );
    assert!(stdout(&colon_file_sym).contains("pub fn keep_me() -> i32 { 9 }"));

    // Combining --target a.rs and --target a.rs:missing must fail instead of silently accepting missing.
    let mixed_missing = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/a.rs",
            "--target",
            "src/a.rs:missing_sym",
        ])
        .output()
        .unwrap();
    assert!(
        !mixed_missing.status.success(),
        "expected missing symbol error even when whole file is targeted, stdout:\n{}",
        stdout(&mixed_missing)
    );
    assert!(stderr(&mixed_missing).contains("missing_sym"));
}

#[test]
fn budget_caller_outer_sep_never_glues_footer_onto_code() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/t.rs",
        "pub fn target_fn() -> i32 {\n    42\n}\n",
    );
    let mut caller = String::new();
    for i in 0..8 {
        caller.push_str(&format!(
            "pub fn caller_fn_{i}(alpha: usize) -> usize {{\n    alpha + {i}\n}}\n"
        ));
    }
    write_file(dir.path(), "src/c.rs", &caller);

    for budget in 45..=115 {
        let out = engram_lens()
            .args([
                "pack",
                "--root",
                dir.path().to_str().unwrap(),
                "--target",
                "src/t.rs:target_fn",
                "--caller",
                "src/c.rs",
                "--budget-tokens",
                &budget.to_string(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        let text = stdout(&out);
        assert!(
            text.len().div_ceil(4) <= budget,
            "budget {budget} exceeded ({} tokens):\n{text}",
            text.len().div_ceil(4)
        );
        if let Some(pos) = text.find("// [truncated")
            && pos > 0
        {
            assert!(
                text[..pos].ends_with('\n'),
                "footer glued without newline at budget {budget}:\n{text}"
            );
        }
    }
}

#[test]
fn budget_prioritizes_late_target_symbol_over_folded_siblings() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = String::new();
    for i in 0..30 {
        src.push_str(&format!(
            "pub fn early_sibling_{i:02}(x: usize, y: usize) -> usize {{\n    x.wrapping_add(y).wrapping_add({i})\n}}\n\n"
        ));
    }
    src.push_str(
        "pub fn late_target_fn(n: u64) -> u64 {\n    let late_unique_marker = n * 3 + 7;\n    late_unique_marker\n}\n",
    );
    write_file(dir.path(), "src/late.rs", &src);

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/late.rs:late_target_fn",
            "--budget-tokens",
            "90",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("late_unique_marker = n * 3 + 7;"),
        "late target symbol was evicted by folded siblings:\n{text}"
    );
    assert!(text.len().div_ceil(4) <= 90);
}

#[test]
fn nested_target_symbol_preserves_indentation_in_rust_python_and_ts() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/indent.rs",
        "impl Engine {\n    pub fn start(&mut self) -> &'static str {\n        if self.ready {\n            return \"line1\ncol0_literal\";\n        }\n        \"idle\"\n    }\n}\n",
    );
    write_file(
        dir.path(),
        "app/indent.py",
        "class Client:\n    def run(self, x: int) -> int:\n        if x > 0:\n            return x + 1\n        return 0\n",
    );
    write_file(
        dir.path(),
        "web/indent.ts",
        "export class Api {\n    public run(x: number): number {\n        if (x > 0) {\n            return x + 1;\n        }\n        return 0;\n    }\n}\n",
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/indent.rs:Engine::start",
            "--target",
            "app/indent.py:Client::run",
            "--target",
            "web/indent.ts:Api::run",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);

    // Rust preserves relative block indent AND col-0 multiline string literal.
    assert!(
        text.contains("  pub fn start(&mut self) -> &'static str {\n      if self.ready {\n          return \"line1\ncol0_literal\";\n      }\n      \"idle\"\n  }"),
        "rust nested indentation corrupted:\n{text}"
    );
    // Python aligns `def` with target indent and preserves relative body indent.
    assert!(
        text.contains("  def run(self, x: int) -> int:\n      if x > 0:\n          return x + 1\n      return 0"),
        "python nested indentation corrupted:\n{text}"
    );
    // TypeScript aligns method header with target indent and preserves relative body indent.
    assert!(
        text.contains("  public run(x: number): number {\n      if (x > 0) {\n          return x + 1;\n      }\n      return 0;\n  }"),
        "ts nested indentation corrupted:\n{text}"
    );
}

#[test]
fn exported_large_ts_interface_enum_implicit_arrows_multi_decl_and_namespaces() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "web/types.tsx",
        r#"export interface HugeConfig {
    endpointUrl: string;
    requestTimeoutMillis: number;
    retryBackoffMultiplier: number;
    maxConcurrentConnections: number;
    enableTelemetryTracing: boolean;
    hidden_interface_field_marker: string;
}

export enum HugeStatus {
    PendingInitialization = "PENDING_INITIALIZATION",
    ActiveProcessing = "ACTIVE_PROCESSING",
    CompletedSuccessfully = "COMPLETED_SUCCESSFULLY",
    FailedWithRetryableError = "FAILED_WITH_RETRYABLE_ERROR",
    HiddenEnumMemberMarker = "HIDDEN_ENUM_MEMBER_MARKER",
}

export const UserCard = ({ name, role }: { name: string; role: string }) => (
    <div className="user-card-container">
        <h2 className="user-card-title">{name}</h2>
        <span className="user-card-role">{role}</span>
        <p>hidden_jsx_arrow_body_marker</p>
    </div>
);

export const firstOp = (a: number) => {
    const hidden_first_op = a + 1;
    return hidden_first_op;
}, secondOp = (b: number) => {
    const hidden_second_op = b * 2;
    return hidden_second_op;
};

export namespace Metrics {
    export function recordMetric(name: string, val: number): void {
        const hidden_ns_body = `${name}:${val}`;
        console.log(hidden_ns_body);
    }
}

declare function nativeBridge(ptr: number, len: number): boolean;
declare namespace NativeHost {
    function version(): string;
}
"#,
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--caller",
            "web/types.tsx",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);

    assert!(
        text.contains("export interface HugeConfig { /* ..."),
        "got:\n{text}"
    );
    assert!(
        !text.contains("hidden_interface_field_marker"),
        "got:\n{text}"
    );
    assert!(
        text.contains("export enum HugeStatus { /* ..."),
        "got:\n{text}"
    );
    assert!(!text.contains("HiddenEnumMemberMarker"), "got:\n{text}");
    assert!(text.contains("export const UserCard ="), "got:\n{text}");
    assert!(
        !text.contains("hidden_jsx_arrow_body_marker"),
        "got:\n{text}"
    );
    assert!(
        text.contains("firstOp") && text.contains("secondOp"),
        "got:\n{text}"
    );
    assert!(
        !text.contains("hidden_first_op") && !text.contains("hidden_second_op"),
        "got:\n{text}"
    );
    assert!(
        text.contains("export namespace Metrics {")
            && text.contains("export function recordMetric"),
        "got:\n{text}"
    );
    assert!(!text.contains("hidden_ns_body"), "got:\n{text}");
    assert!(
        text.contains("declare function nativeBridge(ptr: number, len: number): boolean;"),
        "got:\n{text}"
    );
    assert!(
        text.contains("declare namespace NativeHost {"),
        "got:\n{text}"
    );

    // Targeting second declarator & namespace member directly works too.
    let target_out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "web/types.tsx:secondOp",
            "--target",
            "web/types.tsx:Metrics::recordMetric",
        ])
        .output()
        .unwrap();
    assert!(
        target_out.status.success(),
        "stderr: {}",
        stderr(&target_out)
    );
    let target_text = stdout(&target_out);
    assert!(target_text.contains("hidden_second_op"));
    assert!(target_text.contains("hidden_ns_body"));
}

#[test]
fn rust_tuple_struct_mod_enclosing_generic_trait_impl_cfg_all_test_and_safety() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/advanced.rs",
        r##"pub struct BigTuple(
    pub String,
    pub Vec<u8>,
    pub std::collections::BTreeMap<String, Vec<usize>>,
    pub Option<Box<dyn Send + Sync>>,
    pub std::sync::Arc<[u64; 16]>,
);

pub mod my_mod {
    pub fn helper(x: i32) -> i32 {
        let my_mod_helper_body = x + 10;
        my_mod_helper_body
    }

    pub fn other(x: i32) -> i32 {
        let hidden_my_mod_other = x - 1;
        hidden_my_mod_other
    }
}

pub struct Boxed<T>(T);

impl<'a, T> std::fmt::Display for &'a Boxed<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let boxed_fmt_body = f.write_str("boxed");
        boxed_fmt_body
    }
}

// SAFETY: pointer must be non-null
// and validly aligned for writes.
pub unsafe fn safety_demo(ptr: *mut u8, val: u8) {
    // SAFETY: inner invariant line 1
    // inner invariant line 2
    *ptr = val; // SAFETY: trailing write invariant
}

/* SAFETY: block invariant line 1
 * block invariant line 2
 */
pub unsafe fn block_safety_demo(ptr: *const u8) -> u8 {
    *ptr
}

#[cfg(all(test, unix))]
mod unix_tests {
    fn hidden_unix_test() {
        let secret_unix_test = 1;
        let _ = secret_unix_test;
    }
}

#[cfg(not(test))]
mod prod_only {
    pub fn prod_entry() -> i32 {
        let hidden_prod_body = 9;
        hidden_prod_body
    }
}

#[doc = r#"raw " // string"#]
pub fn sig_edges<'a>(
    a: &'a str, // trailing comment should not eat closing paren
    b: char,    // another comment
) -> (
    i32,
) {
    let _ = (a, b);
    (1,)
}
"##,
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/advanced.rs:my_mod::helper",
            "--target",
            "src/advanced.rs:Boxed::fmt",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);

    // P2-1: tuple struct folds with parens, not braces.
    assert!(
        text.contains("pub struct BigTuple(/* ... 5 fields */);"),
        "got:\n{text}"
    );
    assert!(!text.contains("pub struct BigTuple {"), "got:\n{text}");

    // P2-2: mod enclosing & generic/ref/trait impl matched.
    assert!(
        text.contains("my_mod_helper_body = x + 10;"),
        "got:\n{text}"
    );
    assert!(!text.contains("hidden_my_mod_other"), "got:\n{text}");
    assert!(text.contains("boxed_fmt_body"), "got:\n{text}");

    // P2-2: cfg(all(test, unix)) folds, cfg(not(test)) does NOT fold as test module.
    assert!(text.contains("mod unix_tests { /* ..."), "got:\n{text}");
    assert!(!text.contains("secret_unix_test"), "got:\n{text}");
    assert!(
        text.contains("pub fn prod_entry() -> i32 { /* ..."),
        "got:\n{text}"
    );

    // P2-4: multiline & trailing SAFETY comments preserved.
    assert!(
        text.contains("// SAFETY: pointer must be non-null"),
        "got:\n{text}"
    );
    assert!(
        text.contains("// and validly aligned for writes."),
        "got:\n{text}"
    );
    assert!(
        text.contains("// SAFETY: inner invariant line 1"),
        "got:\n{text}"
    );
    assert!(text.contains("// inner invariant line 2"), "got:\n{text}");
    assert!(
        text.contains("// SAFETY: trailing write invariant"),
        "got:\n{text}"
    );
    assert!(
        text.contains("/* SAFETY: block invariant line 1"),
        "got:\n{text}"
    );
    assert!(text.contains("* block invariant line 2"), "got:\n{text}");

    // Trait-name qualification (`Display::fmt`) matches trait impl method too.
    let trait_out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--target",
            "src/advanced.rs:Display::fmt",
        ])
        .output()
        .unwrap();
    assert!(trait_out.status.success(), "stderr: {}", stderr(&trait_out));
    assert!(stdout(&trait_out).contains("boxed_fmt_body"));

    // P1-7 & P2-5: raw string, line comments in signature, lifetimes, and 1-tuple preserved.
    assert!(
        text.contains("#[doc = r#\"raw \" // string\"#]"),
        "got:\n{text}"
    );
    assert!(
        text.contains("pub fn sig_edges<'a>(a: &'a str, b: char) -> (i32,) { /* ..."),
        "signature collapsed badly:\n{text}"
    );
}

#[test]
fn empty_files_never_emit_inverted_range_and_fallback_preserves_language_and_py_edges() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "empty.txt", "");
    write_file(dir.path(), "script.py", "print('hello top level')\n");
    write_file(
        dir.path(),
        "py_edges.py",
        r##"def compute(
    sep: str = '"#"',  # hash inside single-quoted string
    flag: bool = True,  # trailing comment
) -> tuple[int,]:
    x = 1  # SAFETY: trailing python safety note
    return (x,)
"##,
    );

    let out = engram_lens()
        .args([
            "pack",
            "--root",
            dir.path().to_str().unwrap(),
            "--caller",
            "empty.txt",
            "--caller",
            "script.py",
            "--caller",
            "py_edges.py",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let raw = stdout(&out);
    validate_json(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{raw}"));

    assert!(!raw.contains(":1-0"), "inverted 1-0 range emitted:\n{raw}");
    assert!(
        raw.contains("\"path\": \"script.py\",\n      \"language\": \"python\""),
        "fallback overwrote language to text:\n{raw}"
    );
    assert!(
        raw.contains("def compute(sep: str = '\\\"#\\\"', flag: bool = True) -> tuple[int,]:"),
        "python signature collapsed badly:\n{raw}"
    );
    assert!(
        raw.contains("# SAFETY: trailing python safety note"),
        "got:\n{raw}"
    );
}
