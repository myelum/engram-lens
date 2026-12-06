## Summary

<!-- Briefly describe what changed and why. -->

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo nextest run`
- [ ] `cargo deny check`

## Security & Portability Notes

- [ ] No hardcoded local paths, secrets, or personal metadata
- [ ] Cross-platform impact considered (Linux / macOS / Windows)
- [ ] Output bounds, timeouts, and SSRF/path safety invariants preserved
