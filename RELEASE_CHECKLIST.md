# Release Checklist

## Automated release gate

- [x] `cargo fmt --all -- --check`
- [x] `cargo clippy --workspace --all-targets -- -D warnings`
- [x] `cargo test --workspace --all-targets -- --test-threads=1`
- [x] `cargo build --workspace --release --locked`
- [x] 178 Rust tests pass with 0 failed and 0 ignored
- [x] Independent Windows target E2E passes 22/22 scenarios
- [x] Clean target-directory release reproduction
- [x] 0 ignored tests and no public stubs
- [x] 10,000,000-result ResultStore pressure test
- [x] 100 attach/detach HANDLE-return test
- [x] 30-minute real REPL freeze/watch soak with 18,000 snapshots
- [x] Real CTRL+BREAK scan cancellation with exit code 130 and no partial active state
- [x] Corrupt manifest, checksum, active pointer, table, and patch-journal contracts
- [x] Atomic publish/update failure recovery tests
- [x] Deterministic AddressExpression, AOB, CT, manifest, ValueCodec, and patch mutation/property corpora
- [x] Windows x64 ZIP, PowerShell completion, and SHA-256 packaging
- [x] No cargo, rustc, ce, scanner, or test-target process remains after verification
- [x] RustSec advisory audit succeeds locally; CI/release also enforce `rustsec/audit-check@v2`

## Release operation

- [ ] Confirm the version in `Cargo.toml` and tag `vX.Y.Z` match
- [ ] Run CI and release workflows from a clean Windows runner
- [ ] Review generated release notes and migration guide
- [ ] Verify the published ZIP checksum after download
- [ ] Promote the package version to `1.0.0` only after every checkbox is complete
