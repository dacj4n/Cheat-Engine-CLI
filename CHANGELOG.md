# Changelog

All notable changes to Cheat Engine CLI are documented here.

The project uses semantic package versions. The `v0.1` Git tag is the release tag for package version `0.1.0`.

## [0.1.0] - 2026-08-03

### Added

- Single `ce.exe` Windows x64 command-line application with no agent, daemon, service, injected scanner, or kernel driver.
- Explicit one-shot target selection and stateful REPL sessions.
- Process listing, identity validation, module enumeration, typed memory read/write, dump, x86/x64 assembly, and disassembly.
- Shared address expressions with module names, arithmetic, symbols, parentheses, and pointer dereferences.
- Exact, Unknown, Next, AOB, UTF-8, and UTF-16 scans.
- Disk-backed generation ResultStore with checksums, atomic publication, paging, undo, reset, cancellation, and corruption detection.
- Session-owned finite watch and freeze tasks with cancellation and join semantics.
- Stable `.cecli.json` address tables and safe Cheat Engine CT subset import/export.
- Transactional patch write/NOP/JMP operations with persistent journals, verification, protection restore, instruction-cache flush, rollback, and restore.
- Stable table, JSON, raw, and JSON Lines output contracts with classified exit codes.
- PowerShell completion, Windows ZIP packaging, SHA-256 generation, CI, release workflow, migration guide, and independent E2E harness.

### Fixed

- Process HANDLE ownership, target identity/PID reuse, session isolation, target-exit handling, and task cleanup.
- Partial memory I/O reporting and 32-bit pointer-width range validation.
- Cross-chunk AOB/string matching and scan generation recovery.
- Atomic table, active-pointer, manifest, and patch-journal failure behavior.
- Safe CT XML parsing with DTD, ENTITY, external-resolution, Lua, and Auto Assembler rejection.
- `scan reset` table/JSON/raw success output contract.
- Removal of the unused `indicatif -> number_prefix` dependency and its maintenance warning.

### Validation

- 178 Rust tests, 0 failed, 0 ignored.
- 22/22 independent Windows x64 cross-process E2E scenarios.
- 10,000,000-result storage pressure test.
- 100 attach/detach HANDLE-return test.
- 200 finite freeze/watch join cycles.
- 30-minute REPL soak with 18,000 snapshots.
- Real CTRL+BREAK cancellation with exit code 130 and no partial active generation.
- RustSec audit: 0 vulnerabilities and 0 warnings.

### Known limitations

- No debugger, breakpoints, trace, or “find out what accesses/writes this address”.
- No automatic pointer scanner, Auto Assembler, Lua, code-cave allocation, DLL injection, speedhack, structure dissect, remote protocol, or kernel driver.
- Unknown and String first scans do not yet accept region/module or memory-property filters.
- A real i686/WOW64 E2E target is not yet part of the release matrix.
- Executable-page patch transactions do not suspend every other target thread; patch only paused or non-executing code.
- Long scans do not yet have compact TTY progress, and old persistent state has no user-facing inventory/prune command.

These limitations define the starting scope for the next major development plan; they are not hidden v0.1 features.
