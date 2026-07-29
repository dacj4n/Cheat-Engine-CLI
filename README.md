# Cheat Engine CLI (`ce`)

A Windows command-line memory scanner and editor inspired by Cheat Engine's core workflow.

The project is being rebuilt around a small stable command surface. The current baseline supports local process discovery, typed memory reads and writes, value/AOB/string scans, paged result viewing, memory dumps, x86/x64 disassembly, instruction encoding, and an in-session JSON address table. Removed experimental subsystems are not exposed as commands.

## Requirements

- Windows x64 host
- Rust stable toolchain
- Permission to open the target process for query, read, write, and memory operations

## Build

```powershell
cargo build --release
target\release\ce.exe --help
```

The default release build produces one executable and does not start an agent, daemon, injected scanner, or helper service.

Generate completion for the shell you use, for example:

```powershell
ce completion powershell > ce.ps1
```

Create the distributable ZIP and SHA-256 checksum locally with:

```powershell
.\scripts\package-release.ps1
```

The archive contains `ce.exe`, both READMEs, the license, the migration guide, and the generated PowerShell completion script. Version tags in the form `vX.Y.Z` run the complete release gate, including a RustSec dependency audit, before publishing the same assets.

For installation, extract the archive to a user-owned directory, add that directory to `PATH`, and dot-source `ce-completion.ps1` from your PowerShell profile if completion is desired. No service, driver, or background component is installed.

## Core Workflow

One-shot commands select their target explicitly:

```powershell
ce ps --name game
ce --process 1234 status
ce --process 1234 modules
ce --process 1234 read 0x7FF612341000 --type i32
ce --process 1234 write 0x7FF612341000 999 --type i32
ce --process 1234 patch nop 0x7FF612341000 --count 5
ce --process 1234 patch list
ce --process 1234 patch restore PATCH_ID
```

Use the REPL for a stateful attach/scan/refine workflow:

```text
ce repl 1234
scan exact 100 --type i32
scan next decreased
scan results --offset 0 --limit 20
read 0x7FF612341000 --type i32
write 0x7FF612341000 999 --type i32
freeze start 0x7FF612341000 999 --type i32
freeze list
exit
```

Scan completion prints one summary row. Addresses are shown only by `scan results`, which is explicitly paged.
One-shot freeze is finite and explicit, for example `ce --process 1234 freeze start 0x7FF612341000 999 --ticks 100`.
Watch prints compact periodic snapshots and stops after the requested number of successful reads:

```powershell
ce --process 1234 watch 0x7FF612341000 game.exe+0x1234 --type i32 --interval 500 --count 10
```

Use `--output json` for JSON Lines (one complete JSON object per snapshot) or `--output raw` for timestamped TSV.

Address tables use stable IDs and the internal `.cecli.json` format. Live reads are explicit:

```text
table add 0x7FF612341000 --type i32 --description Health
table list
table list --live
table set 1 999
table freeze 1 --ticks 100
table import-ct game.CT
table export-ct game-export.CT
```

CT import never executes Lua or Auto Assembler. Unsupported entries are always reported. Modified imported tables require `table export-ct ... --allow-lossy` if opaque CT content cannot be preserved.
For one-shot commands, load entries and symbols with `--table FILE.cecli.json`, for example `ce --process 1234 --table game.cecli.json table set 1 999`.

## Commands

| Command | Purpose |
|---|---|
| `ps` | List and filter running processes |
| `attach`, `detach`, `status` | Manage the current REPL target |
| `modules` | List loaded modules |
| `read`, `write` | Read or write a typed value |
| `scan exact`, `scan unknown` | Start a numeric scan |
| `scan aob`, `scan string` | Start a byte-pattern or text scan |
| `scan next` | Refine the current result set |
| `scan results`, `scan status`, `scan undo`, `scan reset` | Inspect, roll back, or clear scan state |
| `freeze start`, `freeze list`, `freeze stop` | Run and manage session-owned value locks |
| `watch` | Stream finite, periodic snapshots for one or more addresses |
| `patch write`, `patch nop`, `patch jump` | Apply a verified transactional byte patch |
| `patch list`, `patch restore` | Inspect or restore persistent patch journals |
| `dump`, `disasm`, `asm` | Inspect bytes and encode/decode x86/x64 instructions |
| `table` | Manage stable address entries, real freeze tasks, `.cecli.json`, and safe CT import/export |
| `completion` | Generate native PowerShell completion |
| `repl` | Start an interactive session |

Supported scalar types are `i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `i64`, `u64`, `f32`, `f64`, and `ptr`; byte and text operations also accept `bytes`, `string`, and `unicode` where applicable.

Address arguments accept decimal/hex literals, exact module names, arithmetic, parentheses, and pointer dereferences, for example `game.exe+0x1234` or `[[game.exe+0x1234]+0x10]`. Quote module names containing spaces or operators: `"my-game.exe"+0x20`.

Output modes are `table`, `json`, and `raw`:

```powershell
ce --output json ps --name game
ce --process 1234 --output raw read 0x7FF612341000 --type i32
```

Use `--state-dir PATH` to choose where scan state and REPL history are stored. Use `--table FILE.cecli.json` to load an address table for a one-shot command or as the initial REPL table.

## Scope

Version 1.0 intentionally excludes debugger/trace commands, injection, speedhack, Auto Assembler and Lua execution, automatic pointer scanning, structure dissect, kernel drivers, remote protocols, and background agents. Patch commands operate only through persistent verified transactions; they do not allocate remote code or inject modules.

The current implementation status is in [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md). The authoritative architecture and completion criteria are in [docs/FINAL_REFACTORING_PLAN.md](docs/FINAL_REFACTORING_PLAN.md).

## Verification

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

Build the independent Windows validation target and run the real cross-process E2E suite with:

```powershell
New-Item -ItemType Directory -Path artifacts -Force | Out-Null
rustc --edition 2021 -C opt-level=2 -C debuginfo=0 tools\validation-target.rs -o artifacts\ce-validation-target.exe
cargo build --release --locked
.\scripts\run-independent-e2e.ps1
```

The independent suite covers 22 process discovery, typed I/O, address-expression, scan, watch, freeze, patch, assembly, completion, error, and output-contract scenarios. Generated EXEs, state, and command logs are written below `artifacts/` and are not committed.

Run the real REPL soak gate with `./scripts/run-repl-soak.ps1`; it defaults to 30 minutes. The current repository baseline is 178 passing Rust tests plus 22/22 passing independent E2E scenarios. See [MIGRATION.md](MIGRATION.md) and [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) before publishing a version.

## License

MIT. The bundled `docs/cheat-engine` source snapshot is research material with its own upstream licensing terms and is not part of this Rust implementation's MIT source.
