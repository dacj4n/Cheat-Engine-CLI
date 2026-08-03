# Migration Guide

This guide describes migration from the pre-refactor workspace and experimental command surface to the stable `ce 0.1.0` architecture. The `0.2.0` development line preserves this command surface while rebuilding debugger capabilities behind tested backend contracts.

## Product-scope changes

The current CLI intentionally removes the old experimental agent, injected scanner, debugger, remote protocol, pointer scanner, Auto Assembler, Lua, injection, speedhack, and structure-dissection commands. There are no compatibility aliases for removed commands because several old implementations were incomplete or unsafe.

Current supported replacements:

| Old usage or assumption | Current replacement |
|---|---|
| Persistent attach across separate CLI invocations | Use global `--process PID|NAME` for each one-shot command |
| Stateful terminal workflow | Use `ce repl TARGET` and REPL `attach`/`detach` |
| In-memory-only scan session | Use persistent `scan exact/unknown/aob/string`, `scan next`, `scan results`, `scan undo`, and `scan reset` |
| Printing every result after a scan | Use explicit bounded `scan results --offset N --limit N` |
| Ad-hoc address parsing | Use the shared module/arithmetic/pointer `AddressExpression` syntax |
| Old CT/address records | Use `.cecli.json`; import/export `.CT` through the safe adapter |
| Unjournaled code writes | Use `patch write`, `patch nop`, or `patch jump`, then retain the generated journal for restore |
| Background daemon freeze | Use session-owned REPL freeze or a finite one-shot `--ticks` operation |

## Command examples

```powershell
ce ps --name game
ce --process 1234 status
ce --process 1234 read game.exe+0x1234 --type i32
ce --process 1234 scan exact 100 --type i32
ce --process 1234 scan results --offset 0 --limit 20
```

Stateful equivalent:

```text
ce repl 1234
scan exact 100 --type i32
scan next decreased
scan results --limit 20
table add game.exe+0x1234 --type i32 --description Health
table save game.cecli.json
exit
```

## Persistent-state migration

Before upgrading, back up the selected `--state-dir`, `CE_STATE_DIR`, or default `%LOCALAPPDATA%\ce-cli` directory.

Current schemas:

| State | Current schema | Compatibility behavior |
|---|---:|---|
| Internal address table | `1` | Legacy entries without stable IDs are assigned monotonic IDs during load |
| Scan session | `4` | Supported older sessions are migrated; unsupported or invalid manifests fail explicitly |
| Patch journal | `1` | Bound to complete target identity; cannot restore into another process lifetime |
| Machine output | `1` | JSON consumers should reject unknown future schema versions |

Do not edit active pointers, generation manifests, checksums, or patch journals manually. If a stored scan is unsupported or damaged, run `scan reset` and rescan. Corrupt state is rejected rather than silently trusted.

## Address-table and CT migration

- Internal editable tables should use `.cecli.json`.
- Loading a table does not read or write target memory unless a live operation is explicitly requested.
- `table list` is offline; `table list --live`, `table set`, and `table freeze` access the target.
- CT XML is only a safe interoperability adapter.
- Lua and Auto Assembler content is never executed.
- `table import-ct --strict` rejects the entire file when unsupported entries exist.
- Unmodified imported CT content may be exported losslessly from retained opaque source.
- After editing, `table export-ct --allow-lossy` is required when opaque content cannot be preserved.

## Patch migration and safety

Patch journals contain target PID, creation time, normalized image path, architecture, pointer width, original bytes, replacement bytes, page protections, and operation state. A journal from a previous process lifetime is stale even if Windows reuses the PID.

The patch layer verifies writes, restores page protections, flushes the instruction cache, and attempts rollback. It currently does not suspend every other target thread. Do not assume that patching actively executing instructions is atomic; pause the target or patch code known not to be running.

## Output migration

Use one of the stable global output modes:

```powershell
ce --output table ...
ce --output json ...
ce --output raw ...
```

- JSON finite commands emit one schema-versioned envelope.
- Watch JSON emits one complete JSON object per line.
- Errors are written to stderr and return a non-zero classified exit code.
- Successful command data is written to stdout.
- `scan reset` now emits stable table/JSON/raw success output.

Automation should validate `schema_version`, `command`, and `ok` instead of parsing human table text.

## Upgrade and rollback

Upgrading the executable requires replacing only `ce.exe`; no service, driver, agent, or background component needs migration. Keep a backup of the previous executable and state directory until the new version has opened the required tables and scans successfully.

When rolling back, do not assume a newer scan schema can be opened by an older executable. Preserve separate state directories per version when rollback is important:

```powershell
ce --state-dir .\state-0.1.0 ...
```

## Moving to 1.0

Version 1.0 must preserve the public command, state, and output contracts above unless release notes define an explicit versioned migration. Before bumping the version, complete the unchecked conservative release blockers in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md), run the committed workflows on a clean Windows runner, and verify the downloaded archive checksum.
