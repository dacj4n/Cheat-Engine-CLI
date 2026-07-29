# Migration Guide

## Pre-1.0 workspace to 0.1.0

The refactored CLI intentionally removes the experimental agent, injected scanner, debugger, remote, pointer-scanner, Auto Assembler, Lua, injection, speedhack, and structure-dissection command surfaces. There are no compatibility aliases for those removed commands.

Use these stable replacements:

- Select one-shot targets with `--process PID|NAME`; use `ce repl TARGET` for a stateful session.
- Replace old in-memory scan state with the persistent `scan exact/unknown/aob/string`, `scan next`, `scan results`, `scan undo`, and `scan reset` workflow.
- Store address tables as `.cecli.json`; import or export `.CT` only through `table import-ct` and `table export-ct`.
- Replace direct code writes with `patch write`, `patch nop`, or `patch jump`, and retain the generated patch journal for restoration.

## Persistent state

Before upgrading, back up the directory selected by `--state-dir` or the default `%LOCALAPPDATA%\ce-cli` directory.

- Address-table format version: `1`. Legacy entries without stable IDs are migrated during load and receive monotonic IDs.
- Scan manifest schema: `2`. Unsupported or damaged scan state is rejected explicitly; run `scan reset` and rescan rather than editing state files.
- Patch journal schema: `1`. Journals include the complete target identity and cannot be restored into another process lifetime.
- Machine-output schema: `1`. JSON consumers should reject unknown future schema versions.

No import operation executes Lua or Auto Assembler content. Unsupported CT content is reported, and modified lossy exports require `--allow-lossy`.

## Moving to 1.0

The 1.0 release must preserve the command and schema contracts above unless its release notes explicitly document a versioned migration. Copying only `ce.exe` is sufficient to upgrade the program; no service, driver, agent, or background component needs migration.
