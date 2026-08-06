# Changelog

All notable changes to Cheat Engine CLI are documented here.

The project uses semantic package versions. The `v0.1` Git tag is the release tag for package version `0.1.0`.

## [Unreleased] - 0.3.0 development

### Added

- Add `freeze remove <TASK_ID>` to delete stopped, completed, or failed freeze/watch task history. Running tasks must be stopped first.
- Global numeric display radix selection (auto, dec, hex, oct, bin) for read/write, watch, scan result, table, and freeze views, with fixed-width integer bit-pattern formatting.
- status --all session summary for the attached target, scan state, task counts, address-table entries, active patches, enabled scripts, and applicable recovery plans.
- Optional patch-write byte assertions that reject stale code versions before creating a patch journal or owner.
- Read-only `state list` inventory schema for validated patch and Auto Assembler journals, including conservative ownership, exact target-identity status, recovery availability, stable ordering, and table/JSON/raw output.
- Explicit `recover list/show/apply` plans for interrupted patch and script operations, with exact target-identity gates, non-forcing patch restoration, original-byte confirmation, and conservative orphan-patch inference for the script commit gap.
- Preview-first `state prune` with a 30-day default retention period and explicit `--apply`; only unreferenced released journals qualify, while applied/prepared/unknown ownership and retained script dependencies are preserved. Applied entries are atomically moved into an in-root `pruned/` quarantine instead of being deleted.
- Versioned immutable trace-session journals for completed execute/write/access traces, with full target identity and bounded hit context, plus targetless read-only `trace list/show` in table, JSON, and raw formats.
- Stable trace session/hit page envelopes: list filtering by kind and target PID; hit filtering by thread or case-insensitive instruction address/text; first-hit-per-instruction deduplication; bounded offset/limit output. Trace sessions now appear as released state inventory entries and participate in retention-aware quarantine pruning.
- Additive schema-v1 trace hit context with module identity/offset and normalized x86/x64 general registers, plus targetless case-insensitive module name/path filtering.
- Explicit page-guard backend for write/access traces over unaligned 1-byte to 1-MiB ranges, with exact page-protection and Trap Flag restoration, best-effort peer isolation, backend-aware persistence, and x64/WOW64 completion/timeout/Ctrl+C/target-exit gates.
- Versioned pointer-map writer with target-width decoding, readable-target filtering, bounded external run sorting and merge fan-in, checksum verification, atomic directory publication, targetless list/show, cancellation cleanup, x64/WOW64 gates, and state inventory/quarantine integration.
- Bounded offline pointer-map traversal to module-owned roots with depth, signed-offset, alignment, module allow/deny and node/result controls; atomically persisted, checksummed and paged result sets now integrate with state inventory and quarantine.
- Immutable pointer rescan generations validate saved module-root chains against a new target identity and address, preserve lineage, record rejected paths and cumulative survival, and reject image/architecture mismatches. Verified multi-generation comparison adds presence-based stability ranking and bounded paging.
- Versioned immutable structure definitions and checksum-protected multi-instance snapshots, with integer/float/pointer/bytes/string/nested fields, offline same/different/changed comparison, bounded non-mutating auto-guess, atomic publication, reference-safe removal, state inventory, and whole-directory quarantine pruning.
- Bounded `inspect structure snapshot from-trace` import of unique effective addresses from persisted data traces, with exact target-identity matching and rejection of execute traces.
- `inspect structure shared-code-template` now emits the bounded, assert-guarded Shared Code skeleton used by the validated Step 9 workflow. The generated form can pass through the transactional AA checker/enable path when its original bytes, discriminator offset, and branch layout satisfy the safety gates.
- The AA read-only checker now encodes bounded dword base-plus-displacement compares and validates local conditional jump references. Code-cave transactions resolve those local branches before publication, while unsupported multi-write, external-symbol, and non-boundary payloads remain rejected.
- Code-cave payload layout now resolves local labels and relative `jmp`/`je`/`jne` branches in one iced-x86 pass before publication, preserves displacement correctness under cave relocation, and rejects duplicate or unresolved labels. Conditional payloads remain bounded by the existing 4091-byte cave budget.
- Real x64 and i686/WOW64 Shared Code gates now use one writer for player/enemy actors, condition on the structure discriminator, alter only the selected actor, disable back to the original writer, and verify both targets remain alive.
- Official Cheat Engine Tutorial Steps 2–9 were manually verified through the GUI/REPL workflow. Step 9 used `Tutorial-x86_64.exe` with the shared `movss [rbx+8],xmm0` writer, health offset `0x8`, team discriminator offset `0x14`, and a restart/auto-battle success check without freeze.
- Added target-bound read-only `inspect regions`, `inspect allocations`, and `inspect symbols` views for committed memory regions, tool-owned code caves, modules, address-table symbols, and enabled Auto Assembler symbols.
- Local v0.3 release packaging now produces a documented ZIP and SHA-256 sidecar; archive contents, checksum, version, and help surface were verified after the full x64/i686 gate.
- Independent Windows E2E now covers 26 scenarios, including inspect regions/symbols, Unicode state paths, and writable/executable scan-property filtering; CI and release workflows verify archive contents, SHA-256, and packaged version before publication.
- Unknown and String first scans now support writable/executable Windows page-protection filters, including combined filtering, persisted scan parameters, status reporting, and backward-compatible manifests.

### Changed

- Package version advanced to `0.3.0` for development of the user-mode investigation workflow; the released `v0.2` tag remains unchanged.
- `patch list` and `script list` are now strictly read-only. Prepared journal inspection no longer changes state or target memory; recovery requires an explicit `recover apply` command.

### Validation

- 252 Rust tests pass with 0 failed and 0 ignored, including page-protection filter contracts, assembled code-cave injection, real x64 and i686/WOW64 structure discrimination, conditional Shared Code behavior/restore, inspect views, checksum corruption rejection, reference protection, state inventory/quarantine, radix formatting, asserted patch writes, and all prior Tutorial Step 8 pointer gates.

## [0.2.0] - 2026-08-04

### Added

- Debugger domain contracts for thread architecture/context, backend capabilities, and session lifecycle states.
- Debugger-owned thread suspension guard that releases exactly one suspend-count increment on explicit resume or drop.
- Windows thread enumeration, x64/WOW64 context capture, and real-process suspend/inspect/resume coverage.
- Single-consumer Windows debug event loop with attach, process/thread/module/exception events, explicit continue ownership, safe detach, and target-exit handling.
- Session-owned debugger lifecycle: replacing or detaching a process session also detaches and joins its debugger worker.
- Worker-owned software breakpoints with INT3 classification, instruction-pointer rewind, Trap Flag single-step, deterministic re-arm, and peer-thread suspension across the original-byte window.
- Public finite `trace execute` workflow with automatic debugger startup/cleanup, bounded hit and timeout controls, and compact table/JSON/raw results.
- Per-thread x86/x64 hardware data-watchpoint ownership using available DR0-DR3 slots, precise DR6 hit handling, and restoration that preserves unrelated debugger state.
- Public finite `trace writes` and `trace accesses` workflows with new-thread synchronization, instruction attribution, bounded capture, timeout/cancellation cleanup, and compact table/JSON/raw results.
- Data trace hits now report the effective memory address, access width/type, displacement, and available base/index register values so pointer candidates can be investigated without exposing extra debugger plumbing commands.
- Stable-snapshot stop-the-world patch guard that suspends every live Windows target thread, preserves pre-existing suspend counts, and covers apply, rollback, restore, and restore rollback.
- Instruction-aware `patch nop` planning with a one-instruction default, explicit instruction counts, and boundary validation for legacy byte counts and jump overwrite ranges.
- Public `patch inject` code-cave workflow with nearby remote allocation, W^X publication, optional iced-x86 relocation of overwritten instructions, persistent allocation metadata, stop-the-world entry mutation, instruction-pointer-aware restore, and cave release.
- Added `patch inject-asm`, which assembles the bounded Intel-syntax instruction subset for the attached process bitness and routes it through the same transactional code-cave workflow. It supports `--preserve-original` and entry-byte `--expect` assertions; it intentionally does not claim full Auto Assembler/Lua or automatic relocation of payload-relative branches.
- Added `pointer resolve` for per-hop multi-level pointer diagnostics, and allowed `pointer scan` targets to use attached-process address expressions in addition to numeric addresses.
- Added `pointer find` (alias `pointer auto`) to automate verified map creation/reuse, reverse traversal, module-root filtering, ranking, and copy-pasteable multi-level expressions.
- A real i686 target and x64-to-WOW64 gate covering pointer width, thread context capture, software execute tracing, hardware write tracing, recoverable code-cave injection, and RX allocation release.
- Read-only `script check` for a bounded UTF-8 Auto Assembler foundation: strict `[ENABLE]`/`[DISABLE]` AST planning, allocation/symbol ownership validation, assert/AOB/data declarations, and iced-x86 assembly without attaching to or modifying a target.
- Transactional `script enable/disable/list` for the first executable AA slice: one asserted address and one fixed-width data replacement, with a persistent script instance linked to the stop-the-world patch journal, exact disable bytes, conflict detection, rollback, and idempotent recovery.
- Transactional execution of one canonical AA code-cave template: a 4096-byte near allocation, suspended-target assert recheck, one raw-byte payload and entry jump, automatic return jump, typed backward-compatible script journals, exact restore, and allocation release.
- Optional unique `aobscanmodule` resolution for the canonical AA cave, with bounded module-only scanning, zero/multiple-match rejection before journaling, incomplete-read rejection, and an absolute patch target guarded by the suspended-target assert.
- Cross-process patch-range ownership for active entry bytes and code-cave allocations, with overlap rejection under the repository lock and an AA preflight that avoids publishing a script instance on ordinary conflicts.
- Persistent single-symbol `registersymbol`/`unregistersymbol` lifecycle for the unique-AOB cave: target-identity scoping, cross-process script ownership, enabled-only case-insensitive resolution, namespace conflict checks, and backward-compatible instance journals.
- Bounded straight-line canonical AA cave payloads containing 1–64 raw-data or pre-encoded, position-independent `add dword ptr [BASE_REGISTER],IMMEDIATE` statements, with x64/WOW64 behavior and restore gates; control flow, payload labels/symbols, and addressing expressions remain rejected.

### Changed

- Package version advanced to `0.2.0` for the first increment of the complete Cheat Engine CLI roadmap.
- Auto Assembler, pointer scanning, and related capabilities are planned product work rather than permanent exclusions. Auto Assembler execution is currently limited to the gated single-write and canonical bounded straight-line code-cave transactions, optionally located and registered by one unique module AOB; general allocation, multi-symbol, process-wide AOB, labels/control flow inside payloads, and multi-write plans remain check-only.

### Validation

- 213 Rust tests pass with 0 failed and 0 ignored (thirty-five new debugger/trace/patch/pointer/injection/WOW64/AA/Tutorial workflow tests over v0.1).
- A headless target adapted from upstream Tutorial Unit6-Unit9 passes four public-CLI regressions: code-finder NOP/restore, single-pointer relocation, AA code injection/disable, and four-level pointer relocation within the original three-second gate.
- Real x64 and i686/WOW64 Step 7 targets enable the canonical AA cave, change the writer from subtract-one to add-two, disable it back to subtract-one, remain alive, and prove the RX allocation was released.
- Real x64 and i686/WOW64 targets repeat the AA cave lifecycle through `aobscanmodule`; x64 failure gates prove zero and multiple matches create no script journal and leave entry bytes untouched.
- Real and fake-backend gates prove duplicate scripts, partially overlapping raw patches, and writes into an owned cave are rejected without new journals or changes to the active owner.
- Real x64/WOW64 gates resolve an enabled registered symbol from a separate CLI process, accept case variants, reject a prepared duplicate owner, and stop resolving it after disable.
- Real Windows worker-thread test proves enumeration, suspension, register/context capture, explicit resume, and continued execution.
- Unit tests cover valid/invalid debugger state transitions and suspension cleanup with pre-existing suspend counts.
- Real child-process tests prove process/thread/module/initial-breakpoint delivery, exactly-once continue, detach without killing or stalling the target, and clean process-exit handling.
- Ten repeated debugger attach/detach cycles return the CLI process HANDLE count to baseline tolerance while the target remains alive.
- A real optimized target proves repeated software-breakpoint hits, internal single-step consumption, INT3 re-arm, explicit removal, armed detach rollback, and pending-hit detach without losing the interrupted instruction.
- A real CLI process captures two finite execution hits as one JSON result, reports a no-hit timeout, detaches cleanly in both paths, and leaves the target running.
- A real CTRL+BREAK cancellation waits until INT3 is armed, returns exit code 130, restores the original byte, detaches, and proves the target can execute the instruction afterward.
- A real worker-thread test proves a hardware write watchpoint traps through DR6 and restores every owned debug-register slot without disturbing the target.
- Real CLI tests resolve the instructions that write and access a watched address, preserve the target across consecutive trace sessions, and prove DR cleanup after normal completion, no-hit timeout, and CTRL+BREAK cancellation.
- An optimized real-process Tutorial Step 5 equivalent traces the health write, rejects a split-instruction byte count, NOPs the complete writer, proves the value no longer changes, restores the journal, and proves normal behavior returns.
- An optimized real-process Tutorial Step 6 equivalent identifies the accessed pointee and its base register, finds the module-owned pointer slot through the public exact pointer scan, relocates the pointee, and proves `freeze` follows the dereference expression. This is a complete manual pointer workflow; automatic Pointer Scanner traversal and pointer-map persistence remain planned work.
- An optimized real-process Tutorial Step 7 equivalent redirects a deterministic `sub [rcx],1` writer through a private execute/read cave, changes behavior to `add [rcx],2`, keeps the target alive, restores the journal, releases the cave, and proves the original decrement resumes.
- The same Step 7 transaction passes against a real i686 process from the x64 CLI. The gate also caught and now covers Windows' distinct `STATUS_WX86_SINGLE_STEP`/`STATUS_WX86_BREAKPOINT` debug exception codes instead of forwarding them into the target.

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
