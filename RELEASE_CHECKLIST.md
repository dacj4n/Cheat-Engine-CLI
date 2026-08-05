# Release Checklist

This checklist separates already-proven local gates from remaining conservative 1.0 release requirements. Checked items have current evidence; unchecked items must not be described as completed.

## v0.3 development gate

- [x] Package version advanced to `0.3.0` while preserving the closed `v0.2` release evidence
- [x] `state list` validates and aggregates patch/script journals without requiring a target
- [x] State inventory uses conservative ownership and exact target-identity status semantics
- [x] State inventory is read-only: no recovery, cleanup, root creation, or journal rewrite
- [x] Empty table/JSON/raw output and corrupt-journal failure contracts are covered
- [x] Add explicit recovery planning and application without implicit list-time mutation
- [x] Add preview-first, retention-bounded state pruning with released-ownership and script-reference gates
- [x] Add immutable persistent trace-hit sessions with targetless read-only list/show
- [x] Add trace kind/PID/thread/instruction/unique filters, bounded paging, inventory, and retention-aware pruning
- [x] Persist module identity and normalized x86/x64 register context for new trace hits, with offline module filtering and backward-compatible reads
- [x] Add explicit page-guard trace backend with unaligned/large-range support, backend-aware persistence, risk warnings, x64/WOW64 TF handling, and cleanup gates
- [x] Add a versioned, externally sorted pointer-map writer with checksum, atomic publication, cancellation cleanup, x64/WOW64 capture, inventory, and quarantine
- [x] Add bounded pointer-map traversal to module roots with deterministic ranking, atomic result persistence, paging, verification, inventory, and quarantine
- [x] Add immutable cross-lifetime pointer rescan, verified multi-generation comparison, stability scoring, and x64/WOW64 repeated-relocation gates
- [x] Add structure definition, immutable snapshots, bounded comparison/auto-guess, and x64/WOW64 gates
- [x] Add multi-instruction AA and Shared Code conditional injection
- [x] Close the automated Tutorial Step 8 x64/WOW64 pointer-scan and rescan gates
- [x] Close Tutorial Step 9 x64/WOW64 Shared Code gates
- [x] Add a four-player float-health Step 9 gameplay target with shared hit writer, tick, and reset regression
- [x] Add target-bound inspect regions, allocations, and symbols views
- [x] Add a documented headless CLI walkthrough and evidence matrix for internal-equivalent Tutorial Steps 2-9
- [x] Manually complete official packaged Tutorial Steps 5-8 on x86/x64
- [ ] Validate the official final-game-process Shared Code level with disable/recover evidence (Step 9)

## v0.2 development gate

- [x] Package version advanced to `0.2.0` without changing the stable v0.1 CLI contract
- [x] Debugger lifecycle rejects invalid state transitions
- [x] Debugger-owned suspension restores exactly its own suspend-count increment
- [x] Windows backend enumerates target threads and captures x64/WOW64 contexts
- [x] Real Windows worker thread is suspended, inspected, resumed, and observed running again
- [x] Debug event loop handles attach, process/thread/module events, exceptions, exactly-once continue, detach, and target exit
- [x] Ten real debugger attach/detach cycles return HANDLE usage to baseline tolerance without killing the target
- [x] Software breakpoint and single-step reinsertion leave no INT3 or suspended thread behind
- [x] Public `trace execute` has bounded capture, timeout, JSON, Ctrl+C, and debugger cleanup contracts
- [x] Hardware watchpoints support stable finite `trace writes/accesses`, decoded instruction attribution, new-thread synchronization, and DR cleanup on completion, timeout, and Ctrl+C
- [x] Instruction-aware NOP/restore passes an automated optimized real-process equivalent of Tutorial Step 5
- [x] Access context, exact pointer scan, relocation, and dereference freeze pass an automated optimized real-process equivalent of Tutorial Step 6
- [x] Recoverable W^X code-cave injection and release pass an automated optimized real-process equivalent of Tutorial Step 7
- [x] A real i686 target passes x64-hosted WOW64 context, software-execute and hardware-write trace, code injection, restore, and allocation-release gates
- [x] Read-only Auto Assembler `script check` rejects malformed/unsafe/partial input and emits a stable complete plan without target access
- [x] Asserted single-write Auto Assembler enable/disable uses persistent script and patch journals, rejects conflicts before mutation, restores exactly, and is idempotent
- [x] Canonical raw-byte Auto Assembler code-cave enable/disable rechecks assert under suspension and passes x64/WOW64 behavior, restore, target-liveness, and allocation-release gates
- [x] Canonical AA caves support unique module-scoped AOB resolution; zero/multiple/incomplete matches reject before journaling or mutation
- [x] Active patch entries and code-cave allocations have cross-process range ownership; scripts preflight ordinary overlaps before journaling and patch transactions atomically recheck before allocation or mutation
- [x] Unique-AOB caves may persist one registered entry symbol with target-identity scoping, cross-process ownership, enabled-only resolution, and disable/recovery release semantics
- [x] Canonical AA caves accept 1–64 bounded raw-data or pre-encoded position-independent memory-add payload statements and reject control flow, payload labels, and symbolic operands; x64/WOW64 behavior and restore gates pass
- [x] Headless upstream-logic Tutorial Unit6/Step 5 target completes find-writes, instruction NOP, unchanged-value proof, restore, and resumed writes through the public CLI
- [x] Headless upstream-logic Tutorial Unit7/Step 6 target completes access trace, stable pointer expression, relocation, and the three-second 5000-value gate through the public CLI
- [x] Headless upstream-logic Tutorial Unit8/Step 7 target changes subtract-one to add-two through AA, then disables back to subtract-one through the public CLI
- [x] Headless upstream-logic Tutorial Unit9/Step 8 target relocates all four pointer levels and passes the three-second 5000-value gate through the public CLI

## v0.1 milestone closeout

- [x] Cargo package version is `0.1.0`; release tag alias is `v0.1`
- [x] Changelog records delivered features, validation, and known limitations
- [x] Release workflow accepts `vMAJOR.MINOR` only when the Cargo patch version is zero
- [x] Release package contains the changelog, migration guide, both READMEs, license, completion, and `ce.exe`
- [x] Current local automated gate passes before tagging

After this checklist is committed, create the annotated `v0.1` tag on that exact closeout commit. The tag itself is verified with `git show v0.1` and is not represented as a pre-checked repository file state.

## Current local automated gate

- [x] `cargo fmt --all -- --check`
- [x] `cargo clippy --workspace --all-targets -- -D warnings`
- [x] `cargo test --workspace --all-targets -- --test-threads=1`
- [x] `cargo build --workspace --release --locked`
- [x] 252 Rust tests pass with 0 failed and 0 ignored
- [x] Independent Windows x64 target E2E passes 26/26 scenarios, including inspect, Unicode state paths, and scan-property filtering
- [x] Clean target-directory release reproduction
- [x] No public command uses `todo!()`, `unimplemented!()`, or an experimental placeholder
- [x] 10,000,000-result ResultStore pressure and random-page test
- [x] 100 attach/detach cycles return HANDLE usage to baseline tolerance
- [x] Repeated finite freeze/watch tasks are joined
- [x] 30-minute real REPL freeze/watch soak with 18,000 snapshots
- [x] Real CTRL+BREAK scan cancellation exits 130 without partial active state
- [x] Corrupt manifest, checksum, active pointer, table, and patch-journal contracts
- [x] Atomic publish/update failure recovery tests
- [x] Deterministic AddressExpression, AOB, CT, manifest, ValueCodec, and patch mutation/property corpora
- [x] Transactional patch apply/restore, protection restore, conflict, and crash-recovery tests
- [x] Stable table/JSON/raw output contracts, including `scan reset`
- [x] Windows x64 ZIP, PowerShell completion, and SHA-256 packaging
- [x] No cargo, rustc, ce, scanner, or test-target process remains after verification
- [x] RustSec advisory audit succeeds locally; CI/release enforce `rustsec/audit-check@v2`
- [x] Local v0.3 release archive contains the documented files, passes SHA-256 verification, and reports `ce 0.3.0` with inspect in help

## Conservative 1.0 blockers

- [ ] Run the current CI workflow successfully from a clean Windows GitHub runner
- [ ] Run the current tag release workflow successfully without publishing a production tag
- [x] Add and pass a real i686/WOW64 target E2E matrix
- [x] Define and implement a stable-snapshot stop-the-world target-thread policy for executable-page patching
- [x] Add consistent region/module and memory-property filters to Unknown and String first scans
- [x] Add compact TTY-only progress for long scans without contaminating JSON/raw stdout
- [x] Add user-facing state inventory and pruning for old target identities
- [ ] Test a documented matrix of real user-mode applications, permission levels, Unicode paths, target exit/restart, and high-allocation workloads
- [ ] Confirm access-denied and administrator guidance on a clean non-developer Windows account

## Release operation

- [ ] Confirm `Cargo.toml` version and `vX.Y.Z` tag match
- [x] Review English and Chinese README feature tables and examples against `ce --help`
- [x] Review migration guide and generate release notes
- [x] Build the release archive locally with the release packaging script
- [x] Confirm the local archive contains only the documented files
- [ ] Download the published ZIP and verify its SHA-256
- [x] Confirm extracted `ce.exe --version`, `--help`, and completion generation
- [x] Confirm no service, driver, agent, or background process is installed
- [ ] Promote the package to `1.0.0` only after every conservative blocker is complete

## Post-release monitoring

- [ ] Record Windows version, target architecture, command, output mode, and exit code for every reported compatibility issue
- [ ] Treat state/output schema changes as versioned compatibility changes
- [ ] Do not expand the 1.0 product scope through undocumented experimental commands
