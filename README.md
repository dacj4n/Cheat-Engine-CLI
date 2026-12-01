# Cheat Engine CLI (`ce`)

> 中文文档：[README_zh.md](README_zh.md) / Chinese documentation

[![`ce` attached to Plants vs. Zombies](screenshot/ce%20attach%20pvz.png)](screenshot/ce%20attach%20pvz.png)

*Example: `ce` attached to `PlantsVsZombies.exe`, scanning and freezing the in-game sun value from the REPL.*

`ce` is a Windows command-line memory scanner and editor inspired by Cheat Engine's core user-mode workflow. It is designed for local, authorized process inspection and automation with a small, stable command surface and predictable output.

The current release package is `0.2.0`, closed by the `v0.2` tag. The current development package is `0.3.0`; v0.2 remains the released baseline while v0.3 extends the scan, pointer, trace, structure, recovery, and safe-injection workflow.

## Highlights

- One self-contained `ce.exe`: no agent, daemon, service, injected scanner DLL, remote endpoint, or kernel driver.
- Process discovery, module/region inspection, and exact/unknown/AOB/string scans with checksummed, paged generations.
- Typed read/write, multi-address watch/freeze, and automatic multi-level pointer discovery and resolution.
- Finite debugger tracing (INT3, hardware DR0–DR3, PAGE_GUARD) with immutable, read-only trace sessions.
- Transactional patches and code caves with thread-safe restore, plus a bounded safe Auto Assembler subset.
- Persistent address tables with safe CT import/export and `table`/`json`/`raw` output contracts.
- Conservative state ownership, quarantine-based pruning, and non-forcing recovery for interrupted operations.

## What it is

The supported workflow is:

```text
find a process
  -> inspect modules
  -> scan or resolve an address
  -> refine and page results
  -> read, write, watch, or freeze a value
  -> optionally store it in an address table
  -> optionally apply and restore a verified byte patch
```

The default build produces one `ce.exe`. It does not install or start an agent, daemon, service, injected scanner DLL, remote endpoint, or kernel driver.

## Current maturity

- The latest full workspace gate passes 252 Rust tests with 0 failed (140 library tests plus real-process, tutorial, and WOW64 suites).
- Tutorial Steps 2-9 have been manually validated against the GUI/tutorial workflow. Step 9's real shared-code injection was verified after restarting auto battle; see [`docs/TUTORIAL_STEPS_2_9.md`](docs/TUTORIAL_STEPS_2_9.md).
- The independent Windows target suite passes 26/26 real cross-process scenarios, including writable/executable scan-property filtering.
- Official packaged Tutorial/game-process validation is still an explicit release gate; see [`docs/TUTORIAL_STEPS_2_9.md`](docs/TUTORIAL_STEPS_2_9.md).
- A 10,000,000-result ResultStore pressure test passes without loading all results into memory.
- 100 attach/detach cycles return HANDLE usage to baseline.
- Repeated freeze/watch tasks are cancelled and joined without orphan threads.
- A 30-minute real REPL soak completed 18,000 watch snapshots.
- Real CTRL+BREAK scan cancellation exits with code 130 and publishes no partial generation.
- Formatting, Clippy with `-D warnings`, locked release build, packaging, and RustSec audit pass locally.

This evidence supports the documented core workflow. It does not prove compatibility with every game, protected process, anti-cheat system, Windows build, or 32-bit target.

## Requirements

- Windows x64 host
- Rust stable toolchain when building from source
- Permission to query and open the target process for the requested operation
- Administrator rights when the target's integrity level requires them

Use the tool only on software and processes you are authorized to inspect or modify. Processes protected by anti-cheat, PPL, a kernel driver, or stronger integrity boundaries are outside the supported scope.

## Build and run

```powershell
cargo build --release --locked
.\target\release\ce.exe --version
.\target\release\ce.exe --help
```

The release executable is:

```text
target\release\ce.exe
```

Create the distributable ZIP and SHA-256 checksum:

```powershell
.\scripts\package-release.ps1
```

The archive contains `ce.exe`, English and Chinese READMEs with their `screenshot/` image, the license, changelog, migration guide, and PowerShell completion script. Installation is only extraction to a user-owned directory and optionally adding that directory to `PATH`.

Generate completion manually:

```powershell
ce completion powershell > ce-completion.ps1
```

## Quick start

List or filter processes:

```powershell
ce ps
ce ps --name game
```

One-shot commands select a target explicitly by PID or an unambiguous process name:

```powershell
ce --process 1234 status
ce --process 1234 status --all
ce --process 1234 modules
ce --process 1234 read 0x7FF612341000 --type i32
ce --process 1234 read 0x7FF612341000 --type i32 --radix hex
ce --process 1234 write 0x7FF612341000 999 --type i32
```

Use the REPL for a stateful attach/scan/refine workflow:

```text
ce repl 1234
status
status --all
scan exact 100 --type i32
scan next decreased
scan results --offset 0 --limit 20 --radix hex
scan status
read 0x7FF612341000 --type i32 --radix hex
write 0x7FF612341000 999 --type i32
freeze start 0x7FF612341000 999 --type i32
freeze list
freeze stop 1
freeze remove 1
exit
```

`status --all` summarizes the target, scan matches, task counts, table entries, active patches, enabled scripts, and recoverable operations. `--radix auto|dec|hex|oct|bin` is available for `read`, `write`, `watch`, `scan results`, `table list`, and `freeze list`; `auto` preserves the type's default display and explicit integer bases use fixed-width memory bit patterns.

`attach` and `detach` manage the current REPL target. They are intentionally not persistent one-shot session commands; use global `--process TARGET` outside the REPL.

## Address expressions

Every address-taking command uses the same parser. Supported forms include:

```text
123456
0x7FF612341000
game.exe+0x1234
"my-game.exe"+0x20
(game.exe+0x1000)-0x10
[game.exe+0x1234]
[[game.exe+0x1234]+0x10]
PlayerHealth+0x8
```

- Decimal and hexadecimal literals are unambiguous.
- Module names are resolved exactly and case-insensitively.
- Quote module names containing spaces or arithmetic characters.
- `[...]` dereferences a target pointer using the target's pointer width.
- Parentheses, addition, subtraction, and nested dereferences are supported.
- Address-table symbols are case-sensitive and detect cycles.
- Symbol expansion depth is limited to prevent recursive abuse.

## Value types

Fixed-width scalar types:

```text
i8 u8 i16 u16 i32 u32 i64 u64 f32 f64 ptr
```

Variable-width types where the command supports a size/count:

```text
bytes string unicode
```

Examples:

```powershell
ce --process 1234 read game.exe+0x1234 --type f32
ce --process 1234 read 0x7FF612341000 --type bytes --count 16
ce --process 1234 read 0x7FF612341000 --type string --count 32
ce --process 1234 read 0x7FF612341000 --type unicode --count 16
ce --process 1234 write 0x7FF612341000 65535 --type u16
```

Writes reject numeric overflow, partial writes, and addresses outside a 32-bit target's address space. Successful typed writes are verified by reading the value back.

## Scanning

### Exact first scan

```powershell
ce --process 1234 scan exact 100 --type i32
ce --process 1234 scan exact 100 --type i32 --region 0x10000000..0x20000000
ce --process 1234 scan exact 100 --type i32 --module game.exe
```

`--region` and `--module` are mutually exclusive.

### Unknown first scan

```powershell
ce --process 1234 scan unknown --type i32
ce --process 1234 scan unknown --type i32 --module game.exe
ce --process 1234 scan unknown --type i32 --region 0x10000000..0x20000000
ce --process 1234 scan unknown --type i32 --writable
ce --process 1234 scan unknown --type i32 --executable
ce --process 1234 scan next changed
ce --process 1234 scan next increased
ce --process 1234 scan next decreased
ce --process 1234 scan next unchanged
```

Unknown scans enumerate eligible readable user-mode regions by default and also accept the same mutually exclusive `--region START..END` or `--module MODULE` bounds as exact scans. `--writable` and `--executable` filter the first scan by Windows page protection; both may be supplied to require pages that satisfy both properties. The selected protection filters are persisted in scan status and remain in force for subsequent generations.

### Comparison modes

```powershell
ce --process 1234 scan next exact 80
ce --process 1234 scan next bigger 50
ce --process 1234 scan next smaller 200
ce --process 1234 scan next between 50 --value2 100
ce --process 1234 scan next increased_by 5
ce --process 1234 scan next decreased_by 10
```

Accepted aliases include `equal/eq`, `greater/gt`, `less/lt`, `bw`, `inc`, `dec`, `diff`, `same/unch`, `incby`, and `decby`. `between` includes the lower bound and excludes the upper bound.

### AOB and string scans

```powershell
ce --process 1234 scan aob 48 8B ?? ?? 89 --module game.exe
ce --process 1234 scan aob DE AD BE EF --region 0x10000000..0x20000000
ce --process 1234 scan string "PlayerHealth" --encoding utf8
ce --process 1234 scan string "生命值" --encoding utf16
ce --process 1234 scan string "PlayerHealth" --module game.exe
ce --process 1234 scan string "PlayerHealth" --writable
ce --process 1234 scan string "PlayerHealth" --executable
```

AOB supports full-byte wildcards with `??`. String scans accept `--region START..END` or `--module MODULE`, plus the same `--writable`/`--executable` protection filters; bounds and filters are resolved before the first scan and persisted in the scan parameters.

### Results and generations

```powershell
ce --process 1234 scan status
ce --process 1234 scan results --offset 0 --limit 20
ce --process 1234 scan undo
ce --process 1234 scan reset
```

- Completion prints a compact summary, not thousands of addresses.
- Addresses are only printed by explicit, bounded `scan results` pages.
- Results are stored on disk in checksummed generations.
- Long first scans show throttled progress on interactive stderr only; JSON/raw stdout remains machine-readable.
- A new generation is published atomically; cancellation keeps the previous generation usable.
- `scan undo` moves back one committed generation.
- `scan reset` clears the active scan and produces stable table/JSON/raw confirmation.
- Incomplete first scans cannot be refined.
- Stored scans are bound to PID, creation time, normalized image path, architecture, and pointer width.

## Pointer maps

Build an immutable reverse index of pointer values to their storage locations:

```powershell
ce --process 1234 pointer map create
ce --process 1234 pointer map create --alignment 4
ce pointer map list
ce pointer map show PMAP_ID
ce pointer scan PMAP_ID 0x7FF600001234 --depth 5 --max-offset 0x1000
ce pointer results PSCAN_ID --offset 0 --limit 100
ce pointer status PSCAN_ID
ce --process 5678 pointer rescan PSCAN_ID 0x7FF700004321
ce pointer compare PSCAN_ID RESCAN_ID --minimum 2 --limit 100
```

`pointer map create` enumerates the target's readable regions once, decodes 4-byte pointers for x86/WOW64 or 8-byte pointers for x64, and retains values that point into a readable target region. Candidate locations use the target pointer width as their default alignment; an explicit power-of-two alignment from 1 through 4096 is allowed.

Records are externally sorted by `(pointer value, storage location)` in bounded in-memory runs, merged with a bounded file fan-in, checksummed, and published by one final directory rename. Read errors, partial reads, disk errors, or Ctrl+C remove the temporary build and never publish a partial map. `list` checks manifests and data lengths without hashing potentially large files; `show` performs the full sorted-order, entry-count, and checksum verification. Published maps are released entries in `state list` and retention-aware `state prune` quarantines whole map directories under `pruned/pointer-maps`.

`pointer resolve BASE --offsets O1,O2,...` is the diagnostic path for a known multi-level chain: it prints every dereference location, pointer value, offset, and next address. The offsets are applied in root-to-field order. `pointer scan` traverses a fully verified map backwards from a target address; the target may be a numeric literal or, when a process is attached, an address expression such as `game.exe+0x1234`. It supports depths 1–8, bounded positive or opt-in negative offsets, an additional location-alignment filter, exact case-insensitive module allow/deny filters, and explicit node/result budgets. Roots must be storage locations owned by a captured module. Paths are ranked deterministically by depth, total absolute offset cost, module, root offset, and offsets, then atomically published under `pointer-scans`. Exceeding a budget or pressing Ctrl+C publishes nothing.

`pointer find TARGET` wraps map creation (or `--map ID` reuse), reverse traversal, module-root filtering, ranking, and copy-pasteable expression generation into one REPL/CLI command. Use `--depth`, `--max-offset`, `--module`, and `--limit` to control the search; `pointer auto` is an alias. The command never writes target memory, and an over-budget search publishes no partial scan.

For the common four-level Tutorial workflow, start with `pointer find TARGET --depth 4 --max-offset 0x100 --module game.exe --limit 20`, then copy a ranked expression into `read`, `table add --pointer --offsets ...`, or `freeze start`. `pointer resolve BASE --offsets O1,O2,...` explains a known path hop by hop. Both commands are diagnostics and do not mutate target memory.

`pointer results` verifies the complete result set before returning a bounded stable page; `pointer status` performs the same full checksum and ordering verification without returning paths. `pointer rescan` resolves every saved module root against the attached process, walks the chain using the target pointer width, and atomically publishes only paths that resolve exactly to the new target address. It preserves the parent ID and origin identity while recording the current PID/creation time, rejected count, generation, and cumulative survival/validation count. Architecture or executable-image changes are rejected.

`pointer compare` fully verifies 2–64 result generations, normalizes paths by module identity, module offset and offsets, and returns a bounded page ranked by presence, accumulated survival, depth and offset cost. A total path budget bounds memory; `--minimum` selects the required sample presence. Result generations are released entries in `state list`, and `state prune` quarantines whole directories under `pruned/pointer-scans`.

The automated Tutorial Step 8 gate is now closed for real x64 and i686/WOW64 targets: a four-level module-root chain survives a new PID/creation time and a second in-process relocation. This does not include distributed pointer scanning or CE `.ptr`/`.scandata` interoperability.

### Structure snapshots and comparison

```powershell
ce inspect structure define Actor --size 32 --field team@0:u32 --field health@4:i32 --field name@16:utf8[16]
ce --process 1234 inspect structure snapshot create STRUCT_ID 0x100000 0x200000 0x300000
ce --process 1234 inspect structure snapshot from-trace STRUCT_ID TRACE_ID --max-instances 64
ce inspect structure shared-code-template 0x401000 --expected "83 29 01 90 90" --field-offset 20 --match-value 1 --register rbx
ce inspect structure compare SNAPSHOT_ID --filter different
ce inspect structure compare BEFORE_ID AFTER_ID --filter changed --auto-guess --guess-limit 64
ce inspect structure snapshot show SNAPSHOT_ID
```

Definitions are immutable, versioned records supporting integer, float, pointer, fixed bytes, UTF-8/UTF-16, and nested-structure fields. Snapshots atomically capture 1–256 instances with exact target identity, fixed stride, and checksum-protected data. Offline comparison supports `all`, `same`, `different`, and cross-snapshot `changed` filters. Bounded auto-guess reports aligned integer/float/pointer candidates without modifying the definition. Snapshot reads must complete in full; cancellation or partial reads publish nothing. Snapshots appear as released `state list` entries and retention pruning quarantines the whole snapshot directory. Real x64 and i686/WOW64 targets gate object discrimination and changed-field discovery. `snapshot from-trace` imports unique effective addresses from a persisted writes/accesses trace after exact target-identity matching; execute traces are rejected and the instance count is bounded. `shared-code-template` emits an assert-guarded bounded code-cave script; it can be checked/enabled through the transactional AA subset and warns that raw original bytes must be complete instruction boundaries. The read-only AA checker now encodes bounded `cmp dword ptr [BASE+DISP],IMM` and validates local conditional jump references. Code-cave layout resolves local branch displacements before allocation publication while preserving the existing assert, 4091-byte payload, and exact restore gates.

## Watch and freeze

Watch one or more addresses for a finite number of successful snapshots:

```powershell
ce --process 1234 watch 0x7FF612341000 game.exe+0x1234 `
  --type i32 --interval 500 --count 10
```

One-shot freeze must also be finite:

```powershell
ce --process 1234 freeze start 0x7FF612341000 999 `
  --type i32 --interval 100 --ticks 100
```

Inside the REPL, freeze tasks may run until stopped:

```text
freeze start game.exe+0x1234 999 --type i32
freeze list
freeze stop 1
freeze remove 1
```

Tasks are owned by their session. Stop, detach, reattach, target exit, Ctrl+C, REPL EOF, and process teardown cancel and join owned tasks. Three consecutive I/O failures move a task to `failed` instead of endlessly printing errors.

`table remove` removes only an address-table entry. A standalone freeze/watch task remains in the session task history so it can be inspected after stopping; remove that history explicitly with `freeze remove TASK_ID`. Running tasks must be stopped first.

## Finite debugger tracing

Capture execution of one instruction address without manually managing debugger state:

```powershell
ce --process 1234 trace execute game.exe+0x1234 --count 3 --timeout 10000
ce --process 1234 --output json trace execute 0x7FF612341000 --count 1
ce --process 1234 trace writes game.exe+0x4560 --size 4 --count 3 --timeout 10000
ce --process 1234 trace accesses game.exe+0x4560 --size 4 --count 3 --timeout 10000
ce --process 1234 trace writes game.exe+0x4561 --size 64 --backend guard --count 3
ce trace list --kind writes --pid 1234 --offset 0 --limit 20
ce trace show TRACE_ID --thread 4321 --module game.exe --instruction "mov" --offset 0 --limit 100
ce trace show TRACE_ID --unique-instruction
ce trace merge TRACE_ID_1 TRACE_ID_2 TRACE_ID_3 TRACE_ID_4
```

`trace execute` automatically attaches the debugger, consumes startup events, owns and restores its INT3 breakpoint, captures the requested finite number of hits, and detaches. Each new hit contains its sequence, elapsed milliseconds, thread ID, instruction address, owning module identity/offset, and a normalized x86/x64 general-register context.

`trace writes` answers “what writes this address”; `trace accesses` captures reads and writes. The default `--backend hardware` installs a data breakpoint in an available DR0-DR3 slot of every usable target thread, synchronizes new threads, attributes each hit to the decoded instruction, and restores only owned slots. Hardware sizes are 1, 2, or 4 bytes, plus 8 bytes on x64; addresses must be naturally aligned and occupied slots fail explicitly.

Explicit `--backend guard` supports unaligned ranges from 1 byte through 1 MiB without consuming DR slots. It owns every intersecting page's original protection, handles page-guard exceptions, sets and restores x86/WOW64/x64 Trap Flag state for one instruction, re-arms guards before resuming successfully suspended peer threads, and restores exact original protections on completion, timeout, or Ctrl+C. PAGE_GUARD is page-granular: unrelated shared-page accesses are also single-stepped and can severely reduce performance. Peer suspension is best-effort because Windows can refuse terminating threads, so concurrent accesses from such a thread can be missed. Guard mode is never selected silently.

Each resolved data hit includes the matching memory operand's effective address, access width/type, displacement, relevant base/index values, module identity, and normalized register context. Persisted results and `trace list/show` summaries identify the selected backend.

After debugger cleanup succeeds, each completed, timed-out, or target-exited trace is atomically published as an immutable schema-v1 session and the capture output includes its `trace_id`. The journal stores the exact target identity and all bounded hit context. `trace list` and `trace show TRACE_ID` require no target and are strictly read-only. Startup/capture failure, Ctrl+C, cleanup failure, or persistence failure never publishes a partial JSON record; corrupt records fail listing instead of being skipped.

`trace list` has bounded offset/limit paging and filters by trace kind or persisted target PID. `trace show` pages hits and can filter by thread ID, a case-insensitive module name/path substring, or a case-insensitive instruction-address/decoded-text substring. `--unique-instruction` keeps the first matching hit for each instruction address before paging. JSON reports total, filtered, returned, has-more, and next-offset fields. Persisted traces appear as released entries in `state list`; retention-aware `state prune` moves eligible sessions to `pruned/traces` alongside other quarantined journals. Older schema-v1 journals without the additive module/context/backend/warning fields remain readable.

`trace merge` accepts two or more persisted `writes` (or `accesses`) trace IDs from the same target identity and returns only instruction addresses present in every trace. It ranks common writers and retains decoded text, module, effective target addresses, base registers, displacements, and thread IDs. This automates the “find the shared writer for four player health values” part of Tutorial Step 9; it does not infer the team discriminator or modify the target.

Table output is a compact summary and hit table. JSON is one command-result object. Raw execution hits are `address<TAB>thread-id`; raw data hits add the decoded instruction as a third field. Timeout is a normal finite result: the command succeeds with `timed_out=true` and any partial hits. Ctrl+C returns exit code 130, but still restores INT3/DR state and detaches. Counts are limited to 10,000 and timeout to one hour.

The access context supports the classic Tutorial Step 6 pointer workflow without adding a special low-level command:

```powershell
ce --process 1234 --output json trace accesses 0xDYNAMIC_VALUE --size 4
ce --process 1234 scan exact 0xBASE_REGISTER_VALUE --type ptr --module game.exe
ce --process 1234 scan results
ce --process 1234 freeze start "[game.exe+0xPOINTER_SLOT]" 5000 --type i32 --ticks 100
```

The base/index values describe the decoded address calculation; they are candidates, not a promise that every register is a stable pointer. Restrict the pointer-value scan to the main module when appropriate, verify the resulting dereference, and then use the same expression with read/write/watch/freeze or an address table. Freeze resolves the expression again on every tick, so it follows a relocated pointee.

## Dumps, assembly, and disassembly

```powershell
ce --process 1234 dump game.exe+0x1000 --count 256
ce --process 1234 disasm game.exe+0x1000 --count 20
ce --output json asm "mov eax, 42" "push r8" --bitness 64 --ip 0x1000
```

Assembly and disassembly use `iced-x86`. Assembly intentionally supports a bounded Intel-syntax subset; unsupported instructions fail the whole operation rather than emitting partial output. The subset includes scalar SSE forms needed by floating-point tutorial writers (`movss`/`movsd`, `addss`/`subss`/`mulss`/`maxss`, `addsd`/`subsd`, and `comiss`/`ucomiss`) in addition to the integer forms.

## Transactional byte patches

```powershell
ce --process 1234 patch write game.exe+0x1000 90 90 90
ce --process 1234 patch write game.exe+0x1000 90 90 90 --expect 8B 45 08
ce --process 1234 patch nop game.exe+0x1000
ce --process 1234 patch nop game.exe+0x1000 --instructions 2
ce --process 1234 patch nop game.exe+0x1000 --count 5
ce --process 1234 patch jump game.exe+0x1000 game.exe+0x2000 --overwrite 5
ce --process 1234 patch inject game.exe+0x1000 83 01 02 --overwrite 5
ce --process 1234 patch inject game.exe+0x1000 50 58 --overwrite 5 --preserve-original
ce --process 1234 patch inject-asm game.exe+0x1000 "add dword ptr [rcx],2" --overwrite 5
ce --process 1234 patch inject-asm game.exe+0x1000 "add dword ptr [rcx],2" --overwrite 5 --expect 83 01 01
ce --process 1234 patch list
ce --process 1234 patch restore PATCH_ID
```

Patch operations:

- record original and replacement bytes in a persistent journal;
- verify the expected range and current bytes;
- suspend every live target thread through a stable repeated snapshot and restore exactly the suspend increments owned by the command;
- preserve each affected page's original protection;
- make pages writable only for the operation;
- verify writes and flush the instruction cache;
- restore page protections;
- attempt rollback on failure;
- reject stale target identities and restore conflicts unless explicitly forced.

`patch nop ADDRESS` replaces one complete decoded instruction by default; `--instructions N` replaces N complete instructions. The legacy `--count N` byte form remains available but is rejected unless its endpoint is an exact instruction boundary. `patch jump --overwrite N` enforces the same boundary rule. This prevents accidental partial-instruction patches while retaining explicit byte control.

On the Windows backend, apply, failed-apply rollback, restore, and failed-restore rollback all run while every live target thread is stopped. Thread discovery repeats until the snapshot is stable, preserves pre-existing suspend counts, rejects inaccessible live threads instead of patching unsafely, and resumes in reverse order. Backends without thread capabilities retain the memory transaction contract but cannot claim this stop-the-world guarantee.

`patch jump` only emits a directly encodable relative jump and NOP padding. `patch inject` accepts an explicit machine-code payload, allocates a private read/write cave within relative-branch range, writes and verifies it, changes it to execute/read, redirects the complete source instructions, and appends a return jump. `--preserve-original` asks iced-x86 to relocate the overwritten instructions after the payload; without it, the payload replaces them.

`patch inject-asm` is the equivalent workflow for a bounded Intel-syntax instruction list. Each instruction is assembled for the attached target's 32- or 64-bit mode before any allocation or journal is created, then the resulting bytes follow the same recoverable code-cave path as `patch inject`. Quote each instruction containing spaces or brackets. The assembler intentionally supports a small, explicit subset; this command is not a full Auto Assembler/Lua interpreter. Relative branches in the assembled payload are not automatically relocated to the cave, so use them only when their target remains valid after relocation or use raw bytes/a script check instead. `--expect` binds the injection to a known entry-byte version and prevents a new journal on mismatch.

The entry bytes and cave allocation share one persistent journal. Restore stops the target, restores the entry first, verifies that no suspended instruction pointer remains inside the cave, and only then releases it. If a thread is still leaving the cave, restore keeps the allocation tracked and asks for a retry instead of freeing executable memory underneath that thread. Raw payload bytes are intentionally explicit at this stage; `patch inject` does not parse Auto Assembler scripts, start a remote thread, or inject a DLL.

`patch write --expect BYTES` rechecks the entry bytes before suspending the target and creating a journal. Use it to bind `disasm`/`asm` results to a specific program build; an assert failure creates no new patch owner.

The patch repository enforces exclusive ownership of every active entry range and code-cave allocation across CLI processes. An overlapping patch transaction is rejected under the repository lock before a new patch journal, allocation, or write is created. Restored and fully rolled-back records release their ranges; prepared, applied, and unknown records retain ownership until explicitly recovered.

The automated Step 7 gate runs this transaction against both x64 and real i686 targets. From the x64 CLI, the WOW64 path captures 32-bit contexts, handles the Windows-specific WX86 breakpoint/single-step exception codes, completes software execute and hardware write traces, injects a 32-bit cave, restores the entry, and verifies that the RX allocation was released.

`script check FILE --bitness 32|64` reads at most 1 MiB of UTF-8, requires exactly one ordered `[ENABLE]`/`[DISABLE]` pair, builds a complete JSON-capable AST plan, checks allocation and registered-symbol cleanup ownership, and assembles every accepted instruction. The parser recognizes `alloc`/`globalalloc`/`dealloc`, labels/defines/asserts, AOB scan declarations, register/unregister symbol, `db`/`dw`/`dd`/`dq`, conditional branches to local labels, and the documented integer/SSE instruction subset. Unknown syntax, Lua/preprocessor directives, malformed comments, partial plans, and unbalanced ownership reject the entire file.

`script enable FILE` executes two deliberately narrow transactions. The first is one asserted, equal-width data replacement. The second is this canonical code-cave shape (names and addresses may vary):

```text
[ENABLE]
alloc(newmem,4096,0x140001000)
assert(0x140001000,83 29 01 90 90)
newmem:
add dword ptr [rcx],1
add dword ptr [rcx],1
0x140001000:
jmp newmem
[DISABLE]
0x140001000:
db 0x83,0x29,0x01,0x90,0x90
dealloc(newmem)
```

The code-cave form requires one 4096-byte near allocation, one payload, one entry, matching restore bytes, and an assert covering at least five complete instruction bytes. Its payload may contain 1–64 raw `db`/`dw`/`dd`/`dq`, bounded integer/SSE instructions, and local labels with `jmp`/`je`/`jne`, totaling at most 4091 bytes. The shared injection engine appends the return jump automatically. Overwritten bytes are still copied literally unless a dedicated relocation workflow is used, so RIP-relative and relative-control-flow instructions must not be copied as raw `db`. Both forms recheck the assert while the target is stopped, persist a typed script instance linked to the patch journal, and make `script disable ID` recoverable and idempotent. General allocations, multiple entries, and multi-address scripts remain check-only and are rejected before any target mutation.

The read-only template menu mirrors the common CE Auto Assembler workflows:

```powershell
ce script template code-injection 0x401000 --expected "83 29 01 90 90"
ce script template api-hook 0x401000 --replacement 0x402000 --bitness 64 --calling-convention win64
ce script template code-relocation 0x401000 --expected "48 8B 41 08 90"
ce script template call-lua "print('review me')"
ce script template aob-injection game.exe "48 8B 41 08 48 85 C0" --symbol INJECT
ce script template full-injection 0x401000 --expected "83 29 01 90 90"
ce script template ct-framework
```

Templates print raw AA in `--output raw` or a JSON result and never attach, allocate, load Lua, or mutate a target. Code Injection, API Hook, Code Relocation, AOB Injection, Full Injection, and CT Framework are intentionally drafts until instruction relocation, ABI, and restore bytes are reviewed. The generated Shared Code template (`inspect structure shared-code-template`) is executable for the bounded discriminator form: matching objects skip the original writer and non-matching objects run it; it warns that raw original bytes must be instruction-boundary-safe.

The same canonical cave may use one leading `aobscanmodule(INJECT,MODULE,PATTERN)` and replace its entry address with `INJECT`. Execution accepts this only when the named loaded module is unambiguous, every readable scan range completes, and the pattern has exactly one match. Zero or multiple matches fail before a script journal, allocation, or write exists; the suspended-target assert still verifies the resolved bytes immediately before allocation. Process-wide `aobscan`, AOB arithmetic, and AOB-driven multi-write plans remain check-only.

Before publishing a prepared script instance, `script enable` also preflights its resolved range against the same ownership repository. The patch transaction repeats that check atomically, so concurrent CLI processes cannot bypass it. A normal conflict therefore leaves both script and patch journal counts unchanged and does not disturb the already-enabled owner.

That AOB form may additionally place `registersymbol(INJECT)` last in `[ENABLE]` and the matching `unregistersymbol(INJECT)` first in `[DISABLE]`. The symbol is persisted in the typed script instance, scoped to the exact target identity, resolved case-insensitively by later one-shot CLI processes only while the instance is enabled, and removed from resolution when disable commits. Prepared and unknown instances reserve the name without exposing it; disabled and fully rolled-back instances release it. Names conflicting with another script owner, a currently loaded address-table symbol, or a loaded module reject before target mutation. Multiple symbols and allocation-address symbols remain check-only.

## Address tables and Cheat Engine CT files

Internal tables use the stable `.cecli.json` format:

```text
table add game.exe+0x1234 --type i32 --description Health
table add [[game.exe+0x2000]+0x18] --type f32 --description Speed
table add game.exe+0x2000 --pointer --offsets 0x18 --type f32 --description Speed
table add game.exe+0x3000 --pointer --offsets 0,0x20 --type i32 --description HealthPtr
table list
table list --live
table set 1 999
table freeze 1 --ticks 100
table save game.cecli.json
```

`table add --pointer BASE --offsets ...` is syntax sugar for a relocatable address expression. The offsets are applied in traversal order, and the resulting expression is re-resolved on every read, write, watch, or freeze tick. Signed offsets are accepted. The explicit expression form (`[[game.exe+0x2000]+0x18]`) remains supported for scripts and imported tables.

`table list --live` also shows Frozen, Task ID, Task State, and Last Error so a REPL can confirm that an address-table freeze is still owned by a live task. Tasks belong to the current session and stop when the REPL exits or `table unfreeze ID` is used.

Symbols can be shared by table entries and normal address expressions:

```text
table symbol set PlayerBase game.exe+0x123456
table symbol list
table symbol remove PlayerBase
```

Use a table in a one-shot command:

```powershell
ce --process 1234 --table game.cecli.json table set 1 999
```

CT import/export is a safe adapter, not full Cheat Engine execution compatibility:

```text
table import-ct game.CT
table import-ct game.CT --strict
table export-ct game-export.CT
table export-ct game-export.CT --allow-lossy
```

- XML parsing rejects DTD, ENTITY, external resolution, and validation.
- Supported entries include basic scalar types, pointers, strings, byte arrays, pointer offsets, groups, and simple user symbols.
- Lua and Auto Assembler are never executed.
- Unsupported entries are reported.
- `--strict` rejects the whole import when anything is unsupported.
- An unmodified imported CT can preserve opaque source content for lossless export.
- After modifying the table, export requires `--allow-lossy` if opaque content cannot be retained.

## Output contracts

Global output formats:

```powershell
ce --output table ps --name game
ce --output json ps --name game
ce --output raw read 0x7FF612341000 --process 1234 --type i32
```

- `table`: compact human-readable tables and summaries.
- `json`: one versioned command envelope for finite commands.
- `raw`: stable scalar or tab-separated output for shell pipelines.
- Watch uses JSON Lines in JSON mode: one complete object per snapshot.
- Errors go to stderr; successful data goes to stdout.
- Scan progress/results never silently truncate the stored result set.

JSON success envelope:

```json
{
  "schema_version": 1,
  "command": "memory.read",
  "ok": true,
  "data": {},
  "warnings": []
}
```

Stable exit-code classes:

| Code | Meaning |
|---:|---|
| `0` | Success |
| `2` | Invalid argument, parse error, or other user error |
| `3` | No active target, exited target, or identity failure |
| `4` | Win32 process/memory access failure |
| `5` | Requested process, symbol, result, or scan state not found |
| `6` | Mode conflict, stale state, patch conflict, or unsupported lifecycle |
| `7` | Partial memory operation |
| `10` | Internal invariant failure |
| `130` | Cancelled by Ctrl+C / CTRL+BREAK |

## Persistent state

State root precedence:

1. global `--state-dir PATH` for the current invocation;
2. `CE_STATE_DIR` environment variable;
3. `%LOCALAPPDATA%\ce-cli`;
4. `.ce-cli` if `LOCALAPPDATA` is unavailable.

The state root contains scan generations, active pointers, checksums, patch/script journals, immutable trace sessions, pointer maps, pointer traversal results, structure definitions/snapshots, quarantined state, and REPL history. Use a dedicated `--state-dir` for automation and isolated tests. Do not edit manifests or journals manually.

`ce state list` validates and combines patch and script journals without requiring a target process. It reports conservative `active`, `released`, or `uncertain` ownership and marks an identity `current` or `stale` only when an exact active target identity is available; otherwise it reports `detached`. Listing never performs prepared-record recovery, removes temporary files, creates the state root, or rewrites journals. Corrupt journals fail the entire inventory instead of being silently skipped.

`recover list` and `recover show DOMAIN ID` are also read-only. `recover apply DOMAIN ID` requires the exact live target identity and never forces conflicting bytes. Interrupted patches restore through their transaction journal. Interrupted scripts restore a linked patch, conservatively infer one unique unclaimed patch from the script commit gap, or confirm that original bytes remain. Ambiguous ownership is reported as `manual_review` and automatic application is refused. `patch list` and `script list` no longer perform implicit recovery.

`state prune` is preview-only by default and uses a 30-day retention period. Only released patch/script journals, immutable trace sessions, complete pointer maps/traversals, and immutable structure snapshots older than the cutoff qualify. Active, prepared, and unknown ownership is never pruned, and a patch referenced by any retained script is blocked. `state prune --apply` does not permanently delete records: each candidate is atomically moved into its domain under the configured root's `pruned/` quarantine, including `pruned/structure-snapshots`. Structure definitions are not retention-pruned. A destination collision rejects the batch before any move, and ordinary move failures roll back earlier moves. Permanent purge and a supported quarantine-restore command are not exposed yet.

```powershell
ce --state-dir .\state state list
ce --output json --state-dir .\state state list
ce --state-dir .\state recover list
ce --state-dir .\state recover show patch PATCH_ID
ce --process 1234 --state-dir .\state recover apply patch PATCH_ID
ce --state-dir .\state state prune
ce --state-dir .\state state prune --older-than-days 90 --apply
```

## Command reference

| Command | Purpose |
|---|---|
| `ps` | List and filter running processes |
| `attach`, `detach`, `status` | Manage and inspect the current REPL target |
| `modules` | List loaded modules |
| `read`, `write` | Read or write a typed value |
| `scan exact`, `scan unknown` | Start a numeric scan |
| `scan aob`, `scan string` | Start a byte-pattern or text scan |
| `scan next` | Refine the current generation |
| `scan results`, `scan status`, `scan undo`, `scan reset` | Inspect or manage scan state |
| `watch` | Emit finite periodic snapshots |
| `trace execute` | Capture finite instruction-execution breakpoint hits |
| `trace writes`, `trace accesses` | Identify instructions that write or access an address |
| `trace list`, `trace show`, `trace merge` | List persisted trace sessions, replay stored hits, or intersect common writers |
| `pointer map create`, `pointer map list`, `pointer map show` | Build and inspect persistent reverse pointer maps |
| `pointer find`/`pointer auto`, `pointer resolve`, `pointer scan` | Discover, explain, and traverse multi-level pointer paths |
| `pointer results`, `pointer status`, `pointer rescan`, `pointer compare` | Page, verify, validate across restarts, and compare pointer generations |
| `inspect structure define/list/show/remove` | Define, inspect, and quarantine immutable structures |
| `inspect structure snapshot`/`compare`/`shared-code-template` | Capture/from-trace snapshots, compare fields, and draft guarded Shared Code logic |
| `inspect regions` | List committed target regions with module ownership and protection |
| `inspect allocations` | List tool-owned code-cave allocations from patch journals |
| `inspect symbols` | List modules, address-table symbols, and enabled AA symbols |
| `freeze start`, `freeze list`, `freeze stop`, `freeze remove` | Run and manage session-owned value locks; `remove` deletes stopped, completed, or failed history |
| `dump`, `disasm`, `asm` | Inspect bytes and encode/decode x86/x64 instructions |
| `patch write`, `patch nop`, `patch jump`, `patch inject`, `patch inject-asm` | Apply or restore verified transactional patches and code caves |
| `patch list`, `patch restore` | Inspect and restore patch journals |
| `script check`, `script enable`, `script disable`, `script list`, `script template` | Validate and execute the supported safe Auto Assembler subset and print read-only templates |
| `state list` | Read-only inventory of validated patch and script journals |
| `state prune` | Preview or quarantine old unreferenced released journals |
| `recover list`, `recover show`, `recover apply` | Inspect or explicitly apply non-forcing interrupted-operation recovery |
| `table add`, `table list`, `table set`, `table freeze`, `table unfreeze`, `table remove` | Manage typed entries, pointer-offset sugar, writes, and entry-owned freezes |
| `table save`, `table load`, `table import-ct`, `table export-ct`, `table symbol` | Persist tables, safely adapt CT files, and manage symbols |
| `completion` | Generate PowerShell completion |
| `repl` | Start an interactive session |

Use `ce COMMAND --help` and `ce COMMAND SUBCOMMAND --help` as the authoritative syntax reference.

## Verification

Repository gate:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets -- --test-threads=1
cargo build --workspace --release --locked
cargo audit
```

Independent real-process E2E:

```powershell
New-Item -ItemType Directory -Path artifacts -Force | Out-Null
rustc --edition 2021 -C opt-level=2 -C debuginfo=0 `
  tools\validation-target.rs `
  -o artifacts\ce-validation-target.exe
cargo build --release --locked
.\scripts\run-independent-e2e.ps1
```

The E2E script covers 26 process discovery, module, typed I/O, address-expression, scan, watch, freeze, patch, assembly, completion, error, reset, inspect, Unicode state path, and output-contract scenarios. Generated EXEs, state, and command logs stay under ignored `artifacts/`.

The structure/shared-code regression target additionally verifies the complete x64 and i686/WOW64 path: one shared writer, discriminator compare, selected-object behavior, exact disable restore, and continued target execution.

Run the long REPL soak separately:

```powershell
.\scripts\run-repl-soak.ps1
```

## Current limitations and v0.3 direction

The following capabilities are not available in the current public CLI yet:

- general Auto Assembler allocation/multi-symbol/process-wide-AOB/multi-write scripts or Lua execution;
- DLL injection or remote-thread injection;
- speedhack;
- PDB/DIA source symbols and Mono/.NET runtime integration;
- kernel driver or protected-process bypass;
- remote/ceserver protocol;
- background agent or persistent service.

These are no longer permanent product exclusions. v0.3 now includes state/recovery foundations, automatic pointer maps/traversal/rescan, persistent structure comparison, trace merge, inspect views, SSE assembly, AA templates, and x64/WOW64 Shared Code conditional injection. PDB/runtime integration and the release-hardening matrix remain future work.

## v0.2 completion and v0.3 development

1. v0.2 is the tagged baseline; the available GUI/tutorial workflow has been manually validated through Step 9.
2. v0.3 implements persistent pointer maps, automatic multi-level pointer discovery, resolve diagnostics, structure snapshots, trace/state/recovery views, and freeze-history removal.
3. The four-player Shared Code target, x64/WOW64 automated gates, and real GUI Step 9 validation are complete.
4. Remaining v0.3 release work is release-package/clean-machine hardening and the documented full-CE gaps (general AA/Lua, protected-process boundaries, and broader compatibility).

## Documentation

- [Chinese README](README_zh.md)
- [Changelog](CHANGELOG.md)
- [Migration guide](MIGRATION.md)
- [Release checklist](RELEASE_CHECKLIST.md)
- [`docs/TUTORIAL_STEPS_2_9.md`](docs/TUTORIAL_STEPS_2_9.md): manual GUI/tutorial validation record for Steps 2–9
- `docs/IMPLEMENTATION_STATUS.md`: current detailed implementation status
- `docs/FINAL_REFACTORING_PLAN.md`: frozen architecture and scope decisions
- `docs/INDEPENDENT_E2E_TEST_REPORT.md`: independent real-process test evidence

Files under `docs/cheat-engine` are an upstream Cheat Engine source snapshot used only for behavior research. They retain their upstream license and are not part of this Rust implementation's MIT source.

## License

MIT. See [LICENSE](LICENSE).
