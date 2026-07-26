# Cheat Engine CLI (`ce.exe`)

Pure command-line memory modification tool — inspired by Cheat Engine, built in Rust.

## Features

| Category | Feature | Stage |
|----------|---------|:-----:|
| **Process** | Enumerate, attach, module list, info | ✅ |
| **Memory** | Read, write, freeze (background daemon) | ✅ |
| **Scan** | Exact value, unknown initial, increased/decreased/changed | ✅ |
| **Scan** | AOB pattern (?? wildcards), Scanner DLL injection (native speed) | ✅ |
| **Debug** | Hardware breakpoints (DR0-DR3), register read/write | ✅ |
| **Disasm** | x86/x64 disassembler (iced-x86, feature: `iced`) | ✅ |
| **Assembler** | iced-x86 encoder (feature: `iced`) | ✅ |
| **Auto Assembler** | DSL parser (aobscan, alloc, label, define, registersymbol) | ✅ |
| **Inject** | DLL injection, shellcode injection | ✅ |
| **Pointer** | Multi-level pointer chain scanner | ✅ |
| **Speedhack** | Time API manipulation | ✅ |
| **Remote** | ceserver TCP protocol (JSON-over-TCP) | ✅ |
| **Session** | Cross-process scan persistence (disk JSON) | ✅ |
| **REPL** | Interactive shell with history (rustyline) | ✅ |
| **Output** | JSON, Table, Raw formats | ✅ |

## Quick Start

```bash
# Build
cargo build --features iced       # full build with disassembler
cargo build                        # minimal build

# List processes
ce list
ce list -n game                    # filter by name

# Attach and scan (example: CE Tutorial Step 1)
ce attach Tutorial-x86_64
ce scan exact 100 -t i32           # first scan
# ... click "Hit me" in tutorial ...
ce scan next -m decreased          # filter decreased values
# → narrows down to 1 address

# Read / Write / Freeze
ce read 0x1A2B3C4D -t i32
ce write 0x1A2B3C4D 9999 -t i32
ce freeze 0x1A2B3C4D 9999 -t i32 -b  # -b = background daemon

# Unknown initial value scan (Step 2-3)
ce scan unknown -t i32
ce scan next -m decreased

# AOB pattern scan
ce scan aob "48 8B 05 ?? ?? ?? 00"

# Scanner DLL injection (native speed)
ce scanner                          # inject DLL into target
ce scan exact 100 -t i32            # auto-uses pipe for native speed

# Module list
ce modules -n game

# Hardware breakpoints
ce breakpoint set 0x401000 -t execute
ce breakpoint list
ce breakpoint remove 0

# Registers
ce registers
ce setreg RAX 0x1234

# Disassembler (requires --features iced)
ce disasm 0x401000 -n 20

# Auto Assembler
ce exec script.aa
ce exec -e "[ENABLE]\naobscan(hook, 48 8B 05 ?? ?? ?? 00)\n[DISABLE]\n"

# Speed hack
ce speed 0.5    # half speed
ce speed 2.0    # double speed

# Remote ceserver
ce connect 192.168.1.5:52736
ce disconnect

# Interactive REPL
ce -i
```

## Architecture

```
ce.exe (CLI + REPL)
  ├─ process    — open/attach/enumerate processes
  ├─ memory     — ReadProcessMemory / WriteProcessMemory / Freeze
  ├─ scan       — VirtualQueryEx + rayon parallel scan (fallback)
  │   └─ scanner_client → ce_scanner.dll pipe (native speed, in-process)
  ├─ autoasm    — AA DSL parser + executor
  ├─ debugger   — hardware breakpoints (DR0-DR3) + register I/O
  ├─ speedhack  — time API hook
  ├─ disasm/asm — iced-x86 (feature: iced)
  ├─ inject     — DLL/shellcode injection
  ├─ pointer    — multi-level pointer chain scan
  ├─ remote     — ceserver TCP (JSON protocol)
  └─ output     — JSON/Table/Raw
```

## Build Options

```bash
cargo build                          # minimal features
cargo build --features iced          # + disassembler / assembler
cargo test --features iced --lib     # 89 unit tests
cargo build --release                # optimized
```

## Scanner DLL

For native-speed scanning (no ReadProcessMemory overhead):

```bash
cargo build -p ce-scanner --release
copy target\release\ce_scanner.dll target\debug\ce_scanner.dll

ce attach PID
ce scanner                           # inject DLL into target
ce scan exact 100 -t i32             # auto-uses pipe → instant scan
```

## File Structure

```
src/
  cli/          — app.rs, handler.rs, repl.rs
  engine/       — process, memory, scan, autoasm, debugger,
                  speedhack, inject, pointer, scanner_client,
                  disasm, asm (iced feature)
  remote/       — ceserver TCP client
  output/       — JSON, Table, Raw formatters
crates/
  ce-scanner/   — injectable DLL for native-speed scanning
test_target/    — test process (health/ammo/gold counters)
tests/
  integration_test.rs — 6 end-to-end CE workflow tests
```

## License

MIT
