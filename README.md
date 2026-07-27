# Cheat Engine CLI (`ce`)

> A pure command-line memory modification tool — inspired by Cheat Engine, built in Rust.

`ce` brings Cheat Engine's core workflow to the terminal: attach to a process, scan memory, pinpoint values, and modify them — all without a GUI.

---

## Features

| Category | Capabilities |
|----------|-------------|
| **Process** | List, attach by name/PID, module enumeration |
| **Scan** | Exact, bigger, smaller, **between**, increased/decreased/changed/unchanged, **increased_by/decreased_by**, AOB (with `??` wildcards), string (ASCII/UTF-16) |
| **Scanner DLL** | In-process native-speed scanning via pipe (no ReadProcessMemory overhead) |
| **Read/Write** | i8/u8/i16/u16/i32/u32/i64/u64/f32/f64/bytes/string/ptr |
| **Freeze** | Background daemon that continuously writes a value |
| **Pointer Scan** | Multi-level pointer chain discovery with **save/resume** |
| **Debugger** | Hardware breakpoints (DR0-DR3), register read/write, INT3, single-step |
| **Disassembler** | x86/x64 via iced-x86 (opt-in with `--features iced`) |
| **Assembler** | Encode instructions to bytes, write assembly to target |
| **Auto Assembler** | DSL parser: `aobscan`, `alloc`, `label`, `define`, `registersymbol` |
| **Code Patch** | NOP, JMP, asm-write |
| **Structure Dissect** | Define offsets from base → live-updating property table |
| **Trace** | Find what writes — with hardware breakpoint support (DR0-DR3) |
| **Inject** | DLL and shellcode injection |
| **Speed Hack** | Time API manipulation |
| **CT Table** | Add / list / freeze / save / load entries |
| **Remote** | ceserver TCP protocol (JSON over TCP) |
| **REPL** | Interactive shell with history |
| **Output** | JSON, Table, Raw formatters |

---

## Quick Start

```bash
# Build
cargo build --features iced       # full build with disassembler
cargo build                        # minimal build

# Interactive REPL
ce -i
```

### Typical CE Workflow

```bash
# 1. Attach to target process
ce attach Tutorial-x86_64

# 2. First scan (exact value 100)
ce scan exact 100 -t i32

# 3. Change the value in the target, then filter
ce scan next decreased

# 4. Narrow down to a single address → modify it
ce write 0x1A2B3C4D 9999 -t i32

# 5. Freeze it
ce freeze 0x1A2B3C4D 9999 -t i32 -b
```

---

## Full Command Reference

### Process

```bash
ce list                          # List all processes
ce list -n game                  # Filter by name

ce attach 1234                   # Attach by PID
ce attach game.exe               # Attach by name

ce info                          # Show attached process info
ce modules                       # List loaded modules
ce modules -n d3d                # Filter by module name
```

### Memory Scan

```bash
ce scan exact 100 -t i32                          # First scan (exact value)
ce scan exact 100 -t i32 -r 0x400000..0x500000    # Scan within memory region
ce scan exact 100 -t i32 -m game.dll              # Scan within module
ce scan unknown -t f32                             # Unknown initial value
ce scan next decreased                             # Filter: decreased
ce scan next increased                             # Filter: increased
ce scan next unchanged                             # Filter: unchanged
ce scan next between -v 80..100                   # Filter: value between range
ce scan next exact -v 90 -t i32                   # Filter: exact new value
ce scan next increased_by -v 10                   # Filter: increased by N
ce scan next decreased_by -v 50                   # Filter: decreased by N
ce scan aob "48 8B 05 ?? ?? ?? 00"                # AOB with wildcards
ce scan aob "48 8B 05 ?? ?? ?? 00" -m game.dll    # AOB within module
ce scan string "PlayerOne"                         # ASCII string scan
ce scan string "玩家" -u                           # UTF-16 string scan
ce scan all 100                                    # Scan all numeric types
```

### Read / Write / Freeze

```bash
ce read 0x1A2B3C4D -t i32          # 4-byte signed int
ce read 0x1A2B3C4D -t f64          # 8-byte double
ce read 0x1A2B3C4D -t bytes -n 16  # 16 raw bytes
ce read 0x1A2B3C4D -t string -n 32 # 32-byte string

ce write 0x1A2B3C4D 9999 -t i32
ce write 0x1A2B3C4D 3.14 -t f32

ce freeze 0x1A2B3C4D 9999 -t i32        # Foreground freeze
ce freeze 0x1A2B3C4D 9999 -t i32 -b     # Background daemon
ce freeze 0x1A2B3C4D 9999 -t i32 -i 50  # 50ms interval
```

### Scanner DLL (Native Speed)

```bash
cargo build -p ce-scanner --release

ce attach game.exe
ce scanner                           # Inject DLL into target
ce scan exact 100 -t i32             # Now scans via pipe (instant)
```

### Debugger

```bash
ce breakpoint set 0x401000 -t execute             # Execute breakpoint
ce breakpoint set 0x1A0000 -t write -s 4          # Write watch (4 bytes)
ce breakpoint list                                 # List active BPs
ce breakpoint remove 0                             # Remove by ID

ce int3 0x401000                    # Software breakpoint (INT3)
ce restore                          # Restore all INT3
ce step                             # Single-step
ce registers                        # Read all registers
ce set-reg RAX 0xDEADBEEF           # Set register value
```

### Code Patching (requires `--features iced`)

```bash
ce disasm 0x401000 -n 20            # Disassemble 20 instructions
ce nop 0x401000 5                   # NOP 5 bytes
ce jmp 0x401000 0x402000            # Write JMP instruction
ce asm "mov eax, 1" "ret"           # Assemble to bytes
ce asm-write 0x401000 "xor eax, eax; ret"
```

### Auto Assembler

```bash
ce exec hack.aa                     # Run .aa script file
ce exec -e "[ENABLE]\naobscan(hook, 48 8B 05 ?? ?? ?? 00)\n[DISABLE]\n"
```

### Pointer Scan

```bash
ce pointer 0x1A2B3C4D               # Default: depth 3, max-offset 65536
ce pointer 0x1A2B3C4D -d 5 -o 4096  # Depth 5, offset range ±4096
ce pointer 0x1A2B3C4D --save chains.json    # Save results for later
ce pointer 0x --resume chains.json -d 2      # Resume from saved chains
```

### Structure Dissect

```bash
ce dissect add hp 0x1A0000 0x04 i32        # health at base+0x04
ce dissect add x 0x1A0000 0x08 f32          # x position at base+0x08
ce dissect show                              # Show table with live values
ce dissect watch -i 500                      # Live table, refresh every 500ms
ce dissect save hero.json                    # Save structure to JSON
ce dissect load hero.json                    # Load structure from JSON
ce dissect clear                             # Clear current structure
```

### Code Trace

```bash
ce trace 0x1A2B3C4D                  # Find what writes (timeout 30s)
ce trace 0x1A2B3C4D -s 8 -t 10      # Watch 8 bytes, timeout 10s
```

### Injection

```bash
ce inject my_hack.dll                # DLL injection
ce inject "48 31 C0 C3" -m shellcode # Shellcode injection
```

### CT Table

```bash
ce ct add "Health" 0x1A2B3C4D -t i32
ce ct add "Gold" 0x2B3C4D5E -t i32
ce ct list
ce ct freeze 0                       # Freeze entry 0
ce ct save table.ct                  # Save to file
ce ct load table.ct                  # Load from file
ce ct rm 0                           # Remove entry 0
```

### Speed Hack

```bash
ce speed 0.5     # Half speed
ce speed 2.0     # Double speed
ce speed 1.0     # Reset to normal
```

### Remote

```bash
ce connect 192.168.1.5:52736
ce disconnect
```

### Memory Compare

```bash
ce compare save 0x1A0000 0x100 path.json          # Save region snapshot
ce compare save 0x1A0000 0x80 --extra 0x200..0x40 path.json  # Multi-region
ce compare diff path.json                           # Diff snapshot vs live memory
ce compare diff-two snap1.json snap2.json           # Diff two saved snapshots
```

### Output & Session

```bash
ce attach game -o json               # All output in JSON
ce scan exact 100 -t i32 -o table    # Table format (default)
ce reset                              # Reset scan session
ce -i                                 # Interactive REPL mode
```

---

## Architecture

```
ce.exe (CLI + REPL)
  ├─ process     — EnumProcesses / OpenProcess
  ├─ memory      — ReadProcessMemory / WriteProcessMemory / Freeze daemon
  ├─ scan        — VirtualQueryEx + rayon parallel scan
  │   └─ scanner_client → ce_scanner.dll (in-process pipe, native speed)
  ├─ autoasm     — Auto Assembler DSL parser + executor
  ├─ debugger    — Hardware breakpoints (DR0-DR3) + Register I/O
  ├─ dissect     — Structure dissect (typed fields at base+offset)
  ├─ compare     — Memory snapshot & diff (save / live-diff / two-snapshot)
  ├─ speedhack   — Time API hook (stub)
  ├─ disasm/asm  — iced-x86 (feature: iced)
  ├─ inject      — DLL / shellcode injection
  ├─ pointer     — Multi-level pointer chain scanner + save/resume
  ├─ remote      — ceserver TCP client (JSON protocol)
  ├─ ctfile      — Cheat table persistence
  ├─ trace       — Find what writes to an address
  └─ output      — JSON / Table / Raw formatters
```

---

## File Structure

```
src/
  cli/           — Argument parsing, command handling, REPL
  engine/        — All engine modules (process, memory, scan, etc.)
  remote/        — ceserver TCP client
  output/        — Output formatters
crates/
  ce-scanner/    — Injectable DLL for native-speed scanning
```

---

## Build

```bash
cargo build                          # Minimal features
cargo build --features iced          # + Disassembler / Assembler / NOP / JMP
cargo build --release                # Optimized
cargo build -p ce-scanner --release  # Scanner DLL
```

---

## License

MIT
