//! Clap command definitions.

use clap::{Parser, Subcommand};

/// Cheat Engine CLI - Pure command-line memory modification tool
#[derive(Parser, Debug)]
#[command(name = "ce", version, about, long_about = None)]
pub struct Cli {
    /// Output format: json, table, raw
    #[arg(short = 'o', long = "output", global = true, default_value = "table")]
    pub output: String,

    /// Remote server address (future)
    #[arg(long = "remote", global = true)]
    pub remote: Option<String>,

    /// Enter interactive REPL mode
    #[arg(short = 'i', long = "interactive")]
    pub interactive: bool,

    #[command(subcommand)]
    pub command: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// List all running processes
    #[command(alias = "ls")]
    List {
        /// Filter by process name (case-insensitive)
        #[arg(short = 'n', long = "name")]
        name: Option<String>,
    },

    /// Attach to a target process
    Attach {
        /// Process ID or name
        target: String,
    },

    /// Show attached process info
    Info,

    /// List loaded modules in attached process
    Modules {
        /// Filter by module name
        #[arg(short = 'n', long = "name")]
        name: Option<String>,
    },

    /// Read value from memory address
    Read {
        /// Memory address (decimal or 0x hex)
        address: String,

        /// Value type (i8/u8/i16/u16/i32/u32/i64/u64/f32/f64/bytes/string/ptr)
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,

        /// Number of bytes for bytes/string type
        #[arg(short = 'n', default_value = "4")]
        count: usize,
    },

    /// Write value to memory address
    Write {
        /// Memory address (decimal or 0x hex)
        address: String,

        /// Value to write
        value: String,

        /// Value type (i8/u8/i16/u16/i32/u32/i64/u64/f32/f64/bytes/string/ptr)
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
    },

    /// Freeze a value at an address
    Freeze {
        /// Memory address (decimal or 0x hex)
        address: String,

        /// Value to freeze
        value: String,

        /// Value type
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,

        /// Freeze interval in milliseconds
        #[arg(short = 'i', long = "interval", default_value = "100")]
        interval_ms: u64,

        /// Background daemon mode (return immediately, freeze runs in background)
        #[arg(short = 'b', long = "bg", default_value = "false")]
        bg: bool,
    },

    /// Scan memory for values
    #[command(alias = "search")]
    Scan {
        /// Scan mode: exact, first, next, increased, decreased, changed, unchanged, bigger, smaller
        #[command(subcommand)]
        scan_cmd: ScanCmd,
    },

    /// Disassemble code at address
    Disasm {
        /// Memory address
        address: String,

        /// Number of instructions to disassemble
        #[arg(short = 'n', default_value = "10")]
        count: usize,
    },

    /// Assemble instructions into bytes (Phase 2)
    Asm {
        /// Assembly instruction(s) to encode
        instructions: Vec<String>,
    },

    /// Inject DLL or shellcode into target process
    Inject {
        /// Injection mode: dll or shellcode
        #[arg(short = 'm', long = "mode", default_value = "dll")]
        mode: String,

        /// DLL path or hex shellcode bytes
        payload: String,
    },

    /// Inject scanner DLL into target for native-speed scanning
    #[command(name = "scanner")]
    InjectScanner,

    /// Hex dump memory with ASCII + disasm
    #[command(name = "dump")]
    HexDump {
        /// Memory address
        address: String,

        /// Bytes to dump
        #[arg(short = 'n', long = "count", default_value = "256")]
        count: usize,
    },

    /// Write assembled code to target
    #[command(name = "asm-write")]
    AsmWrite {
        /// Target address
        address: String,

        /// Assembly instructions to assemble and write
        instructions: Vec<String>,
    },

    /// NOP instructions at address
    #[command(name = "nop")]
    NopCode {
        /// Address to NOP
        address: String,

        /// Number of bytes to NOP
        #[arg(default_value = "5")]
        count: usize,
    },

    /// Write a JMP instruction
    #[command(name = "jmp")]
    JmpCode {
        /// Source address
        from: String,

        /// Destination address
        to: String,
    },

    /// Find what writes to an address
    #[command(name = "trace")]
    FindWrites {
        /// Address to trace
        address: String,

        /// Size in bytes
        #[arg(short = 's', long = "size", default_value = "4")]
        size: usize,

        /// Timeout in seconds
        #[arg(short = 't', long = "timeout", default_value = "30")]
        timeout: u64,
    },

    /// CT table file operations
    #[command(subcommand)]
    Ct(CtCmd),

    /// Reset scan session (clear previous scan results)
    Reset,

    /// Connect to remote ceserver (e.g. 192.168.1.5:52736)
    #[command(name = "connect")]
    Connect {
        /// Host:port (default port 52736)
        target: String,
    },

    /// Disconnect from remote ceserver
    #[command(name = "disconnect")]
    Disconnect,

    /// Hardware breakpoints
    #[command(subcommand)]
    Breakpoint(BreakpointCmd),

    /// Software breakpoint (INT3 at address)
    #[command(name = "int3")]
    SetInt3 {
        address: String,
    },

    /// Restore all INT3 breakpoints
    #[command(name = "restore")]
    RestoreInt3,

    /// Single-step current instruction
    #[command(name = "step")]
    StepInto,

    /// Read CPU registers
    Registers,

    /// Set CPU register value
    SetReg {
        /// Register name (RAX/RBX/RCX/RDX/RSI/RDI/RBP/RSP/RIP/R8-R15)
        reg: String,

        /// Value (hex or decimal)
        value: String,
    },

    /// Speed hack (time manipulation)
    Speed {
        /// Speed multiplier (0.5 = half, 2.0 = double, 1.0 = normal)
        multiplier: f64,
    },

    /// Find pointer chains to a target address
    Pointer {
        /// Target address to find chains for
        address: String,

        /// Maximum chain depth
        #[arg(short = 'd', long = "depth", default_value = "3")]
        max_depth: usize,

        /// Maximum offset per level
        #[arg(short = 'o', long = "max-offset", default_value = "65536")]
        max_offset: u32,

        /// Save results to file for later resumption
        #[arg(long = "save")]
        save: Option<String>,

        /// Resume from a saved pointer scan file
        #[arg(long = "resume")]
        resume: Option<String>,
    },

    /// Structure dissect — define offsets from a base address
    #[command(name = "dissect")]
    Dissect {
        #[command(subcommand)]
        cmd: DissectCmd,
    },

    /// Memory snapshot & diff — compare memory between two points
    #[command(name = "compare")]
    Compare {
        #[command(subcommand)]
        cmd: CompareCmd,
    },

    /// Run an Auto Assembler script
    Exec {
        /// Path to AA script file, or inline script with -e
        file: Option<String>,

        /// Inline AA script to execute
        #[arg(short = 'e', long = "eval")]
        inline: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DissectCmd {
    /// Add a field at base+offset with type
    #[command(name = "add")]
    Add {
        /// Field name
        name: String,
        /// Base address
        base: String,
        /// Byte offset from base
        offset: String,
        /// Value type (i32, f32, ptr, etc.)
        #[arg(default_value = "i32")]
        vtype: String,
    },
    /// Show structure with current values
    #[command(name = "show")]
    Show,
    /// Watch structure live (update every N ms)
    Watch {
        /// Update interval in ms
        #[arg(short = 'i', long = "interval", default_value = "500")]
        interval: u64,
        /// Stop after N updates
        #[arg(short = 'c', long = "count")]
        count: Option<usize>,
    },
    /// Load structure definition from JSON
    #[command(name = "load")]
    Load {
        path: String,
    },
    /// Save structure definition to JSON
    #[command(name = "save")]
    Save {
        path: String,
    },
    /// Clear current structure
    #[command(name = "clear")]
    Clear,
}

#[derive(Subcommand, Debug)]
pub enum CompareCmd {
    /// Save a memory region snapshot to file
    #[command(name = "save")]
    Save {
        /// Base address
        base: String,
        /// Size in bytes
        size: String,
        /// Multiple base..size pairs (e.g. 0x1000..0x80)
        #[arg(long = "extra")]
        extra: Vec<String>,
        /// Output file path
        path: String,
    },
    /// Diff a saved snapshot against live memory
    #[command(name = "diff")]
    Diff {
        /// Snapshot file to compare against
        path: String,
    },
    /// Diff two saved snapshots (no live process needed)
    #[command(name = "diff-two")]
    DiffTwo {
        /// First snapshot file
        first: String,
        /// Second snapshot file
        second: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum ScanCmd {
    /// Array of Bytes pattern scan (supports ?? wildcards)
    Aob {
        /// AOB pattern parts (space-separated hex bytes)
        pattern: Vec<String>,

        /// Memory region
        #[arg(short = 'r', long = "region")]
        region: Option<String>,

        /// Module name to restrict scan (e.g. game.dll)
        #[arg(short = 'm', long = "module")]
        module: Option<String>,
    },

    /// Unknown initial value scan (captures all addresses)
    #[command(alias = "unk")]
    Unknown {
        /// Value type (4-byte aligned capture)
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
    },

    /// First scan for exact value
    Exact {
        /// Value to search for
        value: String,

        /// Value type
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,

        /// Memory region (e.g. 0x400000..0x500000)
        #[arg(short = 'r', long = "region")]
        region: Option<String>,

        /// Module name to restrict scan (e.g. game.dll)
        #[arg(short = 'm', long = "module")]
        module: Option<String>,
    },

    /// Next scan (filter previous results)
    Next {
        mode: String,
        #[arg(short = 'v', long = "value")]
        value: Option<String>,
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: Option<String>,
    },

    /// Scan for ASCII/Unicode text
    #[command(name = "string")]
    ScanString {
        /// Text to search for
        text: String,

        /// Use UTF-16 (Unicode) encoding
        #[arg(short = 'u', long = "unicode")]
        unicode: bool,
    },

    /// Scan one value against all numeric types
    #[command(name = "all")]
    ScanAll {
        /// Value to scan
        value: String,
    },
}

/// Hardware breakpoint subcommands
#[derive(Subcommand, Debug)]
pub enum BreakpointCmd {
    /// Set a hardware breakpoint
    Set {
        /// Address to break on
        address: String,

        /// Breakpoint type: execute, read, write
        #[arg(short = 't', long = "type", default_value = "execute")]
        bptype: String,

        /// Size for read/write breakpoints (1, 2, 4, 8)
        #[arg(short = 's', long = "size", default_value = "4")]
        size: usize,
    },
    /// List active breakpoints
    List,
    /// Remove a breakpoint by ID
    Remove {
        id: usize,
    },
}

/// CT table subcommands
#[derive(Subcommand, Debug)]
pub enum CtCmd {
    /// Add an entry to the table
    Add {
        description: String,
        address: String,
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
    },
    /// Remove an entry by index
    Rm {
        index: usize,
    },
    /// Freeze an entry by index
    Freeze {
        index: usize,
    },
    /// List all entries
    List,
    /// Save table to file
    Save {
        #[arg(default_value = "table.ct")]
        path: String,
    },
    /// Load table from file
    Load {
        path: String,
    },
}
