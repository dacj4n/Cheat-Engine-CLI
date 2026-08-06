//! Public command-line schema.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "ce",
    version,
    about = "Command-line process memory scanner and editor",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Target process ID or unambiguous process name for a one-shot command
    #[arg(short = 'p', long = "process", global = true)]
    pub process: Option<String>,

    /// Output format
    #[arg(short = 'o', long = "output", global = true, default_value = "table")]
    pub output: String,

    /// Numeric value display radix: auto, dec, hex, oct, or bin
    #[arg(long = "radix", global = true, default_value = "auto")]
    pub radix: String,

    /// Directory for scan sessions, patch journals, and REPL history
    #[arg(long = "state-dir", global = true)]
    pub state_dir: Option<PathBuf>,

    /// Internal .cecli.json address table to load for this process or REPL
    #[arg(long = "table", global = true)]
    pub table: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// List running processes
    #[command(alias = "list", alias = "ls")]
    Ps {
        /// Case-insensitive process-name filter
        #[arg(short = 'n', long = "name")]
        name: Option<String>,
    },

    /// Attach the current REPL to a process
    Attach { target: String },

    /// Detach the current REPL target
    Detach,

    /// Show the current target or a session state summary
    #[command(alias = "info")]
    Status {
        /// Include scan, task, table, patch, script, and recovery counts
        #[arg(long)]
        all: bool,
    },

    /// List modules in the target process
    Modules {
        #[arg(short = 'n', long = "name")]
        name: Option<String>,
    },

    /// Read a typed value
    Read {
        address: String,
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
        /// Byte count for bytes/UTF-8, or character count for UTF-16
        #[arg(short = 'n', long = "count", default_value = "4")]
        count: usize,
    },

    /// Write a typed value
    Write {
        address: String,
        value: String,
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
    },

    /// Scan process memory and manage scan results
    #[command(subcommand)]
    Scan(ScanCmd),

    /// Build and inspect persistent pointer maps
    #[command(subcommand)]
    Pointer(PointerCmd),

    /// Inspect typed memory structures and immutable snapshots
    #[command(subcommand)]
    Inspect(InspectCmd),

    /// Maintain typed values with session-owned tasks
    #[command(subcommand)]
    Freeze(FreezeCmd),

    /// Apply and restore transactional memory patches
    #[command(subcommand)]
    Patch(PatchCmd),

    /// Check safe Auto Assembler scripts without modifying a target
    #[command(subcommand)]
    Script(ScriptCmd),

    /// Inspect CLI-owned persistent state without modifying it
    #[command(subcommand)]
    State(StateCmd),

    /// Inspect and explicitly apply interrupted-operation recovery plans
    #[command(subcommand)]
    Recover(RecoverCmd),

    /// Print repeated typed snapshots for one or more addresses
    Watch {
        #[arg(required = true)]
        addresses: Vec<String>,
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
        #[arg(long, default_value = "500", value_parser = parse_task_interval)]
        interval: u64,
        /// Number of successful snapshots
        #[arg(long, default_value = "10", value_parser = parse_positive_u64)]
        count: u64,
        /// Byte count for bytes/UTF-8, or character count for UTF-16
        #[arg(long, default_value = "4", value_parser = parse_positive_usize)]
        size: usize,
    },

    /// Trace target instruction execution
    #[command(subcommand)]
    Trace(TraceCmd),

    /// Hex and ASCII memory dump
    Dump {
        address: String,
        #[arg(short = 'n', long = "count", default_value = "256")]
        count: usize,
    },

    /// Disassemble target memory
    Disasm {
        address: String,
        #[arg(short = 'n', long = "count", default_value = "10")]
        count: usize,
    },

    /// Assemble x86/x64 instructions to bytes
    Asm {
        #[arg(required = true)]
        instructions: Vec<String>,
        #[arg(long, default_value = "64", value_parser = parse_bitness)]
        bitness: u32,
        /// Address where the first instruction will be placed (required for meaningful relative branches)
        #[arg(long, default_value = "0")]
        ip: String,
    },

    /// Manage the current address table
    #[command(subcommand)]
    Table(TableCmd),

    /// Generate a shell completion script
    Completion {
        #[arg(value_enum)]
        shell: CompletionShell,
    },

    /// Start an interactive session
    Repl {
        /// Optional initial target process
        target: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum InspectCmd {
    /// List committed memory regions of the attached target
    Regions,
    /// List tool-owned remote allocations from patch journals
    Allocations,
    /// List modules, table symbols, and enabled AA symbols
    Symbols,
    /// Define, capture, and compare typed structures
    #[command(subcommand)]
    Structure(StructureCmd),
}

#[derive(Subcommand, Debug)]
pub enum StructureCmd {
    /// Create an immutable structure definition
    Define {
        name: String,
        #[arg(long, value_parser = parse_structure_size)]
        size: u32,
        /// NAME@OFFSET:TYPE; types include integers, floats, ptr, bytes[N], utf8[N], utf16[N], struct[ID]
        #[arg(long = "field")]
        fields: Vec<String>,
    },
    /// List structure definitions
    List,
    /// Show one structure definition
    Show { id: String },
    /// Quarantine an unreferenced structure definition
    Remove { id: String },
    /// Manage immutable structure snapshots
    #[command(subcommand)]
    Snapshot(StructureSnapshotCmd),
    /// Compare fields across one or more verified snapshots
    Compare {
        #[arg(required = true, num_args = 1..=64)]
        ids: Vec<String>,
        #[arg(long, default_value = "all")]
        filter: String,
        /// Add bounded inferred scalar candidates without changing the definition
        #[arg(long)]
        auto_guess: bool,
        #[arg(long, default_value = "256", value_parser = parse_guess_limit)]
        guess_limit: usize,
    },
    /// Generate a non-executable conditional Shared Code draft
    SharedCodeTemplate {
        address: String,
        /// Original entry bytes as space/comma-separated hexadecimal
        #[arg(long)]
        expected: String,
        #[arg(long)]
        field_offset: u32,
        #[arg(long)]
        match_value: u32,
        #[arg(long, default_value = "rcx")]
        register: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum StructureSnapshotCmd {
    /// Capture one or more object instances from the attached target
    Create {
        definition_id: String,
        #[arg(required = true, num_args = 1..=256)]
        addresses: Vec<String>,
    },
    /// Import unique effective addresses from a persisted data trace
    FromTrace {
        definition_id: String,
        trace_id: String,
        #[arg(long, default_value = "256", value_parser = parse_structure_instance_limit)]
        max_instances: usize,
    },
    /// List published snapshots
    List,
    /// Fully verify and show one snapshot
    Show { id: String },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CompletionShell {
    /// Native PowerShell argument completion
    Powershell,
}

#[derive(Subcommand, Debug)]
pub enum FreezeCmd {
    /// Start a freeze task
    Start {
        address: String,
        value: String,
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
        #[arg(long, default_value = "100", value_parser = parse_task_interval)]
        interval: u64,
        /// Stop after this many successful ticks; required for one-shot use
        #[arg(long, value_parser = parse_positive_u64)]
        ticks: Option<u64>,
        #[arg(long)]
        no_verify: bool,
    },
    /// List tasks in the current REPL session
    List,
    /// Stop and join one task
    Stop { id: u64 },
    /// Remove a stopped, completed, or failed task from the session history
    Remove { id: u64 },
}

#[derive(Subcommand, Debug)]
pub enum TraceCmd {
    /// List persisted finite trace sessions without attaching to a target
    List {
        #[arg(long, value_enum)]
        kind: Option<TraceKindFilter>,
        /// Filter by persisted target PID
        #[arg(long, value_parser = parse_positive_u32)]
        pid: Option<u32>,
        #[arg(long, default_value = "0")]
        offset: usize,
        #[arg(long, default_value = "20", value_parser = parse_result_limit)]
        limit: usize,
    },
    /// Show one persisted trace session and its hits
    Show {
        id: String,
        /// Filter hits by thread ID
        #[arg(long, value_parser = parse_positive_u32)]
        thread: Option<u32>,
        /// Case-insensitive module name or path substring
        #[arg(long)]
        module: Option<String>,
        /// Case-insensitive address or decoded-instruction substring
        #[arg(long)]
        instruction: Option<String>,
        /// Keep only the first hit for each instruction address
        #[arg(long)]
        unique_instruction: bool,
        #[arg(long, default_value = "0")]
        offset: usize,
        #[arg(long, default_value = "100", value_parser = parse_result_limit)]
        limit: usize,
    },
    /// Merge persisted write traces and rank instructions that wrote all targets
    Merge {
        /// Two or more persisted writes/accesses trace IDs
        #[arg(required = true, num_args = 2..=64)]
        ids: Vec<String>,
    },
    /// Break when an instruction address executes
    Execute {
        address: String,
        /// Number of breakpoint hits to capture
        #[arg(long, default_value = "1", value_parser = parse_trace_count)]
        count: u64,
        /// Overall debugger startup and capture timeout in milliseconds
        #[arg(long, default_value = "10000", value_parser = parse_trace_timeout)]
        timeout: u64,
    },
    /// Find instructions that write a data address
    Writes {
        address: String,
        /// Watched byte width (hardware: 1/2/4/8 aligned; guard: up to 1 MiB)
        #[arg(long, default_value = "4", value_parser = parse_trace_data_size)]
        size: u32,
        /// Data-breakpoint implementation; guard is page-granular and slower
        #[arg(long, value_enum, default_value = "hardware")]
        backend: TraceDataBackend,
        /// Number of data-breakpoint hits to capture
        #[arg(long, default_value = "1", value_parser = parse_trace_count)]
        count: u64,
        /// Overall debugger startup and capture timeout in milliseconds
        #[arg(long, default_value = "10000", value_parser = parse_trace_timeout)]
        timeout: u64,
    },
    /// Find instructions that read or write a data address
    Accesses {
        address: String,
        /// Watched byte width (hardware: 1/2/4/8 aligned; guard: up to 1 MiB)
        #[arg(long, default_value = "4", value_parser = parse_trace_data_size)]
        size: u32,
        /// Data-breakpoint implementation; guard is page-granular and slower
        #[arg(long, value_enum, default_value = "hardware")]
        backend: TraceDataBackend,
        /// Number of data-breakpoint hits to capture
        #[arg(long, default_value = "1", value_parser = parse_trace_count)]
        count: u64,
        /// Overall debugger startup and capture timeout in milliseconds
        #[arg(long, default_value = "10000", value_parser = parse_trace_timeout)]
        timeout: u64,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum TraceKindFilter {
    Execute,
    Writes,
    Accesses,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum TraceDataBackend {
    Hardware,
    Guard,
}

#[derive(Subcommand, Debug)]
pub enum PatchCmd {
    /// Apply explicit hexadecimal bytes
    Write {
        address: String,
        /// Assert the current bytes before applying the replacement
        #[arg(long)]
        expect: Option<String>,
        #[arg(required = true)]
        bytes: Vec<String>,
    },
    /// Replace complete instructions with NOPs (defaults to one instruction)
    Nop {
        address: String,
        /// Exact byte length; must end on an instruction boundary
        #[arg(short = 'n', long = "count", value_parser = parse_patch_size)]
        count: Option<usize>,
        /// Number of complete instructions to replace
        #[arg(long, conflicts_with = "count", value_parser = parse_patch_instruction_count)]
        instructions: Option<usize>,
    },
    /// Encode a relative jump and fill unused overwrite bytes with NOPs
    Jump {
        address: String,
        target: String,
        #[arg(long, default_value = "5", value_parser = parse_patch_size)]
        overwrite: usize,
    },
    /// Redirect execution through a nearby recoverable code cave
    Inject {
        address: String,
        /// Raw payload bytes executed before returning to the original flow
        #[arg(required = true)]
        bytes: Vec<String>,
        /// Assert the complete entry bytes before applying the injection
        #[arg(long)]
        expect: Option<String>,
        /// Complete instruction bytes replaced by the entry jump
        #[arg(long, default_value = "5", value_parser = parse_patch_size)]
        overwrite: usize,
        /// Relocate and execute overwritten instructions after the payload
        #[arg(long)]
        preserve_original: bool,
    },
    /// Assemble Intel-syntax instructions and redirect execution through a code cave
    InjectAsm {
        address: String,
        /// One or more quoted instructions, for example "add dword ptr [rsi+0x7E8],2"
        #[arg(required = true)]
        instructions: Vec<String>,
        /// Assert the complete entry bytes before applying the injection
        #[arg(long)]
        expect: Option<String>,
        /// Complete instruction bytes replaced by the entry jump
        #[arg(long, default_value = "5", value_parser = parse_patch_size)]
        overwrite: usize,
        /// Relocate and execute overwritten instructions after the assembled payload
        #[arg(long)]
        preserve_original: bool,
    },
    /// List persistent patch journals
    List,
    /// Restore a patch by journal ID
    Restore {
        id: String,
        /// Overwrite bytes even when they conflict with the journal's patched bytes
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ScriptCmd {
    /// Parse, validate, and assemble a script into a read-only execution plan
    Check {
        file: PathBuf,
        #[arg(long, default_value = "64", value_parser = parse_bitness)]
        bitness: u32,
    },
    /// Atomically enable the supported single-write script subset
    Enable { file: PathBuf },
    /// Disable one script instance and restore its patch journal
    Disable { id: String },
    /// List persistent script instances
    List,
    /// Generate a read-only Cheat Engine-style Auto Assembler template
    #[command(subcommand)]
    Template(ScriptTemplateCmd),
}

#[derive(Subcommand, Debug)]
pub enum ScriptTemplateCmd {
    /// Generate a basic code injection skeleton
    CodeInjection {
        address: String,
        #[arg(long)]
        expected: String,
        /// Optional payload lines; defaults to a visible nop placeholder
        #[arg(long = "line")]
        lines: Vec<String>,
    },
    /// Generate an API hook draft; ABI and replacement must be reviewed
    ApiHook {
        address: String,
        #[arg(long)]
        replacement: String,
        #[arg(long, default_value = "64", value_parser = parse_bitness)]
        bitness: u32,
        #[arg(long, default_value = "win64")]
        calling_convention: String,
    },
    /// Generate a relocation-oriented code reset draft
    CodeRelocation {
        address: String,
        #[arg(long)]
        expected: String,
    },
    /// Generate a CE Lua client draft (never loads or executes Lua)
    CallLua { function: String },
    /// Generate a module-scoped AOB injection skeleton
    AobInjection {
        module: String,
        pattern: String,
        #[arg(long)]
        symbol: String,
    },
    /// Generate a define/assert based full injection skeleton
    FullInjection {
        address: String,
        #[arg(long)]
        expected: String,
    },
    /// Generate a minimal CT table framework enable/disable block
    CtFramework,
}

#[derive(Subcommand, Debug)]
pub enum StateCmd {
    /// List validated patch and script journals without recovery or cleanup
    List,
    /// Preview or quarantine old released journals
    Prune {
        /// Minimum journal age in days
        #[arg(long, default_value = "30", value_parser = parse_retention_days)]
        older_than_days: u64,
        /// Atomically move candidates into the recoverable pruned quarantine
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum RecoverCmd {
    /// List interrupted patch and script operations without modifying them
    List,
    /// Show one recovery plan without modifying it
    Show {
        #[arg(value_enum)]
        domain: RecoverDomain,
        id: String,
    },
    /// Apply one non-forcing recovery plan to the exact attached target
    Apply {
        #[arg(value_enum)]
        domain: RecoverDomain,
        id: String,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum RecoverDomain {
    Patch,
    Script,
}

#[derive(Subcommand, Debug)]
pub enum ScanCmd {
    /// First scan for an exact value
    Exact {
        value: String,
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
        #[arg(short = 'r', long = "region")]
        region: Option<String>,
        #[arg(short = 'm', long = "module", conflicts_with = "region")]
        module: Option<String>,
    },

    /// First scan with unknown initial values
    Unknown {
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
        #[arg(short = 'r', long = "region", conflicts_with = "module")]
        region: Option<String>,
        #[arg(short = 'm', long = "module", conflicts_with = "region")]
        module: Option<String>,
        /// Restrict the first scan to writable memory regions
        #[arg(long)]
        writable: bool,
        /// Restrict the first scan to executable memory regions
        #[arg(long)]
        executable: bool,
    },

    /// Scan an array-of-bytes pattern; use ?? for wildcards
    Aob {
        #[arg(required = true)]
        pattern: Vec<String>,
        #[arg(short = 'r', long = "region")]
        region: Option<String>,
        #[arg(short = 'm', long = "module", conflicts_with = "region")]
        module: Option<String>,
    },

    /// Scan UTF-8 or UTF-16 text
    String {
        text: String,
        #[arg(long = "encoding", default_value = "utf8", value_parser = ["utf8", "utf16"])]
        encoding: String,
        #[arg(short = 'r', long = "region", conflicts_with = "module")]
        region: Option<String>,
        #[arg(short = 'm', long = "module", conflicts_with = "region")]
        module: Option<String>,
        /// Restrict the string scan to writable memory regions
        #[arg(long)]
        writable: bool,
        /// Restrict the string scan to executable memory regions
        #[arg(long)]
        executable: bool,
    },

    /// Filter the current scan results
    Next {
        mode: String,
        value: Option<String>,
        #[arg(long = "value2")]
        value2: Option<String>,
    },

    /// Show a page of current results
    Results {
        #[arg(long, default_value = "0")]
        offset: usize,
        #[arg(long, default_value = "20", value_parser = parse_result_limit)]
        limit: usize,
    },

    /// Show current scan metadata
    Status,

    /// Restore the previous scan generation
    Undo,

    /// Clear the current scan
    Reset,
}

#[derive(Subcommand, Debug)]
pub enum PointerCmd {
    /// Manage immutable reverse pointer indexes
    #[command(subcommand)]
    Map(PointerMapCmd),
    /// Resolve and display each hop of a multi-level pointer expression
    Resolve {
        /// Pointer storage location or module expression, for example game.exe+0x1234
        base: String,
        /// Offsets applied after each dereference, in traversal order
        #[arg(long, required = true, value_delimiter = ',')]
        offsets: Vec<String>,
    },
    /// Automatically build a pointer map, scan backwards, and rank reusable roots
    #[command(alias = "auto")]
    Find {
        /// Target value address or an attached-process address expression
        target_address: String,
        /// Reuse an existing verified pointer map instead of creating a new one
        #[arg(long)]
        map: Option<String>,
        /// Maximum dereference depth
        #[arg(long, default_value = "5", value_parser = parse_pointer_depth)]
        depth: u8,
        /// Maximum absolute offset at each level
        #[arg(long, default_value = "4096", value_parser = parse_pointer_offset)]
        max_offset: u64,
        /// Include negative offsets
        #[arg(long)]
        negative_offsets: bool,
        /// Candidate pointer-location alignment; defaults to the map alignment
        #[arg(long, value_parser = parse_pointer_alignment)]
        alignment: Option<u32>,
        /// Only accept roots in these module paths or file names
        #[arg(long = "module")]
        modules: Vec<String>,
        /// Reject roots in these module paths or file names
        #[arg(long = "exclude-module")]
        exclude_modules: Vec<String>,
        /// Hard traversal-node budget
        #[arg(long, default_value = "1000000", value_parser = parse_pointer_budget)]
        max_nodes: u64,
        /// Hard result budget
        #[arg(long, default_value = "100000", value_parser = parse_pointer_budget)]
        max_results: u64,
        /// Number of ranked paths to print
        #[arg(long, default_value = "20", value_parser = parse_result_limit)]
        limit: usize,
    },
    /// Traverse a verified map backwards to module-owned roots
    Scan {
        map_id: String,
        target_address: String,
        /// Maximum dereference depth
        #[arg(long, default_value = "5", value_parser = parse_pointer_depth)]
        depth: u8,
        /// Maximum absolute offset at each level (decimal or 0x-prefixed)
        #[arg(long, default_value = "4096", value_parser = parse_pointer_offset)]
        max_offset: u64,
        /// Include negative offsets
        #[arg(long)]
        negative_offsets: bool,
        /// Candidate pointer-location alignment; defaults to the map alignment
        #[arg(long, value_parser = parse_pointer_alignment)]
        alignment: Option<u32>,
        /// Only accept roots in these module paths or file names
        #[arg(long = "module")]
        modules: Vec<String>,
        /// Reject roots in these module paths or file names
        #[arg(long = "exclude-module")]
        exclude_modules: Vec<String>,
        /// Hard traversal-node budget; exceeding it publishes no result set
        #[arg(long, default_value = "1000000", value_parser = parse_pointer_budget)]
        max_nodes: u64,
        /// Hard result budget; exceeding it publishes no result set
        #[arg(long, default_value = "100000", value_parser = parse_pointer_budget)]
        max_results: u64,
    },
    /// Read one stable page from a persisted traversal
    Results {
        id: String,
        #[arg(long, default_value = "0")]
        offset: u64,
        #[arg(long, default_value = "100", value_parser = parse_result_limit)]
        limit: usize,
    },
    /// Fully verify and show one persisted traversal
    Status { id: String },
    /// Validate a traversal against the attached target and publish survivors
    Rescan {
        id: String,
        target_address: String,
        /// Hard input-path budget; exceeding it publishes no generation
        #[arg(long, default_value = "1000000", value_parser = parse_pointer_budget)]
        max_paths: u64,
    },
    /// Compare verified result sets by module root and offset chain
    Compare {
        #[arg(required = true, num_args = 2..)]
        ids: Vec<String>,
        /// Minimum number of input sets containing a path; defaults to all
        #[arg(long)]
        minimum: Option<usize>,
        #[arg(long, default_value = "0")]
        offset: usize,
        #[arg(long, default_value = "100", value_parser = parse_result_limit)]
        limit: usize,
        /// Hard total input/union path budget
        #[arg(long, default_value = "1000000", value_parser = parse_pointer_budget)]
        max_paths: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum PointerMapCmd {
    /// Stream target pointers into a sorted, atomically published map
    Create {
        /// Candidate location alignment; defaults to target pointer width
        #[arg(long, value_parser = parse_pointer_alignment)]
        alignment: Option<u32>,
    },
    /// List published pointer maps without attaching to a target
    List,
    /// Verify and show one published pointer map
    Show { id: String },
}

pub(crate) fn parse_result_limit(value: &str) -> Result<usize, String> {
    let value = value
        .parse::<usize>()
        .map_err(|_| "limit must be an integer".to_string())?;
    if (1..=10_000).contains(&value) {
        Ok(value)
    } else {
        Err("limit must be between 1 and 10000".to_string())
    }
}

fn parse_pointer_alignment(value: &str) -> Result<u32, String> {
    let alignment = value
        .parse::<u32>()
        .map_err(|_| "pointer alignment must be an integer".to_string())?;
    if alignment.is_power_of_two() && alignment <= 4096 {
        Ok(alignment)
    } else {
        Err("pointer alignment must be a power of two between 1 and 4096".to_string())
    }
}

fn parse_pointer_depth(value: &str) -> Result<u8, String> {
    let depth = value
        .parse::<u8>()
        .map_err(|_| "pointer depth must be an integer".to_string())?;
    if (1..=8).contains(&depth) {
        Ok(depth)
    } else {
        Err("pointer depth must be between 1 and 8".to_string())
    }
}

fn parse_pointer_offset(value: &str) -> Result<u64, String> {
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse::<u64>()
    }
    .map_err(|_| "pointer offset must be a non-negative integer".to_string())?;
    if parsed <= i64::MAX as u64 {
        Ok(parsed)
    } else {
        Err("pointer offset exceeds the signed range".to_string())
    }
}

fn parse_pointer_budget(value: &str) -> Result<u64, String> {
    let budget = value
        .parse::<u64>()
        .map_err(|_| "pointer budget must be an integer".to_string())?;
    if (1..=10_000_000).contains(&budget) {
        Ok(budget)
    } else {
        Err("pointer budget must be between 1 and 10000000".to_string())
    }
}

fn parse_structure_size(value: &str) -> Result<u32, String> {
    let size = value
        .parse::<u32>()
        .map_err(|_| "structure size must be an integer".to_string())?;
    if (1..=1_048_576).contains(&size) {
        Ok(size)
    } else {
        Err("structure size must be between 1 and 1048576".to_string())
    }
}

fn parse_guess_limit(value: &str) -> Result<usize, String> {
    let limit = value
        .parse::<usize>()
        .map_err(|_| "guess limit must be an integer".to_string())?;
    if (1..=4096).contains(&limit) {
        Ok(limit)
    } else {
        Err("guess limit must be between 1 and 4096".to_string())
    }
}

fn parse_structure_instance_limit(value: &str) -> Result<usize, String> {
    let limit = value
        .parse::<usize>()
        .map_err(|_| "instance limit must be an integer".to_string())?;
    if (1..=256).contains(&limit) {
        Ok(limit)
    } else {
        Err("instance limit must be between 1 and 256".to_string())
    }
}

fn parse_bitness(value: &str) -> Result<u32, String> {
    match value {
        "32" => Ok(32),
        "64" => Ok(64),
        _ => Err("bitness must be 32 or 64".to_string()),
    }
}

fn parse_task_interval(value: &str) -> Result<u64, String> {
    let value = value
        .parse::<u64>()
        .map_err(|_| "interval must be an integer number of milliseconds".to_string())?;
    if value >= 10 {
        Ok(value)
    } else {
        Err("interval must be at least 10 milliseconds".to_string())
    }
}

fn parse_positive_u64(value: &str) -> Result<u64, String> {
    let value = value
        .parse::<u64>()
        .map_err(|_| "value must be a positive integer".to_string())?;
    if value > 0 {
        Ok(value)
    } else {
        Err("value must be greater than zero".to_string())
    }
}

fn parse_positive_u32(value: &str) -> Result<u32, String> {
    let value = value
        .parse::<u32>()
        .map_err(|_| "value must be a positive 32-bit integer".to_string())?;
    if value > 0 {
        Ok(value)
    } else {
        Err("value must be greater than zero".to_string())
    }
}

fn parse_positive_usize(value: &str) -> Result<usize, String> {
    let value = value
        .parse::<usize>()
        .map_err(|_| "value must be a positive integer".to_string())?;
    if value > 0 {
        Ok(value)
    } else {
        Err("value must be greater than zero".to_string())
    }
}

fn parse_trace_count(value: &str) -> Result<u64, String> {
    let value = parse_positive_u64(value)?;
    if value <= 10_000 {
        Ok(value)
    } else {
        Err("trace count must not exceed 10000".to_string())
    }
}

fn parse_trace_timeout(value: &str) -> Result<u64, String> {
    let value = parse_positive_u64(value)?;
    if value <= 3_600_000 {
        Ok(value)
    } else {
        Err("trace timeout must not exceed 3600000 milliseconds".to_string())
    }
}

fn parse_trace_data_size(value: &str) -> Result<u32, String> {
    let size = value
        .parse::<u32>()
        .map_err(|_| "trace size must be a positive integer".to_string())?;
    match size {
        1..=1_048_576 => Ok(size),
        _ => Err("trace size must be between 1 and 1048576 bytes".to_string()),
    }
}

fn parse_patch_size(value: &str) -> Result<usize, String> {
    let value = parse_positive_usize(value)?;
    if value <= 1024 * 1024 {
        Ok(value)
    } else {
        Err("patch size must not exceed 1048576 bytes".to_string())
    }
}

fn parse_patch_instruction_count(value: &str) -> Result<usize, String> {
    let value = parse_positive_usize(value)?;
    if value <= 1_048_576 {
        Ok(value)
    } else {
        Err("instruction count must not exceed 1048576".to_string())
    }
}

fn parse_retention_days(value: &str) -> Result<u64, String> {
    let value = value
        .parse::<u64>()
        .map_err(|_| "retention days must be a non-negative integer".to_string())?;
    if value <= 36_500 {
        Ok(value)
    } else {
        Err("retention days must not exceed 36500".to_string())
    }
}

#[derive(Subcommand, Debug)]
pub enum TableCmd {
    /// Add an address to the current table
    Add {
        address: String,
        #[arg(short = 't', long = "type", default_value = "i32")]
        value_type: String,
        #[arg(short = 'd', long = "description", default_value = "Address")]
        description: String,
        /// Treat ADDRESS as a pointer base and build a dereference expression
        #[arg(long)]
        pointer: bool,
        /// Pointer offsets, in traversal order; accepts repeated values or comma-separated values
        #[arg(long, value_delimiter = ',')]
        offsets: Vec<String>,
    },
    /// List current entries without reading memory unless --live is set
    List {
        #[arg(long)]
        live: bool,
    },
    /// Write a value through an entry's address and type
    Set { id: u64, value: String },
    /// Freeze an entry using a real session-owned task
    Freeze {
        id: u64,
        value: Option<String>,
        #[arg(long, default_value = "100", value_parser = parse_task_interval)]
        interval: u64,
        /// Stop after this many successful ticks; required for one-shot use
        #[arg(long, value_parser = parse_positive_u64)]
        ticks: Option<u64>,
        #[arg(long)]
        no_verify: bool,
    },
    /// Stop and join the task freezing an entry
    Unfreeze { id: u64 },
    /// Remove an entry by ID
    Remove { id: u64 },
    /// Save the internal JSON table
    Save { path: String },
    /// Load the internal JSON table
    Load { path: String },
    /// Safely import the supported subset of a Cheat Engine CT file
    ImportCt {
        path: String,
        /// Reject the entire import if any entry is unsupported
        #[arg(long)]
        strict: bool,
    },
    /// Export the current table to Cheat Engine CT XML
    ExportCt {
        path: String,
        /// Permit omission of opaque unsupported content after modifications
        #[arg(long)]
        allow_lossy: bool,
    },
    /// Manage case-sensitive user symbols
    Symbol {
        #[command(subcommand)]
        command: TableSymbolCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum TableSymbolCmd {
    /// Create or replace a symbol
    Set { name: String, address: String },
    /// List symbols and their current resolved addresses
    List,
    /// Remove a symbol
    Remove { name: String },
}
