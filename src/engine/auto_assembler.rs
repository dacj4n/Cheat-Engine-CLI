//! Strict Auto Assembler planning and transactional execution.
//!
//! Checking produces a complete serializable plan without target access.
//! Execution accepts only separately gated plan shapes and delegates mutation
//! to the shared patch transaction engine.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_MODE, OPEN_ALWAYS,
};

use crate::engine::address::AddressExpression;
use crate::engine::backend::TargetIdentity;
use crate::engine::context::Engine;

const SCRIPT_SCHEMA_VERSION: u32 = 1;
const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
const MAX_STATEMENTS: usize = 10_000;
const MAX_EXECUTABLE_CAVE_PAYLOAD_STATEMENTS: usize = 64;
const MAX_EXECUTABLE_CAVE_PAYLOAD_BYTES: usize = 4091;
const INSTANCE_SCHEMA_VERSION: u32 = 1;
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);
static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptPlan {
    pub schema_version: u32,
    pub source: String,
    pub bitness: u32,
    pub enable: SectionPlan,
    pub disable: SectionPlan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SectionPlan {
    pub statement_count: usize,
    pub statements: Vec<PlannedStatement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedStatement {
    pub line: usize,
    #[serde(flatten)]
    pub operation: PlannedOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlannedOperation {
    Allocation {
        name: String,
        size: u64,
        near: Option<String>,
        global: bool,
    },
    Deallocation {
        name: String,
    },
    Label {
        name: String,
    },
    Position {
        expression: String,
    },
    Define {
        name: String,
        value: String,
    },
    Assert {
        address: String,
        bytes: Vec<u8>,
    },
    AobScan {
        name: String,
        module: Option<String>,
        pattern: String,
    },
    Symbol {
        name: String,
        register: bool,
    },
    Data {
        width: u8,
        bytes: Vec<u8>,
    },
    Instruction {
        source: String,
        bytes: Vec<u8>,
    },
    JumpSymbol {
        target: String,
    },
    ConditionalJumpSymbol {
        condition: String,
        target: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Enable,
    Disable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptInstanceState {
    Prepared,
    Enabled,
    Disabled,
    FailedRolledBack,
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptInstanceKind {
    #[default]
    SingleWrite,
    CodeCave,
}

impl ScriptInstanceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::FailedRolledBack => "failed_rolled_back",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptInstance {
    pub schema_version: u32,
    pub id: String,
    pub source: String,
    #[serde(default)]
    pub kind: ScriptInstanceKind,
    pub target: TargetIdentity,
    pub address_expression: String,
    pub resolved_address: String,
    pub expected_bytes: Vec<u8>,
    pub replacement_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registered_symbols: BTreeMap<String, String>,
    pub patch_id: Option<String>,
    pub state: ScriptInstanceState,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub last_error: Option<String>,
}

pub fn enable(engine: &Engine, path: &Path) -> Result<ScriptInstance> {
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let target = session.target();
    let bitness = if target.info().is_64bit { 64 } else { 32 };
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("Failed to resolve Auto Assembler script {}", path.display()))?;
    let plan = check_file(&canonical, bitness)?;
    let executable = executable_plan(&plan)?;
    let (kind, address_expression, expected_bytes, replacement_bytes, aob_locator) =
        match &executable {
            ExecutablePlan::SingleWrite(write) => (
                ScriptInstanceKind::SingleWrite,
                write.address_expression.clone(),
                write.expected_bytes.clone(),
                write.replacement_bytes.clone(),
                None,
            ),
            ExecutablePlan::CodeCave(cave) => (
                ScriptInstanceKind::CodeCave,
                cave.address_expression.clone(),
                cave.expected_bytes.clone(),
                cave.payload.clone(),
                cave.aob_locator.clone(),
            ),
        };
    let resolved = if let Some(locator) = &aob_locator {
        resolve_module_aob(&target, locator)?
    } else {
        let expression = AddressExpression::from_str(&address_expression)
            .context("Invalid Auto Assembler write address")?;
        expression.resolve_for_session(&session)?
    };
    let patch_address_expression = aob_locator
        .as_ref()
        .map_or_else(|| address_expression.clone(), |_| format!("0x{resolved:X}"));
    crate::engine::patch::ensure_range_available(engine, resolved, expected_bytes.len())?;
    let registered_symbols = match &executable {
        ExecutablePlan::CodeCave(cave) => cave
            .registered_symbol
            .as_ref()
            .map(|name| BTreeMap::from([(name.clone(), format!("0x{resolved:X}"))]))
            .unwrap_or_default(),
        ExecutablePlan::SingleWrite(_) => BTreeMap::new(),
    };
    validate_symbol_namespace(&session, registered_symbols.keys())?;
    let now = unix_millis();
    let mut instance = ScriptInstance {
        schema_version: INSTANCE_SCHEMA_VERSION,
        id: next_instance_id(target.info().pid),
        source: canonical.display().to_string(),
        kind,
        target: target.identity(),
        address_expression: address_expression.clone(),
        resolved_address: format!("0x{resolved:X}"),
        expected_bytes: expected_bytes.clone(),
        replacement_bytes: replacement_bytes.clone(),
        registered_symbols,
        patch_id: None,
        state: ScriptInstanceState::Prepared,
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        last_error: None,
    };
    create_instance(&instance)?;

    let patch = match executable {
        ExecutablePlan::SingleWrite(write) => crate::engine::patch::apply_asserted(
            engine,
            crate::engine::patch::PatchRequest {
                address_expression: write.address_expression,
                expected_address: Some(resolved),
                bytes: write.replacement_bytes,
            },
            write.expected_bytes,
        ),
        ExecutablePlan::CodeCave(cave) => crate::engine::patch::inject_asserted(
            engine,
            crate::engine::patch::InjectionRequest {
                address_expression: patch_address_expression,
                overwrite: cave.expected_bytes.len(),
                payload: cave.payload,
                preserve_original: false,
            },
            cave.expected_bytes,
        ),
    };
    let patch = match patch {
        Ok(patch) => patch,
        Err(error) => {
            instance.state = ScriptInstanceState::FailedRolledBack;
            instance.updated_at_unix_ms = unix_millis();
            instance.last_error = Some(format!("{error:#}"));
            let _ = update_instance(&instance);
            return Err(error).context(format!("Script {} enable failed", instance.id));
        }
    };
    instance.patch_id = Some(patch.id.clone());
    instance.state = ScriptInstanceState::Enabled;
    instance.updated_at_unix_ms = unix_millis();
    if let Err(journal_error) = update_instance(&instance) {
        let rollback = crate::engine::patch::restore(engine, &patch.id, false);
        instance.state = if rollback.is_ok() {
            ScriptInstanceState::FailedRolledBack
        } else {
            ScriptInstanceState::Unknown
        };
        instance.last_error = Some(format!(
            "enabled patch journaled as {} but instance commit failed: {journal_error:#}; rollback: {}",
            patch.id,
            rollback
                .as_ref()
                .map(|_| "succeeded".to_string())
                .unwrap_or_else(|error| format!("failed: {error:#}"))
        ));
        instance.updated_at_unix_ms = unix_millis();
        let _ = update_instance(&instance);
        bail!(
            "Script {} instance commit failed: {journal_error:#}; patch rollback: {}",
            instance.id,
            if rollback.is_ok() {
                "succeeded"
            } else {
                "failed"
            }
        );
    }
    Ok(instance)
}

fn resolve_module_aob(
    target: &crate::engine::process::TargetProcess,
    locator: &AobLocator,
) -> Result<u64> {
    let requested = locator.module.trim().trim_matches('"');
    let modules = target.backend().modules()?;
    let matches = modules
        .iter()
        .filter(|module| {
            module.path.eq_ignore_ascii_case(requested)
                || Path::new(&module.path)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case(requested))
        })
        .collect::<Vec<_>>();
    let module = match matches.as_slice() {
        [] => bail!(
            "aobscanmodule could not find loaded module '{}'",
            locator.module
        ),
        [module] => *module,
        _ => bail!("aobscanmodule module '{}' is ambiguous", locator.module),
    };
    let end = module
        .base
        .checked_add(module.size)
        .context("aobscanmodule range overflow")?;
    let start = usize::try_from(module.base).context("aobscanmodule base exceeds host range")?;
    let end = usize::try_from(end).context("aobscanmodule end exceeds host range")?;
    crate::engine::scan::controller::resolve_unique_aob(target, &locator.pattern, (start, end))
        .with_context(|| {
            format!(
                "aobscanmodule({}, {}, {}) failed",
                locator.name, locator.module, locator.pattern
            )
        })
}

fn validate_symbol_namespace<'a>(
    session: &crate::engine::context::Session,
    names: impl Iterator<Item = &'a String>,
) -> Result<()> {
    let names = names
        .map(|name| name.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    if names.is_empty() {
        return Ok(());
    }
    for name in session.ct_table_snapshot()?.symbols.keys() {
        if names.contains(&name.to_ascii_lowercase()) {
            bail!("Auto Assembler symbol '{name}' conflicts with an address-table symbol");
        }
    }
    for module in session.target().backend().modules()? {
        if let Some(name) = Path::new(&module.path)
            .file_name()
            .and_then(|name| name.to_str())
        {
            if names.contains(&name.to_ascii_lowercase()) {
                bail!("Auto Assembler symbol '{name}' conflicts with a loaded module name");
            }
        }
    }
    Ok(())
}

pub fn disable(engine: &Engine, id: &str) -> Result<ScriptInstance> {
    let mut instance = load_instance(id)?;
    validate_instance(&instance)?;
    if instance.state == ScriptInstanceState::Disabled {
        return Ok(instance);
    }
    let patch_id = instance.patch_id.as_deref().with_context(|| {
        format!("Script {id} has no committed patch ID and requires manual patch recovery")
    })?;
    crate::engine::patch::restore(engine, patch_id, false)
        .with_context(|| format!("Script {id} disable failed"))?;
    instance.state = ScriptInstanceState::Disabled;
    instance.updated_at_unix_ms = unix_millis();
    instance.last_error = None;
    update_instance(&instance)?;
    Ok(instance)
}

pub fn list_instances(_engine: &Engine) -> Result<Vec<ScriptInstance>> {
    let mut instances = load_instances_read_only()?;
    instances.sort_by_key(|instance| std::cmp::Reverse(instance.created_at_unix_ms));
    Ok(instances)
}

pub fn check_file(path: &Path, bitness: u32) -> Result<ScriptPlan> {
    if !matches!(bitness, 32 | 64) {
        bail!("Auto Assembler bitness must be 32 or 64");
    }
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("Failed to inspect Auto Assembler script {}", path.display()))?;
    if !metadata.is_file() {
        bail!(
            "Auto Assembler script is not a regular file: {}",
            path.display()
        );
    }
    if metadata.len() > MAX_SCRIPT_BYTES {
        bail!("Auto Assembler script must not exceed {MAX_SCRIPT_BYTES} bytes");
    }
    let bytes = std::fs::read(path)
        .with_context(|| format!("Failed to read Auto Assembler script {}", path.display()))?;
    if bytes.contains(&0) {
        bail!("Auto Assembler script contains a NUL byte");
    }
    let source = std::str::from_utf8(&bytes).context("Auto Assembler script must be UTF-8")?;
    check_source(source, path.display().to_string(), bitness)
}

pub fn check_source(source: &str, source_name: String, bitness: u32) -> Result<ScriptPlan> {
    if source.len() as u64 > MAX_SCRIPT_BYTES {
        bail!("Auto Assembler script must not exceed {MAX_SCRIPT_BYTES} bytes");
    }
    if source.as_bytes().contains(&0) {
        bail!("Auto Assembler script contains a NUL byte");
    }
    if !matches!(bitness, 32 | 64) {
        bail!("Auto Assembler bitness must be 32 or 64");
    }
    if source.contains("{$") {
        bail!("Auto Assembler Lua and preprocessor directives are not allowed");
    }
    let lines = strip_comments(source)?;
    let mut current = None;
    let mut saw_enable = false;
    let mut saw_disable = false;
    let mut enable = Vec::new();
    let mut disable = Vec::new();

    for (index, line) in lines.iter().enumerate() {
        let line_number = index + 1;
        let line = line.trim().trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[ENABLE]") {
            if saw_enable || saw_disable {
                bail!("Line {line_number}: [ENABLE] must appear exactly once and before [DISABLE]");
            }
            saw_enable = true;
            current = Some(Section::Enable);
            continue;
        }
        if line.eq_ignore_ascii_case("[DISABLE]") {
            if !saw_enable || saw_disable {
                bail!("Line {line_number}: [DISABLE] must appear exactly once after [ENABLE]");
            }
            saw_disable = true;
            current = Some(Section::Disable);
            continue;
        }
        let section = current
            .with_context(|| format!("Line {line_number}: statement appears before [ENABLE]"))?;
        let operation = parse_statement(line, line_number, bitness)?;
        if enable.len() + disable.len() >= MAX_STATEMENTS {
            bail!("Auto Assembler script must not exceed {MAX_STATEMENTS} statements");
        }
        let statements = match section {
            Section::Enable => &mut enable,
            Section::Disable => &mut disable,
        };
        statements.push(PlannedStatement {
            line: line_number,
            operation,
        });
    }
    if !saw_enable || !saw_disable {
        bail!("Auto Assembler script requires exactly one [ENABLE] and one [DISABLE] section");
    }
    validate_ownership(&enable, &disable)?;
    Ok(ScriptPlan {
        schema_version: SCRIPT_SCHEMA_VERSION,
        source: source_name,
        bitness,
        enable: SectionPlan {
            statement_count: enable.len(),
            statements: enable,
        },
        disable: SectionPlan {
            statement_count: disable.len(),
            statements: disable,
        },
    })
}

fn parse_statement(line: &str, line_number: usize, bitness: u32) -> Result<PlannedOperation> {
    if line.starts_with('$') || line.contains("{$lua") || line.contains("{$LUA") {
        bail!("Line {line_number}: Lua and preprocessor directives are not allowed");
    }
    if let Some(label) = line.strip_suffix(':') {
        let label = label.trim();
        if validate_identifier(label, line_number).is_ok() {
            return Ok(PlannedOperation::Label {
                name: label.to_string(),
            });
        }
        label
            .parse::<crate::engine::address::AddressExpression>()
            .with_context(|| format!("Line {line_number}: invalid address position"))?;
        return Ok(PlannedOperation::Position {
            expression: label.to_string(),
        });
    }
    if let Some((name, arguments)) = parse_call(line) {
        return parse_directive(name, arguments, line_number);
    }
    if let Some((directive, values)) = line.split_once(char::is_whitespace) {
        if directive.eq_ignore_ascii_case("jmp")
            && validate_identifier(values.trim(), line_number).is_ok()
        {
            return Ok(PlannedOperation::JumpSymbol {
                target: values.trim().to_string(),
            });
        }
        if matches!(
            directive.to_ascii_lowercase().as_str(),
            "je" | "jz" | "jne" | "jnz"
        ) && validate_identifier(values.trim(), line_number).is_ok()
        {
            return Ok(PlannedOperation::ConditionalJumpSymbol {
                condition: directive.to_ascii_lowercase(),
                target: values.trim().to_string(),
            });
        }
        let width = match directive.to_ascii_lowercase().as_str() {
            "db" => Some(1),
            "dw" => Some(2),
            "dd" => Some(4),
            "dq" => Some(8),
            _ => None,
        };
        if let Some(width) = width {
            return Ok(PlannedOperation::Data {
                width,
                bytes: parse_data(values, width, line_number)?,
            });
        }
    }
    let result = crate::engine::asm::assemble_instructions(&[line.to_string()], bitness, 0)
        .with_context(|| format!("Line {line_number}: unsupported Auto Assembler statement"))?;
    Ok(PlannedOperation::Instruction {
        source: line.to_string(),
        bytes: result.bytes,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SingleWritePlan {
    pub address_expression: String,
    pub expected_bytes: Vec<u8>,
    pub replacement_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CodeCavePlan {
    address_expression: String,
    expected_bytes: Vec<u8>,
    payload: Vec<u8>,
    aob_locator: Option<AobLocator>,
    registered_symbol: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AobLocator {
    name: String,
    module: String,
    pattern: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExecutablePlan {
    SingleWrite(SingleWritePlan),
    CodeCave(CodeCavePlan),
}

fn executable_plan(plan: &ScriptPlan) -> Result<ExecutablePlan> {
    if matches!(
        plan.enable
            .statements
            .first()
            .map(|statement| &statement.operation),
        Some(PlannedOperation::Allocation { .. } | PlannedOperation::AobScan { .. })
    ) {
        return code_cave_plan(plan).map(ExecutablePlan::CodeCave);
    }
    single_write_plan(plan).map(ExecutablePlan::SingleWrite)
}

pub(crate) fn single_write_plan(plan: &ScriptPlan) -> Result<SingleWritePlan> {
    let (enable_position, expected_bytes, replacement_bytes) =
        parse_enable_single_write(&plan.enable.statements)?;
    let (disable_position, restore_bytes) = parse_disable_single_write(&plan.disable.statements)?;
    if enable_position != disable_position {
        bail!("[ENABLE] and [DISABLE] must target the same address expression");
    }
    if expected_bytes != restore_bytes {
        bail!("[DISABLE] bytes must exactly restore the [ENABLE] assert bytes");
    }
    if expected_bytes.len() != replacement_bytes.len() {
        bail!("Auto Assembler replacement length must match assert length");
    }
    if expected_bytes == replacement_bytes {
        bail!("Auto Assembler replacement must differ from the asserted original bytes");
    }
    Ok(SingleWritePlan {
        address_expression: enable_position,
        expected_bytes,
        replacement_bytes,
    })
}

fn parse_enable_single_write(
    statements: &[PlannedStatement],
) -> Result<(String, Vec<u8>, Vec<u8>)> {
    if statements.len() != 3 {
        bail!("Executable Auto Assembler foundation requires exactly assert, address position, and one data write in [ENABLE]");
    }
    let PlannedOperation::Assert { address, bytes } = &statements[0].operation else {
        bail!("[ENABLE] must begin with assert(ADDRESS,BYTES)");
    };
    let PlannedOperation::Position { expression } = &statements[1].operation else {
        bail!("[ENABLE] assert must be followed by ADDRESS:");
    };
    if address != expression {
        bail!("[ENABLE] assert and write position must use the same address expression");
    }
    let PlannedOperation::Data {
        bytes: replacement, ..
    } = &statements[2].operation
    else {
        bail!("[ENABLE] address position must be followed by one db/dw/dd/dq write");
    };
    Ok((expression.clone(), bytes.clone(), replacement.clone()))
}

fn parse_disable_single_write(statements: &[PlannedStatement]) -> Result<(String, Vec<u8>)> {
    if statements.len() != 2 {
        bail!("Executable Auto Assembler foundation requires exactly address position and one data restore in [DISABLE]");
    }
    let PlannedOperation::Position { expression } = &statements[0].operation else {
        bail!("[DISABLE] must begin with ADDRESS:");
    };
    let PlannedOperation::Data { bytes, .. } = &statements[1].operation else {
        bail!("[DISABLE] address position must be followed by one db/dw/dd/dq restore");
    };
    Ok((expression.clone(), bytes.clone()))
}

fn code_cave_plan(plan: &ScriptPlan) -> Result<CodeCavePlan> {
    let all_enable = &plan.enable.statements;
    let all_disable = &plan.disable.statements;
    let (registered_symbol, enable_without_symbol) =
        match all_enable.last().map(|statement| &statement.operation) {
            Some(PlannedOperation::Symbol {
                name,
                register: true,
            }) => (Some(name.clone()), &all_enable[..all_enable.len() - 1]),
            _ => (None, all_enable.as_slice()),
        };
    let (unregistered_symbol, disable) =
        match all_disable.first().map(|statement| &statement.operation) {
            Some(PlannedOperation::Symbol {
                name,
                register: false,
            }) => (Some(name.clone()), &all_disable[1..]),
            _ => (None, all_disable.as_slice()),
        };
    if registered_symbol != unregistered_symbol {
        bail!("Executable code-cave symbol must be registered last in [ENABLE] and unregistered first in [DISABLE]");
    }
    let (aob_locator, enable) = match enable_without_symbol
        .first()
        .map(|statement| &statement.operation)
    {
        Some(PlannedOperation::AobScan {
            name,
            module: Some(module),
            pattern,
        }) => (
            Some(AobLocator {
                name: name.clone(),
                module: module.clone(),
                pattern: pattern.clone(),
            }),
            &enable_without_symbol[1..],
        ),
        Some(PlannedOperation::AobScan { module: None, .. }) => {
            bail!("Executable AOB code-cave AA requires aobscanmodule, not process-wide aobscan");
        }
        _ => (None, enable_without_symbol),
    };
    if let Some(symbol) = &registered_symbol {
        let locator = aob_locator
            .as_ref()
            .context("Executable registersymbol currently requires a unique aobscanmodule entry")?;
        if !symbol.eq_ignore_ascii_case(&locator.name) {
            bail!("Executable registersymbol must name the aobscanmodule entry symbol");
        }
    }
    if !(6..=5 + MAX_EXECUTABLE_CAVE_PAYLOAD_STATEMENTS).contains(&enable.len())
        || disable.len() != 3
    {
        bail!("Executable code-cave AA requires alloc, assert, payload label, 1-64 data/restricted-instruction statements, entry position/jump, then matching restore/dealloc");
    }
    let PlannedOperation::Allocation {
        name,
        size,
        near: Some(near),
        global: false,
    } = &enable[0].operation
    else {
        bail!("Code-cave [ENABLE] must begin with alloc(NAME,4096,ADDRESS)");
    };
    if *size != 4096 {
        bail!("Executable code-cave alloc size must be exactly 4096 bytes");
    }
    let PlannedOperation::Assert { address, bytes } = &enable[1].operation else {
        bail!("Code-cave alloc must be followed by assert(ADDRESS,BYTES)");
    };
    if let Some(locator) = &aob_locator {
        if !near.eq_ignore_ascii_case(&locator.name) || !address.eq_ignore_ascii_case(&locator.name)
        {
            bail!("AOB code-cave allocation and assert must use the aobscanmodule symbol");
        }
    }
    if near != address {
        bail!("Code-cave alloc near address must match the asserted entry address");
    }
    let PlannedOperation::Label {
        name: payload_label,
    } = &enable[2].operation
    else {
        bail!("Code-cave assert must be followed by the allocation label");
    };
    if payload_label != name {
        bail!("Code-cave payload label must match the allocation name");
    }
    let entry_position_index = enable.len() - 2;
    let mut payload_statements = Vec::new();
    for statement in &enable[3..entry_position_index] {
        let payload_statement = match &statement.operation {
            PlannedOperation::Data { bytes, .. } => {
                super::asm::PayloadStatement::Data(bytes.clone())
            }
            PlannedOperation::Instruction { source, .. } => {
                super::asm::validate_code_cave_payload(source).or_else(|_| {
                    if source.trim_start().to_ascii_lowercase().starts_with("cmp ") {
                        Ok(())
                    } else {
                        bail!("Unsupported executable payload instruction")
                    }
                })?;
                super::asm::PayloadStatement::Instruction(source.clone())
            }
            PlannedOperation::Label { name } => super::asm::PayloadStatement::Label(name.clone()),
            PlannedOperation::JumpSymbol { target } => {
                super::asm::PayloadStatement::Instruction(format!("jmp {target}"))
            }
            PlannedOperation::ConditionalJumpSymbol { condition, target } => {
                super::asm::PayloadStatement::Instruction(format!("{condition} {target}"))
            }
            _ => bail!("Code-cave payload contains an unsupported operation"),
        };
        payload_statements.push(payload_statement);
    }
    if payload_statements.is_empty() {
        bail!("Executable code-cave payload must not be empty");
    }
    let payload = super::asm::assemble_labeled_payload(&payload_statements, plan.bitness)?;
    if payload.len() > MAX_EXECUTABLE_CAVE_PAYLOAD_BYTES {
        bail!("Executable code-cave payload must not exceed 4091 bytes");
    }
    let Some(expression) = position_expression(&enable[entry_position_index].operation) else {
        bail!("Code-cave payload must be followed by the asserted entry ADDRESS:");
    };
    if expression != address {
        bail!("Code-cave entry position must match the asserted address");
    }
    let PlannedOperation::JumpSymbol { target } = &enable[entry_position_index + 1].operation
    else {
        bail!("Code-cave entry position must contain jmp ALLOCATION_NAME");
    };
    if target != name {
        bail!("Code-cave entry jump must target the allocation name");
    }
    let Some(disable_address) = position_expression(&disable[0].operation) else {
        bail!("Code-cave [DISABLE] must begin with the entry ADDRESS:");
    };
    let PlannedOperation::Data { bytes: restore, .. } = &disable[1].operation else {
        bail!("Code-cave disable entry must contain the asserted original bytes");
    };
    let PlannedOperation::Deallocation { name: deallocation } = &disable[2].operation else {
        bail!("Code-cave disable restore must be followed by dealloc(ALLOCATION_NAME)");
    };
    if disable_address != address || restore != bytes || deallocation != name {
        bail!("Code-cave disable section does not exactly restore entry bytes and allocation ownership");
    }
    if bytes.len() < 5 {
        bail!("Code-cave entry assert must cover at least 5 complete instruction bytes");
    }
    Ok(CodeCavePlan {
        address_expression: address.clone(),
        expected_bytes: bytes.clone(),
        payload,
        aob_locator,
        registered_symbol,
    })
}

fn position_expression(operation: &PlannedOperation) -> Option<&str> {
    match operation {
        PlannedOperation::Position { expression } => Some(expression),
        PlannedOperation::Label { name } => Some(name),
        _ => None,
    }
}

fn parse_directive(name: &str, arguments: &str, line: usize) -> Result<PlannedOperation> {
    let name_lower = name.to_ascii_lowercase();
    let args = split_arguments(arguments, line)?;
    match name_lower.as_str() {
        "alloc" | "globalalloc" => {
            require_arg_count(&args, 2, 3, line, name)?;
            validate_identifier(&args[0], line)?;
            let size = parse_unsigned(&args[1], line)?;
            if size == 0 {
                bail!("Line {line}: allocation size must be greater than zero");
            }
            Ok(PlannedOperation::Allocation {
                name: args[0].clone(),
                size,
                near: args.get(2).cloned(),
                global: name_lower == "globalalloc",
            })
        }
        "dealloc" => {
            require_arg_count(&args, 1, 1, line, name)?;
            validate_identifier(&args[0], line)?;
            Ok(PlannedOperation::Deallocation {
                name: args[0].clone(),
            })
        }
        "label" => {
            require_arg_count(&args, 1, 1, line, name)?;
            validate_identifier(&args[0], line)?;
            Ok(PlannedOperation::Label {
                name: args[0].clone(),
            })
        }
        "define" => {
            require_arg_count(&args, 2, 2, line, name)?;
            validate_identifier(&args[0], line)?;
            Ok(PlannedOperation::Define {
                name: args[0].clone(),
                value: args[1].clone(),
            })
        }
        "assert" => {
            require_arg_count(&args, 2, 2, line, name)?;
            let bytes = crate::engine::patch::parse_hex(&args[1])?;
            Ok(PlannedOperation::Assert {
                address: args[0].clone(),
                bytes,
            })
        }
        "aobscan" => {
            require_arg_count(&args, 2, 2, line, name)?;
            validate_identifier(&args[0], line)?;
            validate_aob(&args[1], line)?;
            Ok(PlannedOperation::AobScan {
                name: args[0].clone(),
                module: None,
                pattern: args[1].clone(),
            })
        }
        "aobscanmodule" => {
            require_arg_count(&args, 3, 3, line, name)?;
            validate_identifier(&args[0], line)?;
            validate_aob(&args[2], line)?;
            Ok(PlannedOperation::AobScan {
                name: args[0].clone(),
                module: Some(args[1].clone()),
                pattern: args[2].clone(),
            })
        }
        "registersymbol" | "unregistersymbol" => {
            require_arg_count(&args, 1, 1, line, name)?;
            validate_identifier(&args[0], line)?;
            Ok(PlannedOperation::Symbol {
                name: args[0].clone(),
                register: name_lower == "registersymbol",
            })
        }
        _ => bail!("Line {line}: unsupported Auto Assembler directive '{name}'"),
    }
}

fn validate_ownership(enable: &[PlannedStatement], disable: &[PlannedStatement]) -> Result<()> {
    let mut allocations = BTreeSet::new();
    let mut required_deallocations = BTreeSet::new();
    let mut deallocations = BTreeSet::new();
    let mut symbols = BTreeSet::new();
    let mut unregisters = BTreeSet::new();
    let mut jump_targets = BTreeSet::new();
    let mut labels = BTreeSet::new();
    let mut jump_references = Vec::new();
    for statement in enable {
        match &statement.operation {
            PlannedOperation::Allocation { name, global, .. } => {
                if !allocations.insert(name.to_ascii_lowercase()) {
                    bail!("Line {}: duplicate allocation '{name}'", statement.line);
                }
                jump_targets.insert(name.to_ascii_lowercase());
                if !global {
                    required_deallocations.insert(name.to_ascii_lowercase());
                }
            }
            PlannedOperation::Label { name } => {
                if !labels.insert(name.to_ascii_lowercase()) {
                    bail!(
                        "Line {}: duplicate Auto Assembler label '{name}'",
                        statement.line
                    );
                }
                jump_targets.insert(name.to_ascii_lowercase());
            }
            PlannedOperation::Define { name, .. } | PlannedOperation::AobScan { name, .. } => {
                jump_targets.insert(name.to_ascii_lowercase());
            }
            PlannedOperation::JumpSymbol { target } => {
                jump_references.push((statement.line, target));
            }
            PlannedOperation::ConditionalJumpSymbol { target, .. } => {
                jump_references.push((statement.line, target));
            }
            PlannedOperation::Symbol {
                name,
                register: true,
            } if !symbols.insert(name.to_ascii_lowercase()) => bail!(
                "Line {}: duplicate registered symbol '{name}'",
                statement.line
            ),
            PlannedOperation::Deallocation { .. }
            | PlannedOperation::Symbol {
                register: false, ..
            } => bail!(
                "Line {}: resource cleanup belongs in [DISABLE]",
                statement.line
            ),
            _ => {}
        }
    }
    for (line, target) in jump_references {
        if !jump_targets.contains(&target.to_ascii_lowercase()) {
            bail!("Line {line}: jump references unknown Auto Assembler symbol '{target}'");
        }
    }
    for statement in disable {
        match &statement.operation {
            PlannedOperation::Deallocation { name } => {
                deallocations.insert(name.to_ascii_lowercase());
            }
            PlannedOperation::Symbol {
                name,
                register: false,
            } => {
                unregisters.insert(name.to_ascii_lowercase());
            }
            PlannedOperation::Allocation { .. }
            | PlannedOperation::Symbol { register: true, .. } => bail!(
                "Line {}: resource acquisition belongs in [ENABLE]",
                statement.line
            ),
            _ => {}
        }
    }
    if let Some(allocation) = required_deallocations.difference(&deallocations).next() {
        bail!("Allocation '{allocation}' is not deallocated in [DISABLE]");
    }
    if let Some(deallocation) = deallocations.difference(&allocations).next() {
        bail!("[DISABLE] deallocates unknown allocation '{deallocation}'");
    }
    if let Some(symbol) = symbols.difference(&unregisters).next() {
        bail!("Registered symbol '{symbol}' is not unregistered in [DISABLE]");
    }
    if let Some(symbol) = unregisters.difference(&symbols).next() {
        bail!("[DISABLE] unregisters unknown symbol '{symbol}'");
    }
    Ok(())
}

fn parse_call(line: &str) -> Option<(&str, &str)> {
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    if close != line.len() - 1 || line[open + 1..close].contains(['(', ')']) {
        return None;
    }
    Some((line[..open].trim(), &line[open + 1..close]))
}

fn split_arguments(arguments: &str, line: usize) -> Result<Vec<String>> {
    let args = arguments
        .split(',')
        .map(str::trim)
        .map(str::to_string)
        .collect::<Vec<_>>();
    if args.iter().any(String::is_empty) {
        bail!("Line {line}: directive contains an empty argument");
    }
    Ok(args)
}

fn require_arg_count(
    args: &[String],
    min: usize,
    max: usize,
    line: usize,
    name: &str,
) -> Result<()> {
    if !(min..=max).contains(&args.len()) {
        bail!(
            "Line {line}: {name} expects {min}{} argument(s)",
            if min == max { "" } else { " to 3" }
        );
    }
    Ok(())
}

fn validate_identifier(value: &str, line: usize) -> Result<()> {
    let mut chars = value.chars();
    let valid_first = chars
        .next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic());
    if !valid_first || !chars.all(|c| c == '_' || c == '.' || c.is_ascii_alphanumeric()) {
        bail!("Line {line}: invalid Auto Assembler identifier '{value}'");
    }
    Ok(())
}

fn parse_unsigned(value: &str, line: usize) -> Result<u64> {
    let value = value.trim();
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse::<u64>()
    }
    .with_context(|| format!("Line {line}: invalid unsigned integer '{value}'"))?;
    Ok(parsed)
}

fn parse_data(values: &str, width: u8, line: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for value in values.split(',').map(str::trim) {
        if value.is_empty() {
            bail!("Line {line}: data declaration contains an empty value");
        }
        let parsed = parse_unsigned(value, line)?;
        let limit = if width == 8 {
            u64::MAX
        } else {
            (1u64 << (width * 8)) - 1
        };
        if parsed > limit {
            bail!("Line {line}: value '{value}' does not fit in {width} byte(s)");
        }
        bytes.extend_from_slice(&parsed.to_le_bytes()[..usize::from(width)]);
    }
    if bytes.is_empty() {
        bail!("Line {line}: data declaration requires at least one value");
    }
    Ok(bytes)
}

fn validate_aob(pattern: &str, line: usize) -> Result<()> {
    let mut count = 0usize;
    for token in pattern.split_whitespace() {
        count += 1;
        if token != "??" && (token.len() != 2 || u8::from_str_radix(token, 16).is_err()) {
            bail!("Line {line}: invalid AOB token '{token}'");
        }
    }
    if count == 0 {
        bail!("Line {line}: AOB pattern cannot be empty");
    }
    Ok(())
}

fn strip_comments(source: &str) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    let mut in_block = false;
    for source_line in source.lines() {
        let mut output = String::new();
        let chars = source_line.chars().collect::<Vec<_>>();
        let mut index = 0;
        while index < chars.len() {
            if in_block {
                if chars[index] == '{' {
                    bail!("Auto Assembler script contains a nested block comment");
                }
                if chars[index] == '}' {
                    in_block = false;
                }
                index += 1;
                continue;
            }
            if chars[index] == '{' {
                in_block = true;
                index += 1;
                continue;
            }
            if chars[index] == '/' && chars.get(index + 1) == Some(&'/') {
                break;
            }
            output.push(chars[index]);
            index += 1;
        }
        let trimmed = output.trim_start();
        lines.push(if trimmed.starts_with(';') {
            String::new()
        } else {
            output
        });
    }
    if in_block {
        bail!("Auto Assembler script contains an unterminated block comment");
    }
    Ok(lines)
}

fn instance_root() -> PathBuf {
    crate::state::root().join("scripts")
}

pub(crate) fn instance_path(id: &str) -> Result<PathBuf> {
    if id.is_empty()
        || !id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        bail!("Invalid script instance ID");
    }
    Ok(instance_root().join(format!("{id}.json")))
}

fn create_instance(instance: &ScriptInstance) -> Result<()> {
    fs::create_dir_all(instance_root())?;
    let _lock = ScriptRepositoryLock::acquire()?;
    ensure_symbols_available(instance)?;
    let path = instance_path(&instance.id)?;
    if path.exists() {
        bail!("Script instance {} already exists", instance.id);
    }
    let temporary = instance_root().join(format!(
        ".prepared-{}-{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .with_context(|| format!("Failed to create script instance {}", instance.id))?;
        write_json(file, instance)?;
        fs::rename(&temporary, &path).context("Failed to publish prepared script instance")
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

pub(crate) fn recover_instance(
    engine: &Engine,
    id: &str,
    recovery_patch_id: Option<&str>,
) -> Result<ScriptInstance> {
    let mut instance = load_instance(id)?;
    validate_instance(&instance)?;
    if !matches!(
        instance.state,
        ScriptInstanceState::Prepared | ScriptInstanceState::Unknown
    ) {
        bail!(
            "Script {id} is {} and is not an interrupted recovery candidate",
            instance.state.as_str()
        );
    }
    let target = engine
        .active_target()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    if target.identity() != instance.target {
        bail!("Script {id} belongs to a different target identity and is stale");
    }

    let patch_id = instance
        .patch_id
        .clone()
        .or_else(|| recovery_patch_id.map(str::to_owned));
    if let Some(patch_id) = patch_id {
        crate::engine::patch::restore(engine, &patch_id, false)
            .with_context(|| format!("Script {id} recovery could not restore patch {patch_id}"))?;
        instance.patch_id = Some(patch_id.clone());
        instance.state = ScriptInstanceState::FailedRolledBack;
        instance.updated_at_unix_ms = unix_millis();
        instance.last_error = Some(format!(
            "Explicit recovery restored interrupted patch {patch_id}"
        ));
        update_instance(&instance)?;
        return Ok(instance);
    }

    let address = usize::from_str_radix(instance.resolved_address.trim_start_matches("0x"), 16)
        .context("Invalid script instance resolved address")?;
    let current = crate::engine::memory::read_raw(engine, address, instance.expected_bytes.len())?;
    instance.updated_at_unix_ms = unix_millis();
    if current == instance.expected_bytes {
        instance.state = ScriptInstanceState::FailedRolledBack;
        instance.last_error = Some(
            "Explicit recovery confirmed that the interrupted enable left original bytes".into(),
        );
        update_instance(&instance)?;
        Ok(instance)
    } else {
        instance.state = ScriptInstanceState::Unknown;
        instance.last_error = Some(
            "Explicit recovery found changed entry bytes without a unique patch owner; manual review is required"
                .into(),
        );
        update_instance(&instance)?;
        bail!(
            "Script {id} entry bytes changed without a unique patch owner; journal remains unknown"
        )
    }
}

fn update_instance(instance: &ScriptInstance) -> Result<()> {
    let _lock = ScriptRepositoryLock::acquire()?;
    let path = instance_path(&instance.id)?;
    let temporary = instance_root().join(format!(
        ".script-{}-{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        write_json(file, instance)?;
        crate::platform::windows::atomic_replace(&temporary, &path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn load_instance(id: &str) -> Result<ScriptInstance> {
    let path = instance_path(id)?;
    serde_json::from_reader(
        File::open(&path).with_context(|| format!("Script instance {id} was not found"))?,
    )
    .context("Invalid script instance journal")
}

pub(crate) fn registered_symbols(target: &TargetIdentity) -> Result<BTreeMap<String, String>> {
    let _lock = ScriptRepositoryLock::acquire()?;
    let mut symbols = BTreeMap::new();
    for instance in load_all_instances()? {
        validate_instance(&instance)?;
        if &instance.target != target || instance.state != ScriptInstanceState::Enabled {
            continue;
        }
        for (name, value) in instance.registered_symbols {
            if symbols
                .keys()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&name))
            {
                bail!("Active Auto Assembler symbol '{name}' has multiple owners");
            }
            symbols.insert(name, value);
        }
    }
    Ok(symbols)
}

fn ensure_symbols_available(candidate: &ScriptInstance) -> Result<()> {
    if candidate.registered_symbols.is_empty() {
        return Ok(());
    }
    for instance in load_all_instances()? {
        validate_instance(&instance)?;
        if instance.target != candidate.target
            || matches!(
                instance.state,
                ScriptInstanceState::Disabled | ScriptInstanceState::FailedRolledBack
            )
        {
            continue;
        }
        for name in candidate.registered_symbols.keys() {
            if instance
                .registered_symbols
                .keys()
                .any(|existing| existing.eq_ignore_ascii_case(name))
            {
                bail!(
                    "Auto Assembler symbol '{name}' is owned by script {} ({})",
                    instance.id,
                    instance.state.as_str()
                );
            }
        }
    }
    Ok(())
}

fn load_all_instances() -> Result<Vec<ScriptInstance>> {
    let root = instance_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut instances = Vec::new();
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        instances.push(
            serde_json::from_reader(File::open(&path)?)
                .with_context(|| format!("Invalid script instance journal {path:?}"))?,
        );
    }
    Ok(instances)
}

/// Load and validate script journals without acquiring the mutating
/// repository lock or attempting prepared-instance recovery.
pub(crate) fn load_instances_read_only() -> Result<Vec<ScriptInstance>> {
    let instances = load_all_instances()?;
    for instance in &instances {
        validate_instance(instance)
            .with_context(|| format!("Invalid script instance journal for {}", instance.id))?;
    }
    Ok(instances)
}

fn validate_instance(instance: &ScriptInstance) -> Result<()> {
    if instance.schema_version != INSTANCE_SCHEMA_VERSION {
        bail!(
            "Unsupported script instance schema version {}",
            instance.schema_version
        );
    }
    let _ = instance_path(&instance.id)?;
    match instance.kind {
        ScriptInstanceKind::SingleWrite
            if instance.expected_bytes.is_empty()
                || instance.expected_bytes.len() != instance.replacement_bytes.len() =>
        {
            bail!("Single-write script instance byte lengths are invalid");
        }
        ScriptInstanceKind::CodeCave
            if instance.expected_bytes.len() < 5 || instance.replacement_bytes.is_empty() =>
        {
            bail!("Code-cave script instance byte lengths are invalid");
        }
        _ => {}
    }
    if instance.kind != ScriptInstanceKind::CodeCave && !instance.registered_symbols.is_empty() {
        bail!("Only code-cave script instances may own registered symbols");
    }
    let mut symbol_names = BTreeSet::new();
    for (name, value) in &instance.registered_symbols {
        validate_identifier(name, 0).context("Script instance has an invalid registered symbol")?;
        if !symbol_names.insert(name.to_ascii_lowercase()) {
            bail!("Script instance has duplicate case-insensitive registered symbols");
        }
        let parsed = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .context("Script instance symbol address is not hexadecimal")?;
        let address =
            u64::from_str_radix(parsed, 16).context("Script instance symbol address is invalid")?;
        if instance.target.pointer_width == 4 && address > u64::from(u32::MAX) {
            bail!("Script instance symbol exceeds the 32-bit target address space");
        }
    }
    if matches!(
        instance.state,
        ScriptInstanceState::Enabled | ScriptInstanceState::Disabled
    ) && instance.patch_id.is_none()
    {
        bail!("Committed script instance is missing its patch ID");
    }
    Ok(())
}

fn write_json(file: File, value: &impl Serialize) -> Result<()> {
    let mut writer = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(())
}

fn next_instance_id(pid: u32) -> String {
    format!(
        "script-{pid}-{}-{}",
        unix_millis(),
        NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

struct ScriptRepositoryLock(HANDLE);

impl ScriptRepositoryLock {
    fn acquire() -> Result<Self> {
        let root = instance_root();
        fs::create_dir_all(&root)?;
        let path = root.join("repository.lock");
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let mut attempts = 0;
        let handle = loop {
            let result = unsafe {
                // SAFETY: path is NUL-terminated; share mode zero provides the
                // cross-process exclusive lock owned by the returned guard.
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_MODE(0),
                    None,
                    OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            };
            match result {
                Ok(handle) => break handle,
                Err(error)
                    if error.code() == ERROR_SHARING_VIOLATION.to_hresult() && attempts < 200 =>
                {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => {
                    return Err(error)
                        .context("Another script repository operation is already running")
                }
            }
        };
        let guard = Self(handle);
        for entry in fs::read_dir(&root)? {
            let path = entry?.path();
            let temporary = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with('.') && name.ends_with(".tmp"));
            if temporary {
                fs::remove_file(&path).with_context(|| {
                    format!("Failed to remove orphan script temporary {path:?}")
                })?;
            }
        }
        Ok(guard)
    }
}

impl Drop for ScriptRepositoryLock {
    fn drop(&mut self) {
        unsafe {
            // SAFETY: the handle is uniquely owned and closed exactly once.
            let _ = CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_supported_enable_disable_script() {
        let plan = check_source(
            "[ENABLE]\nalloc(newmem,256)\nlabel(return)\nregistersymbol(newmem)\nnewmem:\nnop\ndd 1,0x2\n[DISABLE]\nunregistersymbol(newmem)\ndealloc(newmem)",
            "memory".into(),
            64,
        )
        .unwrap();
        assert_eq!(plan.enable.statement_count, 6);
        assert_eq!(plan.disable.statement_count, 2);
        assert!(single_write_plan(&plan).is_err());

        let executable = check_source(
            "[ENABLE]\nassert(0x1000,01 02 03 04)\n0x1000:\ndd 9\n[DISABLE]\n0x1000:\ndb 1,2,3,4",
            "memory".into(),
            64,
        )
        .unwrap();
        let write = single_write_plan(&executable).unwrap();
        assert_eq!(write.address_expression, "0x1000");
        assert_eq!(write.expected_bytes, [1, 2, 3, 4]);
        assert_eq!(write.replacement_bytes, [9, 0, 0, 0]);

        let code_cave = check_source(
            "[ENABLE]\nalloc(newmem,4096,0x2000)\nassert(0x2000,83 29 01 90 90)\nnewmem:\nadd dword ptr [rcx],1\nadd dword ptr [rcx],1\n0x2000:\njmp newmem\n[DISABLE]\n0x2000:\ndb 0x83,0x29,0x01,0x90,0x90\ndealloc(newmem)",
            "memory".into(),
            64,
        )
        .unwrap();
        let ExecutablePlan::CodeCave(cave) = executable_plan(&code_cave).unwrap() else {
            panic!("canonical allocation script was not planned as a code cave");
        };
        assert_eq!(cave.address_expression, "0x2000");
        assert_eq!(cave.expected_bytes, [0x83, 0x29, 0x01, 0x90, 0x90]);
        assert_eq!(cave.payload, [0x83, 0x01, 0x01, 0x83, 0x01, 0x01]);
        assert!(cave.aob_locator.is_none());
        assert!(cave.registered_symbol.is_none());

        let aob_cave = check_source(
            "[ENABLE]\naobscanmodule(INJECT,game.exe,83 29 01 90 90)\nalloc(newmem,4096,INJECT)\nassert(INJECT,83 29 01 90 90)\nnewmem:\ndb 0x83,0x01,0x02\nINJECT:\njmp newmem\nregistersymbol(INJECT)\n[DISABLE]\nunregistersymbol(INJECT)\nINJECT:\ndb 0x83,0x29,0x01,0x90,0x90\ndealloc(newmem)",
            "memory".into(),
            64,
        )
        .unwrap();
        let ExecutablePlan::CodeCave(aob_cave) = executable_plan(&aob_cave).unwrap() else {
            panic!("module AOB script was not planned as a code cave");
        };
        assert_eq!(aob_cave.address_expression, "INJECT");
        assert_eq!(aob_cave.registered_symbol.as_deref(), Some("INJECT"));
        assert_eq!(
            aob_cave.aob_locator,
            Some(AobLocator {
                name: "INJECT".into(),
                module: "game.exe".into(),
                pattern: "83 29 01 90 90".into(),
            })
        );

        for invalid in [
            "[ENABLE]\nalloc(newmem,256,0x2000)\nassert(0x2000,83 29 01 90 90)\nnewmem:\ndb 0x83,0x01,0x02\n0x2000:\njmp newmem\n[DISABLE]\n0x2000:\ndb 0x83,0x29,0x01,0x90,0x90\ndealloc(newmem)",
            "[ENABLE]\nalloc(newmem,4096,0x2000)\nassert(0x2000,83 29 01 90 90)\nnewmem:\ndb 0x83,0x01,0x02\n0x2000:\njmp other\n[DISABLE]\n0x2000:\ndb 0x83,0x29,0x01,0x90,0x90\ndealloc(newmem)",
            "[ENABLE]\nalloc(newmem,4096,0x2000)\nassert(0x2000,83 29 01 90 90)\nnewmem:\ndb 0x83,0x01,0x02\n0x2000:\njmp newmem\n[DISABLE]\n0x2000:\ndb 0x90,0x90,0x90,0x90,0x90\ndealloc(newmem)",
            "[ENABLE]\nalloc(newmem,4096,0x2000)\nassert(0x2000,83 29 01 90 90)\nnewmem:\nret\n0x2000:\njmp newmem\n[DISABLE]\n0x2000:\ndb 0x83,0x29,0x01,0x90,0x90\ndealloc(newmem)",
        ] {
            if let Ok(plan) = check_source(invalid, "memory".into(), 64) {
                assert!(executable_plan(&plan).is_err());
            }
        }

        let oversized_statement_payload = format!(
            "[ENABLE]\nalloc(newmem,4096,0x2000)\nassert(0x2000,83 29 01 90 90)\nnewmem:\n{}0x2000:\njmp newmem\n[DISABLE]\n0x2000:\ndb 0x83,0x29,0x01,0x90,0x90\ndealloc(newmem)",
            "add dword ptr [rcx],1\n".repeat(65)
        );
        let plan = check_source(&oversized_statement_payload, "memory".into(), 64).unwrap();
        assert!(executable_plan(&plan).is_err());
    }

    #[test]
    fn conditional_local_label_payload_is_layout_encoded_for_execution() {
        let source = "[ENABLE]\nalloc(newmem,4096,0x2000)\nassert(0x2000,83 29 01 90 90)\nnewmem:\ncmp dword ptr [rcx+4],1\njne originalcode\nadd dword ptr [rcx],2\noriginalcode:\ndb 0x83,0x29,0x01,0x90,0x90\n0x2000:\njmp newmem\n[DISABLE]\n0x2000:\ndb 0x83,0x29,0x01,0x90,0x90\ndealloc(newmem)";
        let plan = check_source(source, "shared-code.aa".into(), 64).unwrap();
        assert!(plan.enable.statements.iter().any(|statement| matches!(
            statement.operation,
            PlannedOperation::ConditionalJumpSymbol { .. }
        )));
        let executable = executable_plan(&plan).unwrap();
        let ExecutablePlan::CodeCave(cave) = executable else {
            panic!("expected code-cave plan");
        };
        assert!(cave
            .payload
            .windows(3)
            .any(|bytes| bytes == [0x83, 0x79, 0x04]));
        assert!(cave.payload.contains(&0x75));
    }

    #[test]
    fn shared_code_template_is_an_executable_bounded_plan() {
        let template = crate::engine::shared_code::generate(
            "0x2000".into(),
            "83 29 01 90 90",
            4,
            1,
            "rcx".into(),
        )
        .unwrap();
        let plan = check_source(&template.script, "shared-code.aa".into(), 64).unwrap();
        let ExecutablePlan::CodeCave(cave) = executable_plan(&plan).unwrap() else {
            panic!("expected shared-code code-cave plan");
        };
        assert!(cave
            .payload
            .windows(3)
            .any(|bytes| bytes == [0x83, 0x79, 0x04]));
        assert!(cave.payload.contains(&0x75));
        assert!(cave.payload.contains(&0xEB));
    }

    #[test]
    fn scalar_sse_payload_is_accepted_by_executable_gate() {
        let source = "[ENABLE]\nalloc(newmem,4096,0x2000)\nassert(0x2000,F3 0F 11 41 04)\nnewmem:\nmovss xmm0,dword ptr [rcx+4]\nmovss dword ptr [rcx+4],xmm0\n0x2000:\njmp newmem\n[DISABLE]\n0x2000:\ndb 0xF3,0x0F,0x11,0x41,0x04\ndealloc(newmem)";
        let plan = check_source(source, "sse.aa".into(), 64).unwrap();
        assert!(matches!(
            executable_plan(&plan),
            Ok(ExecutablePlan::CodeCave(_))
        ));
    }

    #[test]
    fn rejects_missing_sections_and_partial_unknown_syntax() {
        assert!(check_source("nop", "memory".into(), 64).is_err());
        assert!(check_source(
            "[ENABLE]\nnop\ninclude(evil)\n[DISABLE]\nnop",
            "memory".into(),
            64
        )
        .is_err());
    }

    #[test]
    fn rejects_unbalanced_ownership_and_lua() {
        assert!(check_source(
            "[ENABLE]\nalloc(leak,64)\n[DISABLE]\nnop",
            "memory".into(),
            64
        )
        .is_err());
        assert!(check_source(
            "[ENABLE]\nnop\n[DISABLE]\ndealloc(unknown)",
            "memory".into(),
            64
        )
        .is_err());
        assert!(check_source("[ENABLE]\n{$lua}\n[DISABLE]\nnop", "memory".into(), 64).is_err());
    }

    #[test]
    fn rejects_malformed_comments_data_and_aob() {
        assert!(strip_comments("{ never closed").is_err());
        assert!(strip_comments("{ nested { comment } }").is_err());
        assert!(check_source("[ENABLE]\n\0\n[DISABLE]\nnop", "m".into(), 64).is_err());
        assert!(check_source(&" ".repeat(MAX_SCRIPT_BYTES as usize + 1), "m".into(), 64).is_err());
        assert!(check_source("[ENABLE]\ndb 256\n[DISABLE]\nnop", "m".into(), 64).is_err());
        assert!(check_source("[ENABLE]\naobscan(x,GG)\n[DISABLE]\nnop", "m".into(), 64).is_err());
    }
}
