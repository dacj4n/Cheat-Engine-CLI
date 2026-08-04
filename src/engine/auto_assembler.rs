//! Strict, read-only Auto Assembler planning.
//!
//! This module deliberately has no target/backend dependency. A successful
//! check produces a complete serializable plan; it never applies the plan.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::address::AddressExpression;
use crate::engine::backend::TargetIdentity;
use crate::engine::context::Engine;

const SCRIPT_SCHEMA_VERSION: u32 = 1;
const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
const MAX_STATEMENTS: usize = 10_000;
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
    pub target: TargetIdentity,
    pub address_expression: String,
    pub resolved_address: String,
    pub expected_bytes: Vec<u8>,
    pub replacement_bytes: Vec<u8>,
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
    let write = single_write_plan(&plan)?;
    let expression = AddressExpression::from_str(&write.address_expression)
        .context("Invalid Auto Assembler write address")?;
    let resolved = expression.resolve_for_session(&session)?;
    let now = unix_millis();
    let mut instance = ScriptInstance {
        schema_version: INSTANCE_SCHEMA_VERSION,
        id: next_instance_id(target.info().pid),
        source: canonical.display().to_string(),
        target: target.identity(),
        address_expression: write.address_expression.clone(),
        resolved_address: format!("0x{resolved:X}"),
        expected_bytes: write.expected_bytes.clone(),
        replacement_bytes: write.replacement_bytes.clone(),
        patch_id: None,
        state: ScriptInstanceState::Prepared,
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        last_error: None,
    };
    create_instance(&instance)?;

    let patch = crate::engine::patch::apply_asserted(
        engine,
        crate::engine::patch::PatchRequest {
            address_expression: write.address_expression,
            expected_address: Some(resolved),
            bytes: write.replacement_bytes,
        },
        write.expected_bytes,
    );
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

pub fn list_instances(engine: &Engine) -> Result<Vec<ScriptInstance>> {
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
        let mut instance: ScriptInstance = serde_json::from_reader(File::open(&path)?)
            .with_context(|| format!("Invalid script instance journal {path:?}"))?;
        validate_instance(&instance)?;
        recover_prepared_instance(engine, &mut instance)?;
        instances.push(instance);
    }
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
    for statement in enable {
        match &statement.operation {
            PlannedOperation::Allocation { name, global, .. } => {
                if !allocations.insert(name.to_ascii_lowercase()) {
                    bail!("Line {}: duplicate allocation '{name}'", statement.line);
                }
                if !global {
                    required_deallocations.insert(name.to_ascii_lowercase());
                }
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

fn instance_path(id: &str) -> Result<PathBuf> {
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
    let path = instance_path(&instance.id)?;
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

fn recover_prepared_instance(engine: &Engine, instance: &mut ScriptInstance) -> Result<()> {
    if instance.state != ScriptInstanceState::Prepared {
        return Ok(());
    }
    let Some(target) = engine.active_target()? else {
        return Ok(());
    };
    if target.identity() != instance.target {
        return Ok(());
    }
    let address = usize::from_str_radix(instance.resolved_address.trim_start_matches("0x"), 16)
        .context("Invalid script instance resolved address")?;
    let current = crate::engine::memory::read_raw(engine, address, instance.expected_bytes.len())?;
    instance.updated_at_unix_ms = unix_millis();
    if current == instance.expected_bytes {
        instance.state = ScriptInstanceState::FailedRolledBack;
        instance.last_error = Some(
            "Interrupted enable left the asserted original bytes; no disable is required".into(),
        );
    } else if current == instance.replacement_bytes {
        instance.state = ScriptInstanceState::Unknown;
        instance.last_error = Some(
            "Interrupted enable left replacement bytes; inspect the patch journal before recovery"
                .into(),
        );
    } else {
        instance.state = ScriptInstanceState::Unknown;
        instance.last_error =
            Some("Interrupted enable conflicts with both asserted and replacement bytes".into());
    }
    update_instance(instance)
}

fn update_instance(instance: &ScriptInstance) -> Result<()> {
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

fn validate_instance(instance: &ScriptInstance) -> Result<()> {
    if instance.schema_version != INSTANCE_SCHEMA_VERSION {
        bail!(
            "Unsupported script instance schema version {}",
            instance.schema_version
        );
    }
    let _ = instance_path(&instance.id)?;
    if instance.expected_bytes.is_empty()
        || instance.expected_bytes.len() != instance.replacement_bytes.len()
    {
        bail!("Script instance byte lengths are invalid");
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
