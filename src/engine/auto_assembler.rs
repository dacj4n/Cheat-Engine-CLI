//! Strict, read-only Auto Assembler planning.
//!
//! This module deliberately has no target/backend dependency. A successful
//! check produces a complete serializable plan; it never applies the plan.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Serialize;

const SCRIPT_SCHEMA_VERSION: u32 = 1;
const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
const MAX_STATEMENTS: usize = 10_000;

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
        validate_identifier(label.trim(), line_number)?;
        return Ok(PlannedOperation::Label {
            name: label.trim().to_string(),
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
