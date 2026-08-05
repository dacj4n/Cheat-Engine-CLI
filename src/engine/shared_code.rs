//! Read-only Shared Code injection drafts.
//!
//! The generated script is deliberately marked non-executable: conditional
//! branches and labels are not yet part of the transactional AA executor.

use anyhow::{bail, Context, Result};
use serde::Serialize;

pub const SHARED_CODE_TEMPLATE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SharedCodeTemplate {
    pub schema_version: u32,
    pub executable: bool,
    pub address: String,
    pub expected_bytes: Vec<u8>,
    pub field_offset: u32,
    pub match_value: u32,
    pub base_register: String,
    pub script: String,
    pub warnings: Vec<String>,
}

pub fn generate(
    address: String,
    expected: &str,
    field_offset: u32,
    match_value: u32,
    base_register: String,
) -> Result<SharedCodeTemplate> {
    let expected_bytes = parse_bytes(expected)?;
    if expected_bytes.len() < 5 {
        bail!("Shared Code template requires at least 5 complete entry bytes");
    }
    let register = base_register.to_ascii_lowercase();
    if !matches!(
        register.as_str(),
        "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "r8"
            | "r9"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
    ) {
        bail!("Shared Code template base register is not supported");
    }
    let restore = expected_bytes
        .iter()
        .map(|byte| format!("0x{byte:02X}"))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "[ENABLE]\nassert({address},{expected})\nalloc(newmem,4096,{address})\nnewmem:\n// TODO: encode cmp dword ptr [{register}+0x{field_offset:X}],0x{match_value:X}\n// TODO: branch to originalcode for non-matching objects\n// TODO: emit selected-object replacement and preserve original instructions\noriginalcode:\ndb {restore}\nreturn:\n{address}:\njmp newmem\n[DISABLE]\n{address}:\ndb {restore}\ndealloc(newmem)\n",
        expected = expected.trim(),
    );
    Ok(SharedCodeTemplate {
        schema_version: SHARED_CODE_TEMPLATE_SCHEMA_VERSION,
        executable: false,
        address,
        expected_bytes,
        field_offset,
        match_value,
        base_register: register,
        script,
        warnings: vec![
            "Draft only: conditional labels/branches are not executable in the current AA transaction gate".into(),
            "Run script check after editing the TODO payload; script enable will reject this draft until the multi-instruction gate is implemented".into(),
        ],
    })
}

fn parse_bytes(value: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for token in value.split(|character: char| character.is_ascii_whitespace() || character == ',')
    {
        if token.is_empty() {
            continue;
        }
        let token = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        if token.len() != 2 {
            bail!("Expected two-digit hexadecimal entry bytes");
        }
        bytes.push(u8::from_str_radix(token, 16).context("Invalid hexadecimal entry byte")?);
    }
    if bytes.is_empty() {
        bail!("Shared Code template requires entry bytes");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draft_is_explicitly_non_executable_and_restorable() {
        let template = generate("0x401000".into(), "83 29 01 90 90", 4, 1, "rcx".into()).unwrap();
        assert!(!template.executable);
        assert!(template.script.contains("assert(0x401000,83 29 01 90 90)"));
        assert!(template.script.contains("db 0x83,0x29,0x01,0x90,0x90"));
        assert_eq!(template.warnings.len(), 2);
    }
}
