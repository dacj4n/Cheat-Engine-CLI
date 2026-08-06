//! Read-only Shared Code injection drafts.
//!
//! The generated script uses the bounded transactional AA subset. It skips the
//! original writer for the selected discriminator value and executes the raw
//! original bytes for all other objects.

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
        "[ENABLE]\nalloc(newmem,4096,{address})\nassert({address},{expected})\nnewmem:\ncmp dword ptr [{register}+0x{field_offset:X}],{match_value}\njne originalcode\njmp skip_original\noriginalcode:\ndb {restore}\nskip_original:\nnop\n{address}:\njmp newmem\n[DISABLE]\n{address}:\ndb {restore}\ndealloc(newmem)\n",
        expected = expected.trim(),
    );
    Ok(SharedCodeTemplate {
        schema_version: SHARED_CODE_TEMPLATE_SCHEMA_VERSION,
        executable: true,
        address,
        expected_bytes,
        field_offset,
        match_value,
        base_register: register,
        script,
        warnings: vec![
            "The original bytes are emitted as-is; use instruction-boundary bytes and avoid RIP-relative or relative-control-flow instructions".into(),
            "The selected discriminator skips the original writer; non-matching objects execute the original bytes".into(),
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
    fn template_is_executable_and_restorable() {
        let template = generate("0x401000".into(), "83 29 01 90 90", 4, 1, "rcx".into()).unwrap();
        assert!(template.executable);
        assert!(template.script.contains("assert(0x401000,83 29 01 90 90)"));
        assert!(template.script.contains("jne originalcode"));
        assert!(template.script.contains("db 0x83,0x29,0x01,0x90,0x90"));
        assert_eq!(template.warnings.len(), 2);
        let plan = crate::engine::auto_assembler::check_source(
            &template.script,
            "shared-code.aa".into(),
            64,
        )
        .unwrap();
        assert!(plan.enable.statement_count > 0);
    }
}
