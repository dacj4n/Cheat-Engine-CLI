//! x86/x64 disassembly data produced by iced-x86.

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::engine::memory;
use crate::engine::process;
use crate::engine::Engine;

#[derive(Debug, Clone, Serialize)]
pub struct InstructionView {
    pub address: String,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub length: usize,
}

/// Disassemble at most `count` instructions starting at `address`.
pub fn disassemble(engine: &Engine, address: usize, count: usize) -> Result<Vec<InstructionView>> {
    if count == 0 {
        bail!("Instruction count must be greater than zero");
    }
    let target = process::get_target_process(engine)
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let read_size = count
        .checked_mul(15)
        .context("Disassembly read size overflow")?;
    let buffer = memory::read_raw(engine, address, read_size)?;

    use iced_x86::Formatter;
    let bitness = if target.info().is_64bit { 64 } else { 32 };
    let mut decoder = iced_x86::Decoder::with_ip(
        bitness,
        &buffer,
        address as u64,
        iced_x86::DecoderOptions::NONE,
    );
    let mut formatter = iced_x86::IntelFormatter::new();
    let mut result = Vec::with_capacity(count.min(buffer.len()));

    while result.len() < count && decoder.can_decode() {
        let instruction = decoder.decode();
        let offset = usize::try_from(instruction.ip() - address as u64)
            .context("Decoded instruction address exceeds host range")?;
        let end = offset
            .checked_add(instruction.len())
            .context("Decoded instruction range overflow")?;
        let bytes = buffer
            .get(offset..end)
            .context("Decoder returned an instruction outside the read buffer")?
            .to_vec();

        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        let (mnemonic, operands) = text.split_once(char::is_whitespace).map_or_else(
            || (text.as_str(), ""),
            |(mnemonic, operands)| (mnemonic, operands.trim()),
        );
        result.push(InstructionView {
            address: format!("0x{:X}", instruction.ip()),
            bytes,
            mnemonic: mnemonic.to_string(),
            operands: operands.to_string(),
            length: instruction.len(),
        });

        if instruction.is_invalid() {
            break;
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_disasm_needs_attach() {
        assert!(disassemble(&Engine::new(), 0x401000, 10).is_err());
    }

    #[test]
    fn test_disasm_rejects_zero_count_before_reading() {
        assert!(disassemble(&Engine::new(), 0x401000, 0).is_err());
    }
}
