//! x86/x64 assembler + code injection.
//!
//! Uses hand-coded instruction encoding for common CE operations.
//! Full assembler via iced-x86 CodeAssembler for complex instructions (iced feature).

use anyhow::{Context, Result, bail};

use crate::engine::process;

/// Assemble one instruction to machine code bytes
fn assemble_one(instruction: &str, is_64bit: bool) -> Result<Vec<u8>> {
    let inst_lower = instruction.trim().to_lowercase();

    if inst_lower == "nop" { return Ok(vec![0x90]); }
    if inst_lower == "ret" { return Ok(vec![0xC3]); }
    if inst_lower == "int3" { return Ok(vec![0xCC]); }
    if inst_lower == "pushad" { return Ok(vec![0x60]); }
    if inst_lower == "popad" { return Ok(vec![0x61]); }

    if inst_lower.starts_with("push ") {
        let reg = &inst_lower[5..].trim();
        return Ok(vec![encode_push_reg(reg, is_64bit)?]);
    }
    if inst_lower.starts_with("pop ") {
        let reg = &inst_lower[4..].trim();
        return Ok(vec![encode_pop_reg(reg, is_64bit)?]);
    }
    if inst_lower.starts_with("inc ") {
        let reg = &inst_lower[4..].trim();
        return encode_inc_reg(reg, is_64bit);
    }
    if inst_lower.starts_with("dec ") {
        let reg = &inst_lower[4..].trim();
        return encode_dec_reg(reg, is_64bit);
    }
    if inst_lower.starts_with("mov ") {
        return encode_mov(&inst_lower[4..], is_64bit);
    }
    if inst_lower.starts_with("add ") {
        return encode_arith(&inst_lower[4..], is_64bit, true);
    }
    if inst_lower.starts_with("sub ") {
        return encode_arith(&inst_lower[4..], is_64bit, false);
    }
    if inst_lower.starts_with("xor ") {
        return encode_xor(&inst_lower[4..], is_64bit);
    }
    if inst_lower.starts_with("jmp ") {
        return encode_jmp_rel(&inst_lower[4..], is_64bit);
    }
    if inst_lower.starts_with("je ") || inst_lower.starts_with("jz ") {
        return encode_jcc_rel(&inst_lower[inst_lower.find(' ').unwrap_or(2)+1..], 0x74, is_64bit);
    }
    if inst_lower.starts_with("jne ") || inst_lower.starts_with("jnz ") {
        return encode_jcc_rel(&inst_lower[inst_lower.find(' ').unwrap_or(3)+1..], 0x75, is_64bit);
    }

    bail!("Unsupported: {}", instruction);
}

// ─── Public API ────────────────────────────────────────────────────────────────

/// Assemble and write code to target process at the given address
pub fn write_code(address: usize, instructions: &[String]) -> Result<()> {
    let is_64bit = process::get_attached().map(|a| a.is_64bit).unwrap_or(true);

    let mut all_bytes = Vec::new();
    for inst in instructions {
        let bytes = assemble_one(inst, is_64bit)?;
        let hex = bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
        println!("  {} → {}", inst, hex);
        all_bytes.extend(bytes);
    }

    if all_bytes.is_empty() { bail!("No instructions assembled"); }

    let h = process::get_handle().context("No process attached")?;
    let mut written: usize = 0;
    unsafe {
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        WriteProcessMemory(h, address as *const _, all_bytes.as_ptr() as *const _, all_bytes.len(), Some(&mut written))
            .context("WriteProcessMemory failed")?;
    }
    println!("Wrote {} bytes to 0x{:X}", written, address);
    Ok(())
}

pub fn nop_code(address: usize, count: usize) -> Result<()> {
    let h = process::get_handle().context("No process attached")?;
    let nops = vec![0x90u8; count];
    let mut written: usize = 0;
    unsafe {
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        WriteProcessMemory(h, address as *const _, nops.as_ptr() as *const _, nops.len(), Some(&mut written))
            .context("WriteProcessMemory failed")?;
    }
    println!("NOP'd {} bytes at 0x{:X}", written, address);
    Ok(())
}

pub fn write_jmp(from: usize, to: usize) -> Result<()> {
    let h = process::get_handle().context("No process attached")?;
    let rel = to.wrapping_sub(from).wrapping_sub(5);
    let mut bytes = vec![0xE9u8];
    bytes.extend_from_slice(&(rel as i32).to_le_bytes());
    let mut written: usize = 0;
    unsafe {
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        WriteProcessMemory(h, from as *const _, bytes.as_ptr() as *const _, 5, Some(&mut written))
            .context("WriteProcessMemory failed")?;
    }
    println!("JMP 0x{:X} → 0x{:X}", from, to);
    Ok(())
}

pub fn write_call(from: usize, to: usize) -> Result<()> {
    let h = process::get_handle().context("No process attached")?;
    let rel = to.wrapping_sub(from).wrapping_sub(5);
    let mut bytes = vec![0xE8u8];
    bytes.extend_from_slice(&(rel as i32).to_le_bytes());
    let mut written: usize = 0;
    unsafe {
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        WriteProcessMemory(h, from as *const _, bytes.as_ptr() as *const _, 5, Some(&mut written))
            .context("WriteProcessMemory failed")?;
    }
    println!("CALL 0x{:X} → 0x{:X}", from, to);
    Ok(())
}

/// Public assemble one (used by autoasm executor)
pub fn assemble_one_public(instruction: &str, is_64bit: bool) -> Result<Vec<u8>> {
    assemble_one(instruction, is_64bit)
}

/// Display assembled instructions
pub fn assemble_instructions(instructions: &[String]) -> Result<()> {
    let is_64bit = process::get_attached().map(|a| a.is_64bit).unwrap_or(true);
    for inst in instructions {
        match assemble_one(inst, is_64bit) {
            Ok(bytes) => {
                let hex = bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
                println!("  {} → {}", inst, hex);
            }
            Err(e) => println!("  {} → ERROR: {}", inst, e),
        }
    }
    Ok(())
}

// ─── Instruction Encoders ──────────────────────────────────────────────────────

fn encode_reg_index(name: &str) -> Result<u8> {
    match name.to_lowercase().as_str() {
        "rax" | "eax" | "ax" | "al" => Ok(0), "rcx" | "ecx" | "cx" | "cl" => Ok(1),
        "rdx" | "edx" | "dx" | "dl" => Ok(2), "rbx" | "ebx" | "bx" | "bl" => Ok(3),
        "rsp" | "esp" | "sp" | "ah" => Ok(4), "rbp" | "ebp" | "bp" | "ch" => Ok(5),
        "rsi" | "esi" | "si" | "dh" => Ok(6), "rdi" | "edi" | "di" | "bh" => Ok(7),
        "r8" | "r8d" | "r8w" | "r8b" => Ok(0), "r9" | "r9d" | "r9w" | "r9b" => Ok(1),
        "r10" | "r10d" | "r10w" | "r10b" => Ok(2), "r11" | "r11d" | "r11w" | "r11b" => Ok(3),
        "r12" | "r12d" | "r12w" | "r12b" => Ok(4), "r13" | "r13d" | "r13w" | "r13b" => Ok(5),
        "r14" | "r14d" | "r14w" | "r14b" => Ok(6), "r15" | "r15d" | "r15w" | "r15b" => Ok(7),
        _ => bail!("Unknown register: {}", name),
    }
}

fn is_ext_reg(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.starts_with('r') && lower.len() >= 3 && lower.as_bytes()[1].is_ascii_digit()
}

fn encode_push_reg(name: &str, is_64bit: bool) -> Result<u8> {
    let idx = encode_reg_index(name)?;
    if is_64bit && is_ext_reg(name) { Ok(0x41) } // REX.B prefix, actual opcode 0x50+idx
    else if is_64bit { Ok(0x50 + idx) }
    else { Ok(0x50 + idx) } // x86 push
}

fn encode_pop_reg(name: &str, is_64bit: bool) -> Result<u8> {
    let idx = encode_reg_index(name)?;
    if is_64bit && is_ext_reg(name) { Ok(0x41) } // REX.B prefix needed before 0x58+idx
    else { Ok(0x58 + idx) }
}

fn encode_inc_reg(name: &str, _is_64bit: bool) -> Result<Vec<u8>> {
    let idx = encode_reg_index(name)?;
    Ok(vec![0xFF, 0xC0 + idx])
}

fn encode_dec_reg(name: &str, _is_64bit: bool) -> Result<Vec<u8>> {
    let idx = encode_reg_index(name)?;
    Ok(vec![0xFF, 0xC8 + idx])
}

fn encode_mov(args: &str, is_64bit: bool) -> Result<Vec<u8>> {
    let parts: Vec<&str> = args.split(',').map(|s| s.trim()).collect();
    if parts.len() != 2 { bail!("Expected: mov dst, src"); }

    let dst = parts[0];
    let src = parts[1];

    // mov reg, imm32 → B8+reg <imm32>
    if let Ok(imm) = parse_imm(src) {
        let dst_idx = encode_reg_index(dst)?;
        let mut bytes = Vec::with_capacity(5);
        if is_64bit && is_ext_reg(dst) { bytes.push(0x41); } // REX.B for r8-r15
        bytes.push(0xB8 + dst_idx);
        bytes.extend_from_slice(&imm.to_le_bytes());
        return Ok(bytes);
    }

    // mov reg, reg → 89 /r
    if let (Ok(d), Ok(s)) = (encode_reg_index(dst), encode_reg_index(src)) {
        let mut bytes = Vec::with_capacity(3);
        if is_64bit {
            let rex = 0x48u8 | if is_ext_reg(dst) { 1 } else { 0 } | if is_ext_reg(src) { 4 } else { 0 };
            if rex != 0x48 { bytes.push(rex); } else { bytes.push(0x48); }
        }
        bytes.push(0x89);
        bytes.push(0xC0 + (s << 3) + d);
        return Ok(bytes);
    }

    bail!("Unsupported mov: {}", args);
}

fn encode_arith(args: &str, is_64bit: bool, is_add: bool) -> Result<Vec<u8>> {
    let parts: Vec<&str> = args.split(',').map(|s| s.trim()).collect();
    if parts.len() != 2 { bail!("Expected: add/sub dst, src"); }

    let dst = parts[0];
    let src = parts[1];

    // add/sub reg, imm8 → 83 /0 ib  (if imm fits in 8 bits)
    // add/sub reg, imm32 → 81 /0 id
    if let Ok(imm) = parse_imm(src) {
        let d = encode_reg_index(dst)?;
        if imm >= -128 && imm <= 127 {
            let mut bytes = Vec::with_capacity(4);
            if is_64bit && is_ext_reg(dst) { bytes.push(0x41); }
            bytes.push(0x83);
            bytes.push(0xC0 + (if is_add { 0 } else { 5 << 3 }) + d);
            bytes.push(imm as u8);
            Ok(bytes)
        } else {
            let mut bytes = Vec::with_capacity(7);
            if is_64bit && is_ext_reg(dst) { bytes.push(0x41); }
            bytes.push(0x81);
            bytes.push(0xC0 + (if is_add { 0 } else { 5 << 3 }) + d);
            bytes.extend_from_slice(&imm.to_le_bytes());
            Ok(bytes)
        }
    } else if let (Ok(d), Ok(s)) = (encode_reg_index(dst), encode_reg_index(src)) {
        // add/sub reg, reg → 01 /r or 29 /r
        let mut bytes = Vec::with_capacity(3);
        if is_64bit {
            let rex = 0x48u8 | if is_ext_reg(dst) { 1 } else { 0 } | if is_ext_reg(src) { 4 } else { 0 };
            if rex != 0x48 { bytes.push(rex); }
        }
        bytes.push(if is_add { 0x01 } else { 0x29 });
        bytes.push(0xC0 + (s << 3) + d);
        Ok(bytes)
    } else {
        bail!("Unsupported {}", if is_add { "add" } else { "sub" });
    }
}

fn encode_xor(args: &str, is_64bit: bool) -> Result<Vec<u8>> {
    let parts: Vec<&str> = args.split(',').map(|s| s.trim()).collect();
    if parts.len() != 2 { bail!("Expected: xor dst, src"); }
    let d = encode_reg_index(parts[0])?;
    let s = encode_reg_index(parts[1])?;
    let mut bytes = Vec::with_capacity(3);
    if is_64bit {
        let rex = 0x48u8 | if is_ext_reg(parts[0]) { 1 } else { 0 } | if is_ext_reg(parts[1]) { 4 } else { 0 };
        if rex != 0x48 { bytes.push(rex); }
    }
    bytes.push(0x31);
    bytes.push(0xC0 + (s << 3) + d);
    Ok(bytes)
}

fn encode_jmp_rel(args: &str, _is_64bit: bool) -> Result<Vec<u8>> {
    let _addr = parse_imm(args)? as u32 as usize;
    // jmp rel32: E9 <rel32>
    // We can't calculate relative offset here — caller should use write_jmp()
    // For now, encode as E9 00000000 placeholder
    Ok(vec![0xE9, 0x00, 0x00, 0x00, 0x00])
}

fn encode_jcc_rel(args: &str, opcode: u8, _is_64bit: bool) -> Result<Vec<u8>> {
    let _addr = parse_imm(args)?;
    let mut bytes = Vec::with_capacity(6);
    bytes.push(0x0F);
    bytes.push(opcode + 0x10); // Jcc near uses 0F 8x
    bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder rel32
    Ok(bytes)
}

fn parse_imm(s: &str) -> Result<i32> {
    let s = s.trim().trim_start_matches("0x");
    if let Ok(v) = i32::from_str_radix(s, 16) { return Ok(v); }
    s.parse::<i32>().context("Invalid immediate")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_assemble_nop() { assert_eq!(assemble_one("nop", true).unwrap(), vec![0x90]); }
    #[test]
    fn test_assemble_ret() { assert_eq!(assemble_one("ret", true).unwrap(), vec![0xC3]); }
    #[test]
    fn test_assemble_int3() { assert_eq!(assemble_one("int3", true).unwrap(), vec![0xCC]); }
    #[test]
    fn test_assemble_mov_imm() { let b = assemble_one("mov eax, 42", false).unwrap(); assert_eq!(b.len(), 5); assert_eq!(b[0], 0xB8); }
    #[test]
    fn test_assemble_inc() { let b = assemble_one("inc eax", false).unwrap(); assert!(b.len() == 2); }
    #[test]
    fn test_assemble_add_imm8() { let b = assemble_one("add eax, 5", false).unwrap(); assert_eq!(b[0], 0x83); }
    #[test]
    fn test_assemble_sub_imm32() { let b = assemble_one("sub eax, 1000", false).unwrap(); assert_eq!(b[0], 0x81); }
    #[test]
    fn test_nop_no_attach() { assert!(nop_code(0x401000, 5).is_err()); }
    #[test]
    fn test_jmp_no_attach() { assert!(write_jmp(0x401000, 0x402000).is_err()); }
}
