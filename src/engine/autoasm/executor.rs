//! Auto Assembler script executor — full code injection pipeline.
//! Supports: [ENABLE] → inject code → [DISABLE] → restore original bytes.

use std::collections::HashMap;

use anyhow::{Context, Result, bail};

use crate::engine::autoasm::ast::*;
use crate::engine::{memory, process, scan};

/// Execution context for one section
#[derive(Debug, Default)]
struct ExecContext {
    defines: HashMap<String, String>,
    allocations: HashMap<String, (usize, usize)>,
    scan_results: HashMap<String, usize>,
    registered: Vec<String>,
    current_address: usize,
    /// Saved hook points: (original_addr, original_bytes, hook_addr)
    hook_points: Vec<(usize, Vec<u8>, usize)>,
}

/// Script-level state persisted across [ENABLE]→[DISABLE]
#[derive(Debug, Default)]
struct ScriptState {
    /// Hook points from ENABLE for DISABLE to restore
    saved_hooks: Vec<(usize, Vec<u8>, usize)>,
    /// Allocations from ENABLE for DISABLE to free
    saved_allocs: HashMap<String, (usize, usize)>,
    /// Define values from ENABLE
    saved_defines: HashMap<String, String>,
    /// Registered symbols
    saved_registered: Vec<String>,
}

pub fn execute_script(source: &str) -> Result<()> {
    let script = crate::engine::autoasm::parser::parse(source)
        .map_err(|e| anyhow::anyhow!("Parse error: {}", e))?;

    let mut script_state = ScriptState::default();

    for section in &script.sections {
        match section.section {
            Section::Enable => {
                println!("[ENABLE]");
                let mut ctx = ExecContext::default();
                for stmt in &section.statements {
                    match stmt {
                        Statement::Directive(d) => execute_directive(d, &mut ctx)?,
                        Statement::Instruction(inst) => execute_asm(inst, &mut ctx)?,
                    }
                }
                // Save state for later DISABLE
                script_state.saved_hooks = ctx.hook_points.clone();
                script_state.saved_allocs = ctx.allocations.clone();
                script_state.saved_defines = ctx.defines.clone();
                script_state.saved_registered = ctx.registered.clone();
            }
            Section::Disable => {
                println!("[DISABLE]");
                // Restore hook points (write original bytes back)
                for &(orig_addr, ref orig_bytes, _) in &script_state.saved_hooks {
                    restore_bytes(orig_addr, orig_bytes)?;
                    println!("  restored 0x{:X} ({} bytes)", orig_addr, orig_bytes.len());
                }

                // Load defines so dealloc can resolve addresses
                let mut ctx = ExecContext {
                    defines: script_state.saved_defines.clone(),
                    registered: script_state.saved_registered.clone(),
                    allocations: script_state.saved_allocs.clone(),
                    ..ExecContext::default()
                };

                for stmt in &section.statements {
                    match stmt {
                        Statement::Directive(d) => execute_directive(d, &mut ctx)?,
                        Statement::Instruction(_) => {} // skip asm in DISABLE
                    }
                }
            }
        }
    }

    Ok(())
}

fn execute_directive(d: &Directive, ctx: &mut ExecContext) -> Result<()> {
    match d {
        Directive::AobScan { name, pattern } => {
            let results = scan::controller::aob_scan_internal(pattern, None)?;
            if results.is_empty() { bail!("AOB '{}' no match", name); }
            let addr = results[0].address;
            ctx.defines.insert(name.clone(), format!("0x{:X}", addr));
            ctx.scan_results.insert(name.clone(), addr);
            ctx.current_address = addr; // aobscan sets the injection point
            println!("  aobscan {} => 0x{:X}", name, addr);
        }
        Directive::AobScanModule { name, module, pattern } => {
            let mod_addr = resolve_module_base(module, ctx)?;
            let region = Some((mod_addr, mod_addr + 0x100000));
            let results = scan::controller::aob_scan_internal(pattern, region)?;
            if results.is_empty() { bail!("AOB '{}' no match in {}", name, module); }
            let addr = results[0].address;
            ctx.defines.insert(name.clone(), format!("0x{:X}", addr));
            ctx.scan_results.insert(name.clone(), addr);
            ctx.current_address = addr;
            println!("  aobscanmodule {} => 0x{:X}", name, addr);
        }
        Directive::Alloc { name, size } => {
            let h = process::get_handle().context("No process attached")?;
            let alloc = unsafe {
                use windows::Win32::System::Memory::{VirtualAllocEx, MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE};
                VirtualAllocEx(h, None, *size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
            };
            if alloc.is_null() { bail!("alloc {} failed", name); }
            let addr = alloc as usize;
            ctx.allocations.insert(name.clone(), (addr, *size));
            ctx.defines.insert(name.clone(), format!("0x{:X}", addr));
            ctx.current_address = addr;
            println!("  alloc {} => 0x{:X} ({} bytes)", name, addr, size);
        }
        Directive::Dealloc { name } => {
            if let Some(&(addr, size)) = ctx.allocations.get(name) {
                let h = process::get_handle().context("No process attached")?;
                unsafe {
                    use windows::Win32::System::Memory::{VirtualFreeEx, MEM_RELEASE};
                    let _ = VirtualFreeEx(h, addr as *mut _, size, MEM_RELEASE);
                }
                ctx.allocations.remove(name);
                println!("  dealloc {} (0x{:X})", name, addr);
            }
        }
        Directive::Label { name } => {
            ctx.defines.insert(name.clone(), format!("0x{:X}", ctx.current_address));
            println!("  label {} => 0x{:X}", name, ctx.current_address);
        }
        Directive::Define { name, value } => {
            ctx.defines.insert(name.clone(), value.clone());
            println!("  define {} = {}", name, value);
        }
        Directive::RegisterSymbol { name } => {
            ctx.registered.push(name.clone());
            println!("  registersymbol({})", name);
        }
        Directive::UnregisterSymbol { name } => {
            ctx.registered.retain(|n| n != name);
            println!("  unregistersymbol({})", name);
        }
        Directive::ReadMem { address, size } => {
            let addr = resolve_address(address, ctx)?;
            let raw = memory::read_raw(addr, *size)?;
            let hex = raw.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
            println!("  readmem(0x{:X}) => {}", addr, hex);
        }
    }
    Ok(())
}

fn execute_asm(inst: &str, ctx: &mut ExecContext) -> Result<()> {
    if ctx.current_address == 0 {
        return Ok(()); // no alloc yet, skip
    }

    let is_64bit = process::get_attached().map(|a| a.is_64bit).unwrap_or(true);
    let inst_lower = inst.trim().to_lowercase();

    // "jmp LABEL" where LABEL is not a hex address → write JMP to hook
    if (inst_lower.starts_with("jmp ") || inst_lower.starts_with("je ") || inst_lower.starts_with("jne ") || inst_lower.starts_with("call ")) && !inst_lower.contains("0x") {
        let (_, target) = inst_lower.split_once(' ').unwrap_or((inst, ""));
        let target = target.trim();
        if let Some(target_str) = ctx.defines.get(target) {
            let dst = parse_addr_str(target_str)?;
            write_jmp_at(ctx.current_address, dst)?;
            let orig = memory::read_raw(ctx.current_address, 5)?;
            let orig_len = orig.len();
            ctx.hook_points.push((ctx.current_address, orig, dst));
            println!("  {} → 0x{:X} (saved {} original bytes)", inst.trim(), dst, orig_len);
        }
        return Ok(());
    }

    // Regular instruction
    let bytes = assemble_instruction(inst, is_64bit)?;
    if !bytes.is_empty() {
        write_bytes(ctx.current_address, &bytes)?;
        let hex = bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
        println!("  {} → {} @ 0x{:X}", inst, hex, ctx.current_address);
        ctx.current_address += bytes.len();
    }

    Ok(())
}

fn restore_bytes(address: usize, bytes: &[u8]) -> Result<()> {
    let h = process::get_handle().context("No process attached")?;
    let mut written: usize = 0;
    unsafe {
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        WriteProcessMemory(h, address as *const _, bytes.as_ptr() as *const _, bytes.len(), Some(&mut written))
            .context("Failed to restore original bytes")?;
    }
    Ok(())
}

fn resolve_address(expr: &str, ctx: &ExecContext) -> Result<usize> {
    if let Some(val) = ctx.defines.get(expr) { return parse_addr_str(val); }
    parse_addr_str(expr)
}

fn resolve_module_base(name: &str, _ctx: &ExecContext) -> Result<usize> {
    crate::engine::process::find_module_base(name)
}

fn parse_addr_str(s: &str) -> Result<usize> {
    let s = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    usize::from_str_radix(s, 16).context("Invalid hex")
}

fn assemble_instruction(inst: &str, is_64bit: bool) -> Result<Vec<u8>> {
    crate::engine::asm::assemble_one_public(inst, is_64bit)
}

fn write_bytes(address: usize, bytes: &[u8]) -> Result<()> {
    let h = process::get_handle().context("No process attached")?;
    let mut written: usize = 0;
    unsafe {
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        WriteProcessMemory(h, address as *const _, bytes.as_ptr() as *const _, bytes.len(), Some(&mut written))
            .context("WriteProcessMemory failed")?;
    }
    Ok(())
}

fn write_jmp_at(from: usize, to: usize) -> Result<()> {
    crate::engine::asm::write_jmp(from, to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_hex() {
        assert_eq!(parse_addr_str("0x401000").unwrap(), 0x401000);
    }
}
