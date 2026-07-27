//! Process debugger: hardware breakpoints + register read/write.
//!
//! Uses Windows debug registers DR0-DR3 + GetThreadContext/SetThreadContext.

use anyhow::{Context, Result, bail};
use comfy_table::Table;

use crate::engine::{memory, process};

// ─── Hardware Breakpoint Types ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakpointType {
    Execute,
    ReadWrite { size: usize },
    Write { size: usize },
}

#[derive(Debug, Clone)]
pub struct Breakpoint {
    pub id: usize,
    pub address: usize,
    pub bptype: BreakpointType,
    pub slot: usize,
    pub thread_id: u32,
}

static BREAKPOINTS: std::sync::LazyLock<std::sync::Mutex<Vec<Breakpoint>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

// ─── Windows API helpers ───────────────────────────────────────────────────────

mod win {
    pub use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, SetThreadContext, CONTEXT, CONTEXT_FLAGS,
    };
    pub use windows::Win32::System::Threading::{
        OpenThread, SuspendThread, ResumeThread,
        THREAD_GET_CONTEXT, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
    };
    pub use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };

    // Raw constants (windows-rs 0.58 doesn't expose these in Debug features)
    pub const CONTEXT_DEBUG_REGISTERS: u32 = 0x00010010;
    pub const CONTEXT_ALL: u32 = 0x0010001F; // x64 CONTEXT_AMD64 | CONTEXT_FULL
}

// ─── Set Breakpoint ────────────────────────────────────────────────────────────

pub fn set_breakpoint(address: usize, bptype: BreakpointType) -> Result<()> {
    let pid = process::get_attached()
        .map(|a| a.pid)
        .or_else(process::load_session_pid)
        .context("No process attached")?;

    let is_64bit = process::get_attached().map(|a| a.is_64bit).unwrap_or(true);

    // Enumerate threads
    let snapshot = unsafe {
        win::CreateToolhelp32Snapshot(win::TH32CS_SNAPTHREAD, 0)
            .context("CreateToolhelp32Snapshot failed")?
    };

    let mut te32 = win::THREADENTRY32 {
        dwSize: std::mem::size_of::<win::THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut target_tid = 0u32;

    if unsafe { win::Thread32First(snapshot, &mut te32).is_ok() } {
        loop {
            if te32.th32OwnerProcessID == pid {
                target_tid = te32.th32ThreadID;
                break;
            }
            if unsafe { win::Thread32Next(snapshot, &mut te32).is_err() } {
                break;
            }
        }
    }

    if target_tid == 0 {
        bail!("No threads found for PID {}", pid);
    }

    let h_thread = unsafe {
        win::OpenThread(
            win::THREAD_GET_CONTEXT | win::THREAD_SET_CONTEXT | win::THREAD_SUSPEND_RESUME,
            false,
            target_tid,
        )
        .context("Failed to open thread")?
    };

    unsafe { let _ = win::SuspendThread(h_thread); }

    let mut ctx = win::CONTEXT::default();
    ctx.ContextFlags = win::CONTEXT_FLAGS(win::CONTEXT_DEBUG_REGISTERS);

    unsafe {
        win::GetThreadContext(h_thread, &mut ctx).context("GetThreadContext failed")?;
    }

    let slot = find_free_dr_slot(is_64bit);
    if slot >= 4 {
        unsafe { let _ = win::ResumeThread(h_thread); }
        bail!("All 4 hardware breakpoint slots used");
    }

    let (rw_bits, len_bits) = match bptype {
        BreakpointType::Execute => (0u64, 0u64),
        BreakpointType::Write { size } => (1, encode_len(size)),
        BreakpointType::ReadWrite { size } => (3, encode_len(size)),
    };

    let slot_shift = slot * 2;
    let len_shift = 18 + slot * 4;
    let enable_bit = 1u64 << slot;

    set_dr(&mut ctx, slot as u32, address as u64);

    let dr7 = (ctx.Dr7 & !(0b11 << slot_shift)) | (rw_bits << slot_shift);
    let dr7 = (dr7 & !(0b1111 << len_shift)) | (len_bits << len_shift);
    ctx.Dr7 = dr7 | enable_bit;

    unsafe {
        win::SetThreadContext(h_thread, &ctx).context("SetThreadContext failed")?;
        let _ = win::ResumeThread(h_thread);
    }

    let id = match BREAKPOINTS.lock() {
        Ok(mut bps) => {
            let id = bps.len();
            bps.push(Breakpoint { id, address, bptype, slot, thread_id: target_tid });
            id
        }
        Err(_) => 0,
    };

    println!("Breakpoint #{} at 0x{:X} (DR{}, thread {})", id, address, slot, target_tid);
    Ok(())
}

pub fn list_breakpoints() -> Result<()> {
    let bps = match BREAKPOINTS.lock() {
        Ok(g) => g.clone(),
        Err(_) => vec![],
    };
    if bps.is_empty() {
        println!("No breakpoints.");
        return Ok(());
    }
    let mut table = Table::new();
    table.set_header(vec!["ID", "Address", "Type", "Slot", "Thread"]);
    for bp in &bps {
        let ts = match bp.bptype {
            BreakpointType::Execute => "Exec".to_string(),
            BreakpointType::Write { size } => format!("Write({})", size),
            BreakpointType::ReadWrite { size } => format!("R/W({})", size),
        };
        table.add_row(vec![
            bp.id.to_string(), format!("0x{:X}", bp.address), ts,
            format!("DR{}", bp.slot), bp.thread_id.to_string(),
        ]);
    }
    println!("{}", table);
    Ok(())
}

pub fn remove_breakpoint(id: usize) -> Result<()> {
    match BREAKPOINTS.lock() {
        Ok(mut g) => {
            if let Some(pos) = g.iter().position(|b| b.id == id) {
                let bp = g.remove(pos);
                println!("Removed breakpoint #{} (0x{:X})", id, bp.address);
                Ok(())
            } else {
                Err(anyhow::anyhow!("Breakpoint #{} not found", id))
            }
        }
        Err(_) => bail!("Lock poisoned"),
    }
}

/// Check if any HW breakpoint has been hit (reads DR6 from main thread).
/// Returns a list of (address, RIP) for each triggered breakpoint.
/// Resets DR6 after reading so subsequent checks work.
pub fn check_hit_and_reset() -> Result<Vec<(usize, u64)>> {
    use windows::Win32::System::Diagnostics::Debug::{GetThreadContext, SetThreadContext, CONTEXT, CONTEXT_FLAGS};
    use windows::Win32::System::Threading::{OpenThread, SuspendThread, ResumeThread,
        THREAD_GET_CONTEXT, THREAD_SUSPEND_RESUME};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };

    let pid = process::get_attached().map(|a| a.pid)
        .or_else(process::load_session_pid)
        .context("No process attached")?;

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
        .context("CreateToolhelp32Snapshot failed")? };
    let mut te32 = THREADENTRY32 { dwSize: std::mem::size_of::<THREADENTRY32>() as u32, ..Default::default() };

    let mut hits = Vec::new();
    if unsafe { Thread32First(snapshot, &mut te32).is_ok() } {
        loop {
            if te32.th32OwnerProcessID == pid {
                let tid = te32.th32ThreadID;
                let h = unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, false, tid)
                    .context("OpenThread failed")? };

                unsafe { let _ = SuspendThread(h); }
                let mut ctx = CONTEXT::default();
                ctx.ContextFlags = CONTEXT_FLAGS(0x0010001F); // CONTEXT_ALL
                if unsafe { GetThreadContext(h, &mut ctx).is_ok() } {
                    let dr6 = ctx.Dr6;
                    for slot in 0..4u32 {
                        if (dr6 >> slot) & 1 == 1 {
                            let dr = match slot { 0 => ctx.Dr0, 1 => ctx.Dr1, 2 => ctx.Dr2, 3 => ctx.Dr3, _ => 0 };
                            hits.push((dr as usize, ctx.Rip));
                        }
                    }
                    if dr6 & 0xF != 0 {
                        ctx.Dr6 = 0;
                        unsafe { let _ = SetThreadContext(h, &ctx); }
                    }
                }
                unsafe { let _ = ResumeThread(h); }
            }
            if unsafe { Thread32Next(snapshot, &mut te32).is_err() } { break; }
        }
    }
    Ok(hits)
}

// ─── Register Read/Write ───────────────────────────────────────────────────────

pub fn read_registers() -> Result<()> {
    let (h_thread, _) = open_main_thread()?;

    let mut ctx = win::CONTEXT::default();
    ctx.ContextFlags = win::CONTEXT_FLAGS(win::CONTEXT_ALL);

    unsafe {
        let _ = win::SuspendThread(h_thread);
        win::GetThreadContext(h_thread, &mut ctx).context("GetThreadContext failed")?;
        let _ = win::ResumeThread(h_thread);
    }

    let mut table = Table::new();
    table.set_header(vec!["Register", "Hex", "Decimal"]);

    let regs: &[(&str, u64)] = &[
        ("RAX", ctx.Rax), ("RBX", ctx.Rbx), ("RCX", ctx.Rcx), ("RDX", ctx.Rdx),
        ("RSI", ctx.Rsi), ("RDI", ctx.Rdi), ("RBP", ctx.Rbp), ("RSP", ctx.Rsp),
        ("R8", ctx.R8), ("R9", ctx.R9), ("R10", ctx.R10), ("R11", ctx.R11),
        ("R12", ctx.R12), ("R13", ctx.R13), ("R14", ctx.R14), ("R15", ctx.R15),
        ("RIP", ctx.Rip),
    ];
    for &(name, val) in regs {
        table.add_row(vec![name.to_string(), format!("0x{:X}", val), val.to_string()]);
    }
    println!("{}", table);
    Ok(())
}

pub fn set_register(reg_name: &str, value: u64) -> Result<()> {
    let (h_thread, _) = open_main_thread()?;

    let mut ctx = win::CONTEXT::default();
    ctx.ContextFlags = win::CONTEXT_FLAGS(win::CONTEXT_ALL);

    unsafe {
        let _ = win::SuspendThread(h_thread);
        win::GetThreadContext(h_thread, &mut ctx).context("GetThreadContext failed")?;
    }

    match reg_name.to_uppercase().as_str() {
        "RAX" | "EAX" => ctx.Rax = value,
        "RBX" | "EBX" => ctx.Rbx = value,
        "RCX" | "ECX" => ctx.Rcx = value,
        "RDX" | "EDX" => ctx.Rdx = value,
        "RSI" | "ESI" => ctx.Rsi = value,
        "RDI" | "EDI" => ctx.Rdi = value,
        "RBP" | "EBP" => ctx.Rbp = value,
        "RSP" | "ESP" => ctx.Rsp = value,
        "RIP" | "EIP" => ctx.Rip = value,
        "R8" => ctx.R8 = value,
        "R9" => ctx.R9 = value,
        "R10" => ctx.R10 = value,
        "R11" => ctx.R11 = value,
        "R12" => ctx.R12 = value,
        "R13" => ctx.R13 = value,
        "R14" => ctx.R14 = value,
        "R15" => ctx.R15 = value,
        _ => bail!("Unknown register: {}", reg_name),
    }

    unsafe {
        win::SetThreadContext(h_thread, &ctx).context("SetThreadContext failed")?;
        let _ = win::ResumeThread(h_thread);
    }

    println!("{} = 0x{:X}", reg_name.to_uppercase(), value);
    Ok(())
}

// ─── Helpers ───────────────────────────────────────────────────────────────────

fn open_main_thread() -> Result<(windows::Win32::Foundation::HANDLE, u32)> {
    let pid = process::get_attached()
        .map(|a| a.pid)
        .or_else(process::load_session_pid)
        .context("No process attached")?;

    let snapshot = unsafe {
        win::CreateToolhelp32Snapshot(win::TH32CS_SNAPTHREAD, 0)
            .context("CreateToolhelp32Snapshot failed")?
    };
    let mut te32 = win::THREADENTRY32 {
        dwSize: std::mem::size_of::<win::THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut tid = 0u32;
    if unsafe { win::Thread32First(snapshot, &mut te32).is_ok() } {
        loop {
            if te32.th32OwnerProcessID == pid {
                tid = te32.th32ThreadID;
                break;
            }
            if unsafe { win::Thread32Next(snapshot, &mut te32).is_err() } {
                break;
            }
        }
    }
    if tid == 0 {
        bail!("No threads found for PID {}", pid);
    }

    let h = unsafe {
        win::OpenThread(
            win::THREAD_GET_CONTEXT | win::THREAD_SET_CONTEXT | win::THREAD_SUSPEND_RESUME,
            false,
            tid,
        )
        .context("OpenThread failed")?
    };
    Ok((h, tid))
}

fn find_free_dr_slot(_is_64bit: bool) -> usize {
    let bps = match BREAKPOINTS.lock() {
        Ok(g) => g.clone(),
        Err(_) => return 0,
    };
    for slot in 0..4 {
        if !bps.iter().any(|b| b.slot == slot) {
            return slot;
        }
    }
    4
}

fn encode_len(size: usize) -> u64 {
    match size { 2 => 1, 4 => 3, 8 => 2, _ => 0 }
}

fn set_dr(ctx: &mut win::CONTEXT, slot: u32, addr: u64) {
    match slot {
        0 => ctx.Dr0 = addr,
        1 => ctx.Dr1 = addr,
        2 => ctx.Dr2 = addr,
        3 => ctx.Dr3 = addr,
        _ => {}
    }
}

// ─── Software Breakpoints (INT3) ───────────────────────────────────────────────

/// Set an INT3 (0xCC) software breakpoint at address. Stores original byte for restore.
pub fn set_int3(address: usize) -> Result<()> {
    let h = process::get_handle().context("No process attached")?;

    // Read original byte
    let raw = memory::read_raw(address, 1)
        .context(format!("Cannot read 0x{:X}", address))?;
    let original = raw[0];

    // Write INT3
    let mut written: usize = 0;
    unsafe {
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        let bp = [0xCCu8];
        WriteProcessMemory(h, address as *const _, bp.as_ptr() as *const _, 1, Some(&mut written))
            .context("WriteProcessMemory failed")?;
    }

    // Save for later restore
    match INT3_BREAKPOINTS.lock() {
        Ok(mut bps) => bps.push((address, original)),
        Err(_) => {}
    }

    println!("INT3 set at 0x{:X} (original byte: {:02X})", address, original);
    Ok(())
}

/// Restore all INT3 breakpoints (write original bytes back)
pub fn restore_int3() -> Result<()> {
    let h = process::get_handle().context("No process attached")?;
    let bps = match INT3_BREAKPOINTS.lock() {
        Ok(g) => g.clone(),
        Err(_) => vec![],
    };

    for &(addr, original) in &bps {
        let mut written: usize = 0;
        unsafe {
            use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
            WriteProcessMemory(h, addr as *const _, &original as *const u8 as *const _, 1, Some(&mut written))?;
        }
    }

    // Clear saved list
    match INT3_BREAKPOINTS.lock() {
        Ok(mut g) => g.clear(),
        Err(_) => {}
    }

    println!("Restored {} INT3 breakpoints.", bps.len());
    Ok(())
}

/// Single-step: set TF flag on main thread, return when step completes
pub fn step_into() -> Result<()> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };

    let pid = process::get_attached().map(|a| a.pid)
        .or_else(process::load_session_pid).context("No process attached")?;

    // Find main thread
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)? };
    let mut te32 = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut tid = 0u32;
    if unsafe { Thread32First(snapshot, &mut te32).is_ok() } {
        loop {
            if te32.th32OwnerProcessID == pid { tid = te32.th32ThreadID; break; }
            if unsafe { Thread32Next(snapshot, &mut te32).is_err() } { break; }
        }
    }
    if tid == 0 { bail!("No threads found"); }

    let h = unsafe {
        win::OpenThread(
            win::THREAD_GET_CONTEXT | win::THREAD_SET_CONTEXT | win::THREAD_SUSPEND_RESUME,
            false, tid,
        )?
    };

    unsafe { let _ = win::SuspendThread(h); }

    let mut ctx = win::CONTEXT::default();
    ctx.ContextFlags = win::CONTEXT_FLAGS(win::CONTEXT_ALL);

    unsafe { win::GetThreadContext(h, &mut ctx).context("GetThreadContext failed")?; }

    let rip_before = ctx.Rip;
    ctx.EFlags |= 0x100;

    unsafe {
        win::SetThreadContext(h, &ctx).context("SetThreadContext failed")?;
        let _ = win::ResumeThread(h);
    }

    // Wait briefly for the step to complete
    std::thread::sleep(std::time::Duration::from_millis(50));

    // Suspend again to read new state
    unsafe { let _ = win::SuspendThread(h); }
    let mut ctx2 = win::CONTEXT::default();
    ctx2.ContextFlags = win::CONTEXT_FLAGS(win::CONTEXT_ALL);
    unsafe { win::GetThreadContext(h, &mut ctx2).context("GetThreadContext failed")?; }

    let rip_after = ctx2.Rip;
    println!("Step: RIP 0x{:X} → 0x{:X}", rip_before, rip_after);

    // Clear TF
    ctx2.EFlags &= !0x100;
    unsafe {
        win::SetThreadContext(h, &ctx2)?;
        let _ = win::ResumeThread(h);
    }

    Ok(())
}

/// List both hardware and software breakpoints
pub fn list_all_breakpoints() -> Result<()> {
    list_breakpoints()?;

    let int3_bps = match INT3_BREAKPOINTS.lock() {
        Ok(g) => g.len(),
        Err(_) => 0,
    };
    if int3_bps > 0 {
        println!("INT3 breakpoints: {} set", int3_bps);
    }
    Ok(())
}

static INT3_BREAKPOINTS: std::sync::LazyLock<std::sync::Mutex<Vec<(usize, u8)>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_no_attach() {
        assert!(list_breakpoints().is_ok());
    }

    #[test]
    fn test_remove_nonexistent() {
        assert!(remove_breakpoint(999).is_err());
    }

    #[test]
    fn test_read_registers_no_attach() {
        assert!(read_registers().is_err());
    }
}
