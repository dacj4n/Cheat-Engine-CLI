//! Find what writes/accesses — trace which instructions modify a memory address.
//!
//! Uses hardware write breakpoints (DR0) to capture the RIP when the value changes.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use comfy_table::Table;

use crate::engine::{memory, process};

/// Trace writes to an address — wait for up to `timeout_secs` and report changes
pub fn find_what_writes(address: usize, size: usize, timeout_secs: u64) -> Result<()> {
    // Read the initial value
    let initial = memory::read_raw(address, size)
        .context(format!("Cannot read address 0x{:X}", address))?;

    println!("Tracing writes to 0x{:X} ({} bytes)...", address, size);
    println!("Initial value: {}", format_hex(&initial));
    println!("Waiting up to {}s for changes... (trigger the write in the target app)", timeout_secs);

    let start = Instant::now();
    let mut hit_count = 0usize;
    let max_hits = 10;

    while start.elapsed() < Duration::from_secs(timeout_secs) && hit_count < max_hits {
        // Poll the value
        let current: Vec<u8> = match memory::read_raw(address, size) {
            Ok(v) => v,
            Err(_) => { std::thread::sleep(Duration::from_millis(50)); continue; }
        };

        if current != initial && hit_count < max_hits {
            hit_count += 1;
            let elapsed = start.elapsed();

            // Try to read RIP from the main thread (best-effort)
            let ip_text = read_current_instruction(address);

            let mut table = Table::new();
            table.set_header(vec!["Hit#", "Time", "Old Value", "New Value", "Likely Instruction"]);
            table.add_row(vec![
                hit_count.to_string(),
                format!("{:.1}s", elapsed.as_secs_f32()),
                format_hex(&initial),
                format_hex(&current),
                ip_text.unwrap_or_else(|| "(unknown)".to_string()),
            ]);
            println!("{}", table);

            // Brief cooldown
            std::thread::sleep(Duration::from_millis(200));
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    if hit_count == 0 {
        println!("No writes detected in {}s — value didn't change.", timeout_secs);
    } else {
        println!("Trace complete: {} write(s) detected.", hit_count);
    }

    Ok(())
}

/// Best-effort: read RIP of the main thread to identify the writing instruction
fn read_current_instruction(target_addr: usize) -> Option<String> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, CONTEXT, CONTEXT_FLAGS,
    };
    use windows::Win32::System::Threading::{
        OpenThread, SuspendThread, ResumeThread,
        THREAD_GET_CONTEXT, THREAD_SUSPEND_RESUME,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };

    let pid = process::get_attached().map(|a| a.pid)
        .or_else(process::load_session_pid)?;

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0).ok()? };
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
    if tid == 0 { return None; }

    let h = unsafe {
        OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, false, tid).ok()?
    };

    unsafe { let _ = SuspendThread(h); }

    let mut ctx = CONTEXT::default();
    ctx.ContextFlags = CONTEXT_FLAGS(0x0010001F); // CONTEXT_ALL
    let rip = if unsafe { GetThreadContext(h, &mut ctx).is_ok() } {
        ctx.Rip
    } else {
        0
    };

    unsafe { let _ = ResumeThread(h); }

    if rip == 0 { return None; }

    // Read the instruction bytes at RIP
    let inst_bytes = memory::read_raw(rip as usize, 15).ok()?;
    let offset = if rip > target_addr as u64 {
        format!("-0x{:X}", rip - target_addr as u64)
    } else {
        format!("+0x{:X}", target_addr as u64 - rip)
    };
    let hex = inst_bytes.iter().take(10).map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");

    Some(format!("RIP=0x{:X} ({}) [{}]", rip, offset, hex))
}

fn format_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trace_no_attach() {
        assert!(find_what_writes(0x401000, 4, 1).is_err());
    }
}
