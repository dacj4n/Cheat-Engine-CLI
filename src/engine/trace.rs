//! Find what writes/accesses — trace which instructions modify a memory address.
//!
//! Uses hardware write breakpoints (DR0-DR3) via debugger.rs to capture the
//! exact RIP when a value changes. Falls back to polling if HW BP setup fails.

use std::time::{Duration, Instant};
use anyhow::{Context, Result};
use comfy_table::Table;
use crate::engine::{memory, debugger};
use crate::engine::debugger::BreakpointType;

/// Trace writes to an address — sets HW breakpoint, waits for hits, reports RIP
pub fn find_what_writes(address: usize, size: usize, timeout_secs: u64) -> Result<()> {
    let initial = memory::read_raw(address, size)
        .context(format!("Cannot read 0x{:X}", address))?;

    println!("Tracing writes to 0x{:X} ({} bytes)...", address, size);
    println!("Initial value: {}", format_hex(&initial));

    // Try hardware breakpoint first
    let bp = debugger::set_breakpoint(address, BreakpointType::Write { size });

    if bp.is_err() {
        println!("HW breakpoint unavailable — falling back to polling...");
        return poll_trace(address, size, &initial, timeout_secs);
    }
    let bp_id = 0usize; // First breakpoint gets ID 0

    println!("Hardware breakpoint set (DR0). Trigger a write in the target...");
    println!("Waiting up to {}s...", timeout_secs);

    let start = Instant::now();
    let mut hit_count = 0usize;
    let max_hits = 10;

    while start.elapsed() < Duration::from_secs(timeout_secs) && hit_count < max_hits {
        // Check if any breakpoint hit
        let hits = match debugger::check_hit_and_reset() {
            Ok(h) => h,
            Err(_) => { std::thread::sleep(Duration::from_millis(50)); continue; }
        };

        for (dr_addr, rip) in &hits {
            if *dr_addr == address {
                hit_count += 1;
                let elapsed = start.elapsed();

                // Read new value at the target address
                let current = memory::read_raw(address, size).unwrap_or_default();

                // Read instruction bytes at RIP-6 (x86 instructions before RIP are variable length)
                let inst_bytes = if *rip >= 6 {
                    memory::read_raw((*rip as usize).saturating_sub(6), 10).unwrap_or_default()
                } else {
                    memory::read_raw(*rip as usize, 10).unwrap_or_default()
                };
                let hex = inst_bytes.iter().take(10).map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");

                let mut table = Table::new();
                table.set_header(vec!["Hit#", "Time", "Old", "New", "RIP", "Instruction Bytes"]);
                table.add_row(vec![
                    hit_count.to_string(),
                    format!("{:.1}s", elapsed.as_secs_f32()),
                    format_hex(&initial),
                    format_hex(&current),
                    format!("0x{:X}", rip),
                    hex,
                ]);
                println!("{}", table);
            }
        }

        if hit_count > 0 && hit_count < max_hits {
            // Brief cooldown between hits
            std::thread::sleep(Duration::from_millis(100));
        } else {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    // Cleanup breakpoint
    let _ = debugger::remove_breakpoint(bp_id);

    if hit_count == 0 {
        println!("No writes detected in {}s.", timeout_secs);
    } else {
        println!("Trace complete: {} write(s) detected.", hit_count);
    }

    Ok(())
}

/// Fallback: poll-based trace (no hardware breakpoints)
fn poll_trace(address: usize, size: usize, initial: &[u8], timeout_secs: u64) -> Result<()> {
    println!("Polling value every 10ms (up to {}s)...", timeout_secs);

    let start = Instant::now();
    let mut hit_count = 0usize;
    let max_hits = 10;

    while start.elapsed() < Duration::from_secs(timeout_secs) && hit_count < max_hits {
        let current = match memory::read_raw(address, size) {
            Ok(v) => v,
            Err(_) => { std::thread::sleep(Duration::from_millis(50)); continue; }
        };

        if current != initial {
            hit_count += 1;
            let elapsed = start.elapsed();

            let mut table = Table::new();
            table.set_header(vec!["Hit#", "Time", "Old", "New"]);
            table.add_row(vec![
                hit_count.to_string(),
                format!("{:.1}s", elapsed.as_secs_f32()),
                format_hex(initial),
                format_hex(&current),
            ]);
            println!("{}", table);
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    if hit_count == 0 {
        println!("No writes detected.");
    } else {
        println!("Poll trace complete: {} write(s).", hit_count);
    }
    Ok(())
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
