//! Memory Snapshot & Diff — compare two memory states over time.
//!
//! Useful for finding values that changed between game versions,
//! or tracking which addresses were modified between two points in time.

use anyhow::{Context, Result};
use crate::engine::memory::read_raw;
use crate::engine::process;

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join("")
}
fn from_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.replace(|c: char| c.is_whitespace(), "");
    if s.len() % 2 != 0 { anyhow::bail!("Hex string must have even length"); }
    (0..s.len()).step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i+2], 16).context("Invalid hex"))
        .collect()
}
fn timestamp() -> String {
    let dur = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs();
    let (tm_min, tm_hour) = ((secs / 60) % 60, (secs / 3600 + 8) % 24); // UTC+8 approx
    format!("{:02}:{:02} UTC+8", tm_hour, tm_min)
}

/// A memory snapshot captured from the target process
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MemorySnapshot {
    pub pid: u32,
    pub timestamp: String,
    pub regions: Vec<SnapshotRegion>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SnapshotRegion {
    pub base: usize,
    pub size: usize,
    pub data_hex: String,   // base64 would be better for large regions
}

/// Take a snapshot of a single memory region
pub fn snapshot_region(base: usize, size: usize) -> Result<(usize, usize, Vec<u8>)> {
    let _h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;
    let data = read_raw(base, size)
        .with_context(|| format!("Failed to read 0x{:X}..0x{:X}", base, base + size))?;
    Ok((base, size, data))
}

/// Take a snapshot of multiple memory regions and save to file
pub fn save_snapshot(bases: &[(usize, usize)], path: &str) -> Result<()> {
    let pid = process::get_attached()
        .map(|a| a.pid)
        .context("No process attached.")?;
    let ts = timestamp();

    let mut regions = Vec::new();
    for &(base, size) in bases {
        let (_, _, data) = snapshot_region(base, size)?;
        regions.push(SnapshotRegion { base, size, data_hex: to_hex(&data) });
    }

    let count = regions.len();
    let snap = MemorySnapshot { pid, timestamp: ts, regions };
    let json = serde_json::to_string_pretty(&snap)?;
    std::fs::write(path, &json)?;
    println!("Saved {} regions to {}", count, path);
    Ok(())
}

/// Load a previously saved snapshot
pub fn load_snapshot(path: &str) -> Result<MemorySnapshot> {
    let data = std::fs::read_to_string(path)?;
    let snap: MemorySnapshot = serde_json::from_str(&data)?;
    println!("Loaded snapshot from {} (PID {}, {})", path, snap.pid, snap.timestamp);
    Ok(snap)
}

/// Diff: compare a saved snapshot against current target memory.
/// Returns a list of (address, old_byte, new_byte) for all changed bytes.
pub fn diff_snapshot(snapshot: &MemorySnapshot) -> Result<Vec<(usize, u8, u8)>> {
    let _h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let mut changes = Vec::new();
    for region in &snapshot.regions {
        let old_data = from_hex(&region.data_hex)
            .with_context(|| format!("Invalid hex in snapshot at 0x{:X}", region.base))?;
        let current = read_raw(region.base, region.size)
            .with_context(|| format!("Read failed at 0x{:X}", region.base))?;

        let len = old_data.len().min(current.len());
        for i in 0..len {
            if old_data[i] != current[i] {
                changes.push((region.base + i, old_data[i], current[i]));
            }
        }
    }

    println!("Diff: {} bytes changed across {} regions", changes.len(), snapshot.regions.len());
    Ok(changes)
}

/// Display diff results in a readable format
pub fn display_diff(changes: &[(usize, u8, u8)], max_show: usize) {
    if changes.is_empty() {
        println!("No changes detected.");
        return;
    }

    use comfy_table::Table;
    let mut table = Table::new();
    table.set_header(vec!["Address", "Offset", "Old", "New", "Old(hex)", "New(hex)"]);

    let base = changes.first().map(|c| c.0).unwrap_or(0);
    for (addr, old, new) in changes.iter().take(max_show) {
        table.add_row(vec![
            format!("0x{:X}", addr),
            format!("+0x{:X}", addr.wrapping_sub(base)),
            format!("{}", *old as i8),
            format!("{}", *new as i8),
            format!("{:02X}", old),
            format!("{:02X}", new),
        ]);
    }

    println!("{}", table);
    if changes.len() > max_show {
        println!("... and {} more changes (showing first {})", changes.len() - max_show, max_show);
    }
}

/// Compare two saved snapshots (both from files, no live process needed)
pub fn diff_two_snapshots(snap1: &MemorySnapshot, snap2: &MemorySnapshot) -> Vec<(usize, u8, u8)> {
    let mut changes = Vec::new();

    // Match regions by base address
    for r1 in &snap1.regions {
        if let Some(r2) = snap2.regions.iter().find(|r| r.base == r1.base && r.size == r1.size) {
            let d1 = from_hex(&r1.data_hex).unwrap_or_default();
            let d2 = from_hex(&r2.data_hex).unwrap_or_default();
            let len = d1.len().min(d2.len());
            for i in 0..len {
                if d1[i] != d2[i] {
                    changes.push((r1.base + i, d1[i], d2[i]));
                }
            }
        }
    }

    println!("Snapshot diff: {} bytes changed between '{}' and '{}'",
             changes.len(), snap1.timestamp, snap2.timestamp);
    changes
}
