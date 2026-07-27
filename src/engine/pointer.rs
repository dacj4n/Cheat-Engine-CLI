//! Pointer chain scanner — find multi-level pointer chains to a target address.
//!
//! Given a target address, scans memory for values that point to it,
//! then recursively scans for pointers to those pointers (up to max_depth).

use anyhow::{Context, Result};
use comfy_table::Table;

use crate::engine::process;

/// A pointer chain result: one or more offsets leading to a target
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PointerChain {
    pub base_address: usize,
    pub offsets: Vec<u32>,
    pub target_address: usize,
}

/// Save pointer chains to a JSON file for later resumption
pub fn save_chains(chains: &[PointerChain], path: &str) -> Result<()> {
    let json = serde_json::to_string_pretty(chains)?;
    std::fs::write(path, &json)?;
    println!("Saved {} chains to {}", chains.len(), path);
    Ok(())
}

/// Load pointer chains from a saved file
pub fn load_chains(path: &str) -> Result<Vec<PointerChain>> {
    let data = std::fs::read_to_string(path)?;
    let chains: Vec<PointerChain> = serde_json::from_str(&data)?;
    println!("Loaded {} chains from {}", chains.len(), path);
    Ok(chains)
}

/// Resume a pointer scan: load existing chains and continue from a given depth
pub fn resume_scan(
    existing_chains: &[PointerChain],
    additional_depth: usize,
    max_offset: u32,
    limit: usize,
) -> Result<Vec<PointerChain>> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;
    let is_64bit = process::get_attached().map(|a| a.is_64bit).unwrap_or(true);

    let mut chains = existing_chains.to_vec();

    // Get all base addresses at the deepest level
    let current_addrs: Vec<usize> = chains.iter().map(|c| c.base_address).collect();

    let mut next_addrs = current_addrs.clone();
    for depth in 1..=additional_depth {
        if next_addrs.is_empty() || chains.len() >= limit { break; }
        let mut new_next = Vec::new();
        let mut new_chains = Vec::new();

        for &addr in &next_addrs {
            let pointers = scan_for_pointer_to(h, addr, max_offset as usize, is_64bit)?;
            for &src_addr in &pointers {
                let offset = (addr as u32).wrapping_sub(src_addr as u32);
                for chain in &chains {
                    if chain.base_address == addr {
                        let mut nc = PointerChain {
                            base_address: src_addr,
                            offsets: vec![offset],
                            target_address: chain.target_address,
                        };
                        nc.offsets.extend(&chain.offsets);
                        new_chains.push(nc);
                    }
                }
                new_next.push(src_addr);
            }
        }
        chains.extend(new_chains);
        next_addrs = new_next;
        println!("Resume level {}: {} pointers, {} chains", depth, next_addrs.len(), chains.len());
    }

    display_pointer_chains(&chains, limit);
    Ok(chains)
}

/// Find static pointer chains pointing to a target address
pub fn find_pointer_chains(
    target_address: usize,
    max_depth: usize,
    max_offset: u32,
    limit: usize,
) -> Result<Vec<PointerChain>> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let is_64bit = process::get_attached()
        .map(|a| a.is_64bit)
        .unwrap_or(true);

    let _ptr_size = if is_64bit { 8usize } else { 4 };

    // Level 0: find all addresses that point to target
    let level0: Vec<usize> = scan_for_pointer_to(h, target_address, max_offset as usize, is_64bit)?;

    if level0.is_empty() {
        println!("No pointers found pointing to 0x{:X}", target_address);
        return Ok(vec![]);
    }
    println!("Level 0: {} pointers found", level0.len());

    let mut chains: Vec<PointerChain> = Vec::new();

    for &addr in &level0 {
        let offset = (addr as u32).wrapping_sub(target_address as u32);
        chains.push(PointerChain {
            base_address: addr,
            offsets: vec![offset],
            target_address,
        });
    }

    // Level 1+: recursively find pointers to previous level pointers
    let mut current_addrs = level0.clone();

    for depth in 1..=max_depth {
        if current_addrs.is_empty() || chains.len() >= limit {
            break;
        }

        let mut next_addrs = Vec::new();
        let mut new_chains = Vec::new();

        for &addr in &current_addrs {
            let pointers = scan_for_pointer_to(h, addr, max_offset as usize, is_64bit)?;
            for &src_addr in &pointers {
                let offset = (addr as u32).wrapping_sub(src_addr as u32);
                // Find the chain that ends at addr and extend it
                for chain in &chains {
                    if chain.base_address == addr {
                        let new_chain = PointerChain {
                            base_address: src_addr,
                            offsets: {
                                let mut o = vec![offset];
                                o.extend(&chain.offsets);
                                o
                            },
                            target_address,
                        };
                        new_chains.push(new_chain);
                    }
                }
                next_addrs.push(src_addr);
            }
        }

        chains.extend(new_chains);
        current_addrs = next_addrs;

        println!(
            "Level {}: {} pointers found, {} chains",
            depth,
            current_addrs.len(),
            chains.len()
        );

        if current_addrs.is_empty() {
            break;
        }
    }

    // Display results
    display_pointer_chains(&chains, limit);

    Ok(chains)
}

/// Scan memory for all addresses whose value equals target (pointer indirection)
fn scan_for_pointer_to(
    h: windows::Win32::Foundation::HANDLE,
    target: usize,
    max_offset: usize,
    is_64bit: bool,
) -> Result<Vec<usize>> {
    let ptr_size = if is_64bit { 8usize } else { 4 };
    let target_bytes = if is_64bit {
        (target as u64).to_le_bytes().to_vec()
    } else {
        (target as u32).to_le_bytes().to_vec()
    };

    // Use scan engine's region enumeration and value scanning
    let regions = crate::engine::scan::controller::enumerate_regions_public(h)?;
    let mut results = Vec::new();

    for (start, end) in regions {
        let region_size = end.saturating_sub(start);
        if region_size < ptr_size {
            continue;
        }

        let chunk_size = 524288; // 512KB
        let mut offset = 0usize;

        while offset < region_size {
            let read_size = chunk_size.min(region_size - offset);
            let addr = start + offset;

            let buffer = crate::engine::memory::read_raw(addr, read_size)?;
            if buffer.is_empty() {
                offset += chunk_size;
                continue;
            }

            // Scan for pointer value
            let upper_bound = buffer.len().saturating_sub(ptr_size) + 1;
            for i in 0..upper_bound {
                let slice = &buffer[i..i + ptr_size];
                if slice == target_bytes.as_slice() {
                    let src = addr + i;
                    if (src as isize - target as isize).unsigned_abs() <= max_offset {
                        results.push(src);
                    }
                }
            }

            offset += chunk_size;
        }
    }

    Ok(results)
}

/// Display pointer chain results
fn display_pointer_chains(chains: &[PointerChain], limit: usize) {
    if chains.is_empty() {
        println!("No pointer chains found.");
        return;
    }

    let display = chains.len().min(limit);
    let mut table = Table::new();
    table.set_header(vec!["Base Address", "Offsets", "Target"]);

    for chain in &chains[..display] {
        let offsets_str = chain
            .offsets
            .iter()
            .map(|o| format!("0x{:X}", o))
            .collect::<Vec<_>>()
            .join(" -> ");

        table.add_row(vec![
            format!("0x{:X}", chain.base_address),
            offsets_str,
            format!("0x{:X}", chain.target_address),
        ]);
    }

    println!("{}", table);

    if chains.len() > display {
        println!("... and {} more chains", chains.len() - display);
    }
    println!("Total: {} pointer chains", chains.len());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pointer_chain_creation() {
        let chain = PointerChain {
            base_address: 0x7FFE1234,
            offsets: vec![0x10, 0x20, 0x8],
            target_address: 0x1000,
        };
        assert_eq!(chain.base_address, 0x7FFE1234);
        assert_eq!(chain.offsets.len(), 3);
        assert_eq!(chain.target_address, 0x1000);
    }

    #[test]
    fn test_find_pointer_no_attach() {
        // Clear any leftover session PID from previous test runs
        crate::engine::process::clear_session_pid();
        let result = find_pointer_chains(0x1000, 3, 0x10000, 100);
        assert!(result.is_err(), "Should fail without process attach");
    }

    #[test]
    fn test_pointer_scan_target_bytes_32() {
        // 32-bit pointer to 0x401000 should be [0x00, 0x10, 0x40, 0x00]
        let target = 0x401000u32;
        let bytes = target.to_le_bytes();
        assert_eq!(bytes, [0x00, 0x10, 0x40, 0x00]);
    }

    #[test]
    fn test_pointer_scan_target_bytes_64() {
        let target: u64 = 0x7FFE0000;
        let bytes = target.to_le_bytes();
        assert_eq!(bytes[..4], [0x00, 0x00, 0xFE, 0x7F]);
    }
}
