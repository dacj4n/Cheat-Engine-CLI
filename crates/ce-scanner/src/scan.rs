//! In-process scan engine — uses direct memory access (no ReadProcessMemory).
//!
//! Since the DLL is injected into the target process, we can read memory
//! via raw pointers at native speed.

use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT,
    PAGE_NOACCESS, PAGE_GUARD, PAGE_READWRITE, PAGE_WRITECOPY,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_READONLY,
};
use windows::Win32::System::SystemInformation::GetSystemInfo;
use windows::Win32::System::Threading::GetCurrentProcess;

use crate::protocol::ScanResult;

/// Enumerate all committed readable memory regions (in-process)
pub fn enumerate_regions() -> Vec<(usize, usize)> {
    let mut regions = Vec::new();
    let h = unsafe { GetCurrentProcess() };

    // Get system info for address range
    let sys_info = unsafe {
        let mut si = std::mem::zeroed::<windows::Win32::System::SystemInformation::SYSTEM_INFO>();
        GetSystemInfo(&mut si);
        si
    };

    let min_addr = sys_info.lpMinimumApplicationAddress as usize;
    let max_addr = sys_info.lpMaximumApplicationAddress as usize;
    let mut addr = min_addr;

    loop {
        if addr >= max_addr { break; }
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let result = unsafe {
            VirtualQueryEx(
                h,
                Some(addr as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if result == 0 {
            addr = addr.saturating_add(65536);
            continue;
        }

        let base = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;
        let state = mbi.State.0;
        let protect = mbi.Protect.0;

        if base >= max_addr || size == 0 { break; }
        if base + size < base { addr = addr.saturating_add(65536); continue; } // overflow

        let is_committed = (state & MEM_COMMIT.0) != 0;
        let is_guard = (protect & PAGE_GUARD.0) != 0;
        let is_noaccess = (protect & PAGE_NOACCESS.0) != 0;
        let readable = matches!(protect,
            v if v == PAGE_READONLY.0 || v == PAGE_READWRITE.0
            || v == PAGE_WRITECOPY.0 || v == PAGE_EXECUTE_READ.0
            || v == PAGE_EXECUTE_READWRITE.0
        );

        if is_committed && !is_guard && !is_noaccess && readable {
            regions.push((base, base + size));
        }

        addr = base + size;
    }
    regions
}

const PAGE_SIZE: usize = 4096;

/// Check if address is in a safe readable page (in-process)
fn is_readable_page(addr: usize) -> bool {
    let h = unsafe { GetCurrentProcess() };
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let r = unsafe {
        VirtualQueryEx(
            h,
            Some(addr as *const _),
            &mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if r == 0 { return false; }
    let protect = mbi.Protect.0;
    let is_guard = (protect & PAGE_GUARD.0) != 0;
    let is_noaccess = (protect & PAGE_NOACCESS.0) != 0;
    let state = mbi.State.0;
    let is_committed = (state & MEM_COMMIT.0) != 0;
    is_committed && !is_guard && !is_noaccess && protect != 0
}

/// Fast memory scan — page-aware chunked reads
fn direct_scan_exact(regions: &[(usize, usize)], target: &[u8]) -> Vec<ScanResult> {
    let mut results = Vec::with_capacity(65536);
    let value_size = target.len();

    for &(start, end) in regions {
        let mut offset = 0usize;
        while offset + value_size <= end - start {
            let addr = start + offset;
            
            // Align to next page boundary
            let _page_start = addr & !(PAGE_SIZE - 1);
            let page_end = (addr + value_size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            let chunk_end = page_end.min(end).saturating_sub(start);
            
            if !is_readable_page(addr) {
                offset = chunk_end;
                continue;
            }

            let chunk_size = chunk_end - offset;
            if chunk_size < value_size { offset += PAGE_SIZE; continue; }

            let ptr = addr as *const u8;
            let bytes: &[u8] = unsafe { std::slice::from_raw_parts(ptr, chunk_size) };

            let scan_end = bytes.len().saturating_sub(value_size);
            for i in 0..=scan_end {
                if bytes[i..i + value_size] == target[..] {
                    results.push(ScanResult {
                        address: addr + i,
                        value: target.to_vec(),
                    });
                }
            }
            offset += chunk_size;
        }
    }
    results
}

/// In-process unknown initial value scan (page-aware)
fn direct_scan_unknown(regions: &[(usize, usize)]) -> Vec<ScanResult> {
    let mut results = Vec::with_capacity(1_000_000);
    let value_size = 4;

    for &(start, end) in regions {
        let mut offset = 0usize;
        while offset + value_size <= end - start {
            let addr = start + offset;
            
            let _page_start = addr & !(PAGE_SIZE - 1);
            let chunk_end = ((addr + PAGE_SIZE) & !(PAGE_SIZE - 1)).min(end).saturating_sub(start);
            
            if !is_readable_page(addr) {
                offset = chunk_end;
                continue;
            }

            let chunk_size = chunk_end - offset;
            if chunk_size < value_size { offset += PAGE_SIZE; continue; }

            let ptr = addr as *const u8;
            let bytes: &[u8] = unsafe { std::slice::from_raw_parts(ptr, chunk_size) };

            let scan_end = bytes.len().saturating_sub(value_size);
            for i in (0..=scan_end).step_by(1) {
                if results.len() >= 5_000_000 { return results; }
                results.push(ScanResult {
                    address: addr + i,
                    value: bytes[i..i + value_size].to_vec(),
                });
            }
            offset += chunk_size;
        }
    }
    results
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Run exact value scan from the scanner host
pub fn scan_exact_inprocess(value: &str, value_type: &str) -> anyhow::Result<Vec<ScanResult>> {
    let target = parse_value(value, value_type)?;

    let regions = enumerate_regions();
    let results = direct_scan_exact(&regions, &target);
    Ok(results)
}

/// Run unknown initial value scan
pub fn scan_unknown_inprocess(_value_type: &str) -> anyhow::Result<Vec<ScanResult>> {
    let regions = enumerate_regions();
    let results = direct_scan_unknown(&regions);
    Ok(results)
}

/// Run next scan — re-read previous addresses and filter by compare mode
pub fn scan_next_inprocess(
    prev: &[ScanResult],
    mode: &str,
    value_type: &str,
) -> anyhow::Result<Vec<ScanResult>> {
    let value_size = value_type_to_size(value_type).max(1);
    let mut results = Vec::with_capacity(prev.len());

    for p in prev {
        let addr = p.address;
        if !is_readable_page(addr) {
            continue;
        }
        // Direct memory read — we're in-process
        let ptr = addr as *const u8;
        let current: &[u8] = unsafe { std::slice::from_raw_parts(ptr, value_size) };
        let old: &[u8] = &p.value;

        let keep = match mode {
            "increased" => compare_bytes(current, old) == std::cmp::Ordering::Greater,
            "decreased" => compare_bytes(current, old) == std::cmp::Ordering::Less,
            "changed" => current != old,
            "unchanged" => current == old,
            "exact" => current == old, // should have been filtered in first scan
            _ => false,
        };

        if keep {
            results.push(ScanResult {
                address: addr,
                value: current.to_vec(),
            });
        }
    }

    Ok(results)
}

/// AOB scan in-process
pub fn scan_aob_inprocess(pattern: &str) -> anyhow::Result<Vec<ScanResult>> {
    // Normalize pattern: split every 2 hex chars, support ?? wildcards
    let normalized: Vec<String> = if pattern.contains(' ') {
        pattern.split_whitespace().map(|s| s.to_string()).collect()
    } else {
        // Packed hex like "4D5A" or "4D5A9090"
        let cleaned = pattern.replace("??", " ??").replace("**", " **");
        let mut result = Vec::new();
        let mut chars = cleaned.chars().peekable();
        while chars.peek().is_some() {
            let a = chars.next().unwrap();
            if a == '?' || a == '*' {
                result.push("??".to_string());
                if chars.peek() == Some(&'?') || chars.peek() == Some(&'*') {
                    chars.next();
                }
            } else if let Some(b) = chars.next() {
                result.push(format!("{}{}", a, b));
            } else {
                result.push(format!("{}0", a));
            }
        }
        result
    };

    let aob: Vec<AobByte> = normalized.iter().map(|t| {
        if t == "?" || t == "??" || t == "*" || t == "**" {
            AobByte { value: 0, is_wildcard: true }
        } else {
            AobByte {
                value: u8::from_str_radix(t, 16).unwrap_or(0),
                is_wildcard: false,
            }
        }
    }).collect();

    let regions = enumerate_regions();
    let mut results: Vec<ScanResult> = Vec::new();

    for &(start, end) in &regions {
        if results.len() >= 500 { break; }
        let mut offset = 0usize;
        while offset + aob.len() <= end - start {
            let addr = start + offset;
            if !is_readable_page(addr) {
                offset += PAGE_SIZE;
                continue;
            }
            let page_chunk = PAGE_SIZE.min(end - start - offset);
            if page_chunk < aob.len() { offset += PAGE_SIZE; continue; }

            let ptr = addr as *const u8;
            let bytes: &[u8] = unsafe { std::slice::from_raw_parts(ptr, page_chunk) };
            let scan_end = bytes.len().saturating_sub(aob.len()) + 1;

            for i in 0..scan_end {
                let mut matched = true;
                for (j, ab) in aob.iter().enumerate() {
                    if !ab.is_wildcard && bytes[i + j] != ab.value {
                        matched = false;
                        break;
                    }
                }
                if matched {
                    results.push(ScanResult {
                        address: addr + i,
                        value: bytes[i..i + aob.len()].to_vec(),
                    });
                    if results.len() >= 500 { return Ok(results); }
                }
            }
            offset += PAGE_SIZE;
        }
    }

    Ok(results)
}

// ─── AOB Helpers ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct AobByte { value: u8, is_wildcard: bool }

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn value_type_to_size(t: &str) -> usize {
    match t.to_lowercase().as_str() {
        "i8" | "u8" | "byte" => 1,
        "i16" | "u16" | "word" => 2,
        "i32" | "u32" | "int" | "dword" | "f32" | "float" => 4,
        "i64" | "u64" | "long" | "qword" | "f64" | "double" => 8,
        _ => 4,
    }
}

fn compare_bytes(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    for i in (0..a.len().min(b.len())).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    a.len().cmp(&b.len())
}

fn parse_value(value: &str, vtype: &str) -> anyhow::Result<Vec<u8>> {
    match vtype.to_lowercase().as_str() {
        "i8" | "u8" => {
            let v: u8 = value.parse()?;
            Ok(vec![v])
        }
        "i16" | "u16" => {
            let v: u16 = if value.starts_with("0x") {
                u16::from_str_radix(&value[2..], 16)?
            } else { value.parse()? };
            Ok(v.to_le_bytes().to_vec())
        }
        "i32" | "u32" | "int" | "dword" => {
            let v: u32 = if value.starts_with("0x") {
                u32::from_str_radix(&value[2..], 16)?
            } else { value.parse()? };
            Ok(v.to_le_bytes().to_vec())
        }
        "f32" | "float" => {
            let v: f32 = value.parse()?;
            Ok(v.to_le_bytes().to_vec())
        }
        "i64" | "u64" | "long" | "qword" => {
            let v: u64 = if value.starts_with("0x") {
                u64::from_str_radix(&value[2..], 16)?
            } else { value.parse()? };
            Ok(v.to_le_bytes().to_vec())
        }
        "f64" | "double" => {
            let v: f64 = value.parse()?;
            Ok(v.to_le_bytes().to_vec())
        }
        _ => {
            // Treat as raw hex bytes (space-separated)
            let hex = value.replace(" ", "");
            let mut bytes = Vec::new();
            for i in (0..hex.len()).step_by(2) {
                if i + 1 >= hex.len() { break; }
                bytes.push(u8::from_str_radix(&hex[i..i + 2], 16)?);
            }
            Ok(bytes)
        }
    }
}
