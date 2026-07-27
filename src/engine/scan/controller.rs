//! Scan controller: orchestrates memory region enumeration and parallel scanning.
//!
//! Reference: CE's memscan.pas — TScanController.FirstScan / NextScan
//!
//! Sessions are persisted to disk via JSON in %LOCALAPPDATA%\ce\sessions\{pid}.json

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use comfy_table::Table;
use rayon::prelude::*;

use crate::engine::process;
use crate::engine::scan::types::{ScanCompareMode, ScanResult, ValueType};
use crate::engine::scan::worker;

/// Global scan results for next scan iteration
static SCAN_RESULTS: std::sync::LazyLock<Mutex<Vec<ScanResult>>> =
    std::sync::LazyLock::new(|| Mutex::new(Vec::new()));

/// Global scan count
static SCAN_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Global flag: persistence enabled
static USE_PERSISTENCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

// ─── Session Persistence ──────────────────────────────────────────────────────

/// Get session file path for a PID
fn session_path(pid: u32) -> PathBuf {
    let dir = std::env::var("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("ce").join("sessions"))
        .unwrap_or_else(|_| PathBuf::from("sessions"));
    let _ = fs::create_dir_all(&dir);
    dir.join(format!("{}.json", pid))
}

/// Save current scan results to session file
fn save_session() -> Result<()> {
    if !USE_PERSISTENCE.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    let pid = process::get_attached()
        .map(|a| a.pid)
        .or_else(process::load_session_pid);
    if let Some(pid) = pid {
        let path = session_path(pid);
        let results = match SCAN_RESULTS.lock() {
            Ok(g) => g.clone(),
            Err(_) => return Ok(()),
        };
        let data = serde_json::to_string(&results)?;
        fs::write(&path, &data).with_context(|| format!("Failed to write session: {:?}", path))?;
        log::debug!("Session saved: {:?} ({} results)", path, results.len());
    }
    Ok(())
}

/// Load scan results from session file into SCAN_RESULTS
fn load_session() -> Result<()> {
    if !USE_PERSISTENCE.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    let pid = process::get_attached()
        .map(|a| a.pid)
        .or_else(process::load_session_pid);
    if let Some(pid) = pid {
        let path = session_path(pid);
        if !path.exists() {
            return Ok(());
        }
        let data = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read session: {:?}", path))?;
        let results: Vec<ScanResult> = serde_json::from_str(&data)?;
        let count = results.len();
        match SCAN_RESULTS.lock() {
            Ok(mut g) => *g = results,
            Err(e) => bail!("Lock poisoned: {}", e),
        }
        log::debug!("Session loaded: {:?} ({} results)", path, count);
    }
    Ok(())
}

/// Public AOB scan with optional region — used by Auto Assembler executor
pub fn aob_scan_internal(pattern: &str, region: Option<(usize, usize)>) -> Result<Vec<ScanResult>> {
    use crate::engine::scan::worker::{parse_aob_pattern, scan_aob};

    let aob = parse_aob_pattern(pattern)
        .map_err(|e| anyhow::anyhow!("{}", e))?;

    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let regions = if let Some(r) = region {
        vec![r]
    } else {
        enumerate_regions(h)?
    };

    let mut results = Vec::new();
    for &(start, end) in &regions {
        if results.len() >= 10 { break; }
        let region_size = end.saturating_sub(start);
        if region_size < aob.len() { continue; }

        let chunk_size = 65536;
        let mut offset = 0usize;
        while offset < region_size {
            let read_size = (chunk_size + aob.len()).min(region_size - offset);
            let addr = start + offset;
            let buffer = match process::get_handle() {
                Some(h) => {
                    let mut buf = vec![0u8; read_size];
                    let mut bytes_read: usize = 0;
                    unsafe {
                        let _ = windows::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                            h, addr as *const _, buf.as_mut_ptr() as *mut _,
                            buf.len(), Some(&mut bytes_read),
                        );
                    }
                    if bytes_read == 0 { offset += chunk_size; continue; }
                    buf.truncate(bytes_read);
                    buf
                }
                None => break,
            };
            let matches = scan_aob(&buffer, addr, &aob);
            results.extend(matches);
            if results.len() >= 10 { break; }
            offset += chunk_size;
        }
    }
    Ok(results)
}

/// Save scan results from scanner DLL for cross-process next_scan
pub fn save_scanner_results(results: &[ScanResult]) -> Result<()> {
    match SCAN_RESULTS.lock() {
        Ok(mut guard) => *guard = results.to_vec(),
        Err(e) => bail!("Lock poisoned: {}", e),
    }
    SCAN_COUNT.store(1, std::sync::atomic::Ordering::SeqCst);
    let _ = save_session();
    Ok(())
}

/// Get current scan results (for scanner DLL next_scan)
pub fn get_scan_results() -> Vec<ScanResult> {
    // Try memory first, then disk
    match SCAN_RESULTS.lock() {
        Ok(g) => {
            if !g.is_empty() { return g.clone(); }
        }
        Err(_) => {}
    }
    let _ = load_session();
    match SCAN_RESULTS.lock() {
        Ok(g) => g.clone(),
        Err(_) => vec![],
    }
}

/// Clear the session file for the currently attached PID
pub fn reset_session() -> Result<()> {
    if let Some(attached) = process::get_attached() {
        let path = session_path(attached.pid);
        if path.exists() {
            fs::remove_file(&path)?;
        }
        match SCAN_RESULTS.lock() {
            Ok(mut g) => *g = Vec::new(),
            Err(_) => {}
        }
        SCAN_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
        println!("Scan session reset for PID {}", attached.pid);
    }
    Ok(())
}

/// Run an "unknown initial value" scan — capture all memory values
pub fn first_scan_unknown(vtype: &ValueType) -> Result<()> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let is_64bit = process::get_attached()
        .map(|a| a.is_64bit)
        .unwrap_or(true);

    let value_size = vtype.size(is_64bit).max(1);
    let regions = enumerate_regions(h)?;

    println!(
        "Unknown initial scan: {} regions, {} bytes per value...",
        regions.len(), value_size
    );

    let raw_handle = h.0 as usize;

    // Sequential scan with generous global result cap
    let max_total = 3_000_000usize;
    let mut results: Vec<ScanResult> = Vec::with_capacity(max_total);

    for &(start, end) in &regions {
        if results.len() >= max_total { break; }
        if let Ok(mut rgn) = unknown_scan_region(raw_handle, start, end, value_size, vtype) {
            let remaining = max_total.saturating_sub(results.len());
            if rgn.len() > remaining {
                rgn.truncate(remaining);
            }
            results.extend(rgn);
        }
    }

    match SCAN_RESULTS.lock() {
        Ok(mut guard) => *guard = results.clone(),
        Err(e) => bail!("Failed to store scan results: {}", e),
    }
    SCAN_COUNT.store(1, std::sync::atomic::Ordering::SeqCst);
    let _ = save_session();

    println!("Captured {} addresses.", results.len());
    Ok(())
}

/// Scan a region capturing all addresses
fn unknown_scan_region(_raw_handle: usize, start: usize, end: usize, value_size: usize, vtype: &ValueType) -> Result<Vec<ScanResult>> {
    let region_size = end.saturating_sub(start);
    if region_size < value_size { return Ok(vec![]); }

    let chunk_size = 524288; // 512KB
    let mut offset = 0usize;
    let mut results = Vec::with_capacity(65536);

    let region_size = region_size.min(16 * 1024 * 1024); // cap at 16MB per region
    'outer: while offset < region_size {
        let read_size = (chunk_size + value_size).min(region_size - offset);
        let addr = start + offset;

        let buffer = match process::get_handle() {
            Some(h) => {
                let mut buf = vec![0u8; read_size];
                let mut bytes_read: usize = 0;
                let result = unsafe {
                    windows::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                        h, addr as *const _, buf.as_mut_ptr() as *mut _,
                        buf.len(), Some(&mut bytes_read),
                    )
                };
                if result.is_err() { offset += chunk_size; continue; }
                buf.truncate(bytes_read);
                buf
            }
            None => break,
        };
        if buffer.is_empty() { offset += chunk_size; continue; }

        let end_pos = buffer.len().saturating_sub(value_size) + 1;
        for i in (0..end_pos).step_by(1) {
            if results.len() >= 500_000 {
                break 'outer;
            }
            results.push(ScanResult::new(
                addr + i,
                buffer[i..i + value_size].to_vec(),
                *vtype,
            ));
        }
        offset += chunk_size;
    }
    Ok(results)
}

/// Run the first exact-value scan across memory regions
pub fn first_scan_exact(
    value: &str,
    vtype: &ValueType,
    region: Option<(usize, usize)>,
) -> Result<()> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let is_64bit = process::get_attached()
        .map(|a| a.is_64bit)
        .unwrap_or(true);

    let target_bytes = parse_scan_value(value, vtype, is_64bit)?;
    let value_size = if vtype.size(is_64bit) > 0 {
        vtype.size(is_64bit)
    } else {
        match vtype {
            ValueType::Bytes => target_bytes.len(),
            ValueType::String => target_bytes.len() - 1,
            ValueType::UnicodeString => target_bytes.len() - 2,
            _ => target_bytes.len(),
        }
    };

    // Enumerate memory regions
    let regions = if let Some((start, end)) = region {
        vec![(start, end)]
    } else {
        enumerate_regions(h)?
    };

    println!(
        "Scanning {} memory regions for {} value '{}' ({} bytes)...",
        regions.len(),
        vtype,
        value,
        value_size,
    );

    let total_memory: usize = regions.iter().map(|(s, e)| e - s).sum();
    println!(
        "Total scannable memory: {:.2} MB",
        total_memory as f64 / 1024.0 / 1024.0
    );

    // Convert HANDLE to raw value for Send+Sync across threads
    let raw_handle = h.0 as usize;

    // Parallel scan across all regions
    let results: Vec<ScanResult> = regions
        .par_iter()
        .flat_map(|&(start, end)| {
            scan_region(raw_handle, start, end, &target_bytes, vtype, is_64bit, value_size)
                .unwrap_or_default()
        })
        .collect();

    // Store for next scan
    match SCAN_RESULTS.lock() {
        Ok(mut guard) => *guard = results.clone(),
        Err(e) => bail!("Failed to acquire scan results lock: {}", e),
    }
    SCAN_COUNT.store(1, std::sync::atomic::Ordering::SeqCst);

    // Persist to disk
    let _ = save_session();

    // Display results
    display_results(&results, vtype, is_64bit, 1)?;
    Ok(())
}

/// Parse a ValueBetween pair like "90..100" or "90 100"
fn parse_between_pair(value: &str, vtype: &ValueType, is_64bit: bool) -> Result<Vec<u8>> {
    let (min_str, max_str) = if let Some((a, b)) = value.split_once("..") {
        (a.trim(), b.trim())
    } else if let Some((a, b)) = value.split_once(' ') {
        (a.trim(), b.trim())
    } else {
        bail!("ValueBetween requires two values like '90..100' or '90 100', got '{}'", value);
    };
    let min_bytes = parse_scan_value(min_str, vtype, is_64bit)?;
    let max_bytes = parse_scan_value(max_str, vtype, is_64bit)?;
    if min_bytes.len() != max_bytes.len() {
        bail!("ValueBetween: min and max must have same type ({} vs {} bytes)", min_bytes.len(), max_bytes.len());
    }
    // Concatenate: [min_bytes][max_bytes]
    let mut combined = min_bytes;
    combined.extend(max_bytes);
    Ok(combined)
}

/// Run a next scan on existing results.
/// Uses page-aligned batch reads: groups addresses by 4KB page,
/// reads the entire page once, then extracts individual values.
pub fn next_scan(
    mode: ScanCompareMode,
    value: Option<&str>,
    vtype: Option<&ValueType>,
) -> Result<()> {
    let _h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let is_64bit = process::get_attached()
        .map(|a| a.is_64bit)
        .unwrap_or(true);

    // Try loading from disk if memory is empty (cross-process session)
    {
        let in_memory = match SCAN_RESULTS.lock() {
            Ok(g) => g.is_empty(),
            Err(_) => true,
        };
        if in_memory {
            let _ = load_session();
        }
    }

    let prev_results = match SCAN_RESULTS.lock() {
        Ok(guard) => guard.clone(),
        Err(e) => bail!("Failed to acquire scan results lock: {}", e),
    };

    if prev_results.is_empty() {
        bail!("No previous scan results. Run 'scan exact' first.");
    }

    let prev_count = prev_results.len();

    let actual_vtype = vtype
        .copied()
        .or_else(|| prev_results.first().map(|r| r.vtype))
        .unwrap_or(ValueType::I32);

    let value_size = actual_vtype.size(is_64bit).max(1);

    // Parse comparison value, with special handling for ValueBetween
    let compare_bytes: Option<Vec<u8>> = if let Some(val_str) = value {
        Some(match mode {
            ScanCompareMode::ValueBetween => parse_between_pair(val_str, &actual_vtype, is_64bit)?,
            _ => parse_scan_value(val_str, &actual_vtype, is_64bit)?,
        })
    } else {
        None
    };

    let scan_num = SCAN_COUNT
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;

    println!(
        "Next scan #{}: {} on {} addresses...",
        scan_num, mode, prev_count
    );

    // ── Batch read optimization: works only for integer types ──
    // Float/binary types fall back to per-address reads
    let use_batch = matches!(actual_vtype,
        ValueType::I8 | ValueType::U8 | ValueType::I16 | ValueType::U16
        | ValueType::I32 | ValueType::U32 | ValueType::I64 | ValueType::U64
    );

    const PAGE_SIZE: usize = 4096;
    let total_pages: usize;

    let new_results: Vec<ScanResult> = if use_batch {
        // Group addresses by 4KB page for batch ReadProcessMemory
        let mut page_groups: std::collections::HashMap<usize, Vec<(usize, usize, ValueType, Vec<u8>)>> =
            std::collections::HashMap::new();
        for (i, prev) in prev_results.iter().enumerate() {
            let page = prev.address / PAGE_SIZE;
            page_groups.entry(page).or_default().push((
                i, prev.address, prev.vtype, prev.raw_bytes.clone()
            ));
        }
        total_pages = page_groups.len();

        let batch_entries: Vec<_> = page_groups.into_iter().collect();
        batch_entries
            .par_chunks(64)
            .flat_map(|batch| {
                let mut local = Vec::new();
                for (page, entries) in batch {
                    let page_base = page * PAGE_SIZE;
                    let page_data = match crate::engine::memory::read_raw(page_base, PAGE_SIZE) {
                        Ok(data) => data,
                        Err(_) => {
                            for (_idx, addr, vtype, old_bytes) in entries {
                                if let Ok(bytes) = crate::engine::memory::read_raw(*addr, vtype.size(true).max(1)) {
                                    if worker::compare_value(old_bytes, &bytes, mode, compare_bytes.as_deref()) {
                                        local.push(ScanResult::new(*addr, bytes, *vtype));
                                    }
                                }
                            }
                            continue;
                        }
                    };
                    for (_idx, addr, vtype, old_bytes) in entries {
                        let offset = addr - page_base;
                        let vs = vtype.size(true).max(1);
                        if offset + vs > page_data.len() { continue; }
                        let current_bytes = &page_data[offset..offset + vs];
                        if worker::compare_value(old_bytes, current_bytes, mode, compare_bytes.as_deref()) {
                            local.push(ScanResult::new(*addr, current_bytes.to_vec(), *vtype));
                        }
                    }
                }
                local
            })
            .collect()
    } else {
        // Per-address read for float/binary/string types
        total_pages = prev_results.len();
        let chunk_size = 4096usize.max(1);
        prev_results
            .par_chunks(chunk_size)
            .flat_map(|chunk| {
                let mut local = Vec::new();
                for prev in chunk {
                    if let Ok(bytes) = crate::engine::memory::read_raw(prev.address, prev.vtype.size(is_64bit).max(1)) {
                        if worker::compare_value(&prev.raw_bytes, &bytes, mode, compare_bytes.as_deref()) {
                            local.push(ScanResult::new(prev.address, bytes, prev.vtype));
                        }
                    }
                }
                local
            })
            .collect()
    };

    let new_count = new_results.len();

    // Store new results
    match SCAN_RESULTS.lock() {
        Ok(mut guard) => *guard = new_results.clone(),
        Err(e) => bail!("Failed to acquire scan results lock: {}", e),
    }

    // Persist to disk
    let _ = save_session();

    println!(
        "Found {} results (filtered from {})",
        new_count,
        prev_count
    );

    display_results(&new_results, &actual_vtype, is_64bit, scan_num)?;
    Ok(())
}

/// String scan — search for ASCII or UTF-16 text in memory
pub fn scan_string(text: &str, is_unicode: bool) -> Result<()> {
    let h = process::get_handle().context("No process attached")?;
    let regions = enumerate_regions(h)?;
    let target_bytes: Vec<u8> = if is_unicode {
        text.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    } else {
        text.as_bytes().to_vec()
    };

    println!("Scanning {} regions for {} \"{}\" ({} bytes)...",
        regions.len(), if is_unicode { "UTF-16" } else { "ASCII" }, text, target_bytes.len());

    let mut results: Vec<ScanResult> = Vec::new();
    let max_results = 500;

    for &(start, end) in &regions {
        if results.len() >= max_results { break; }
        let region_size = end.saturating_sub(start);
        if region_size < target_bytes.len() { continue; }
        let chunk_size = 65536;
        let mut offset = 0usize;

        while offset < region_size && results.len() < max_results {
            let read_size = (chunk_size + target_bytes.len()).min(region_size - offset);
            let addr = start + offset;
            let buffer = match process::get_handle() {
                Some(h) => {
                    let mut buf = vec![0u8; read_size];
                    let mut bytes_read: usize = 0;
                    unsafe {
                        let _ = windows::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                            h, addr as *const _, buf.as_mut_ptr() as *mut _, buf.len(), Some(&mut bytes_read),
                        );
                    }
                    if bytes_read == 0 { offset += chunk_size; continue; }
                    buf.truncate(bytes_read);
                    buf
                }
                None => break,
            };

            let scan_end = buffer.len().saturating_sub(target_bytes.len()) + 1;
            for i in 0..scan_end {
                if buffer[i..i + target_bytes.len()] == target_bytes[..] {
                    results.push(ScanResult {
                        address: addr + i,
                        raw_bytes: buffer[i..i + target_bytes.len()].to_vec(),
                        vtype: if is_unicode { ValueType::UnicodeString } else { ValueType::String },
                    });
                    if results.len() >= max_results { break; }
                }
            }
            offset += chunk_size;
        }
    }

    // Save for next scan
    match SCAN_RESULTS.lock() {
        Ok(mut g) => *g = results.clone(),
        Err(_) => {}
    }
    SCAN_COUNT.store(1, std::sync::atomic::Ordering::SeqCst);
    let _ = save_session();

    display_string_results(&results, text);
    Ok(())
}

fn display_string_results(results: &[ScanResult], _text: &str) {
    if results.is_empty() {
        println!("No string matches found.");
        return;
    }
    let mut table = comfy_table::Table::new();
    table.set_header(vec!["#", "Address", "Preview"]);
    let limit = results.len().min(100);
    for (i, r) in results[..limit].iter().enumerate() {
        let preview: String = r.raw_bytes.iter()
            .take(40)
            .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
            .collect();
        table.add_row(vec![(i + 1).to_string(), format!("0x{:X}", r.address), preview]);
    }
    println!("{}", table);
    if results.len() > limit { println!("... and {} more", results.len() - limit); }
    println!("Total: {} string matches", results.len());
}

/// "All" type scan — scan one value against byte/2byte/4byte/8byte/float/double
pub fn scan_all_types(value: &str) -> Result<()> {
    let h = process::get_handle().context("No process attached")?;

    // Parse value as multiple representations
    let v_i32: i32 = value.parse().unwrap_or(0);
    let v_u64: u64 = value.parse().unwrap_or(0);
    let v_f32: f32 = value.parse().unwrap_or(0.0);
    let v_f64: f64 = value.parse().unwrap_or(0.0);

    // Build scan targets for each type
    let targets: Vec<(&str, Vec<u8>)> = vec![
        ("byte", vec![v_i32 as u8]),
        // 2byte, 4byte, 8byte use same value in different widths
        ("2bytes", (v_i32 as u16).to_le_bytes().to_vec()),
        ("4bytes", v_i32.to_le_bytes().to_vec()),
        ("8bytes", v_u64.to_le_bytes().to_vec()),
        ("float", v_f32.to_le_bytes().to_vec()),
        ("double", v_f64.to_le_bytes().to_vec()),
    ];

    let regions = enumerate_regions(h)?;
    let mut all_results: std::collections::HashMap<String, Vec<ScanResult>> = std::collections::HashMap::new();

    for (type_name, target) in &targets {
        let mut results = Vec::new();
        let value_size = target.len();
        let max_results = 200;

        for &(start, end) in &regions {
            if results.len() >= max_results { break; }
            let region_size = end.saturating_sub(start);
            if region_size < value_size { continue; }
            let chunk_size = 65536;
            let mut offset = 0usize;

            while offset < region_size && results.len() < max_results {
                let read_size = (chunk_size + value_size).min(region_size - offset);
                let addr = start + offset;
                let buffer = match process::get_handle() {
                    Some(h) => {
                        let mut buf = vec![0u8; read_size];
                        let mut bytes_read: usize = 0;
                        unsafe {
                            let _ = windows::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                                h, addr as *const _, buf.as_mut_ptr() as *mut _, buf.len(), Some(&mut bytes_read),
                            );
                        }
                        if bytes_read == 0 { offset += chunk_size; continue; }
                        buf.truncate(bytes_read);
                        buf
                    }
                    None => break,
                };

                let scan_end = buffer.len().saturating_sub(value_size) + 1;
                for i in 0..scan_end {
                    if buffer[i..i + value_size] == target[..] {
                        results.push(ScanResult {
                            address: addr + i,
                            raw_bytes: target.clone(),
                            vtype: ValueType::I32,
                        });
                        if results.len() >= max_results { break; }
                    }
                }
                offset += chunk_size;
            }
        }
        all_results.insert(type_name.to_string(), results);
    }

    // Display summary
    println!("All-type scan for value: {}", value);
    let mut table = comfy_table::Table::new();
    table.set_header(vec!["Type", "Matches"]);
    for (tn, r) in &all_results {
        table.add_row(vec![tn.to_string(), format!("{}", r.len())]);
    }
    println!("{}", table);

    // Show top matches for each type
    for (tn, r) in &all_results {
        if r.is_empty() { continue; }
        println!("\n[{}] {} matches:", tn, r.len());
        let limit = r.len().min(5);
        for i in 0..limit {
            let raw = crate::engine::memory::read_raw(r[i].address, 8).unwrap_or_default();
            let hex = raw.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
            println!("  0x{:X} → {}", r[i].address, hex);
        }
    }

    Ok(())
}

/// Public wrapper for pointer chain scanner
pub fn enumerate_regions_public(
    process_handle: windows::Win32::Foundation::HANDLE,
) -> Result<Vec<(usize, usize)>> {
    enumerate_regions(process_handle)
}

/// Enumerate all readable committed memory regions via VirtualQueryEx
fn enumerate_regions(process_handle: windows::Win32::Foundation::HANDLE) -> Result<Vec<(usize, usize)>> {
    use windows::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_MAPPED,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_READONLY, PAGE_READWRITE,
        PAGE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    };

    let mut regions = Vec::new();
    let mut address: usize = 0;

    #[cfg(target_pointer_width = "64")]
    let max_addr: usize = 0x7FFFFFFFFFFF;
    #[cfg(not(target_pointer_width = "64"))]
    let max_addr: usize = 0x7FFFFFFF;

    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();

        let result = unsafe {
            VirtualQueryEx(
                process_handle,
                Some(address as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };

        if result == 0 {
            address = address.saturating_add(0x10000);
            if address >= max_addr {
                break;
            }
            continue;
        }

        let base = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;

        let state = mbi.State.0;
        let protect = mbi.Protect.0;

        let is_committed = (state & MEM_COMMIT.0) != 0;
        let is_mapped = (state & MEM_MAPPED.0) != 0;
        let is_guard = (protect & PAGE_GUARD.0) != 0;
        let is_noaccess = (protect & PAGE_NOACCESS.0) != 0;

        if (is_committed || is_mapped) && !is_guard && !is_noaccess {
            let readable = matches!(
                mbi.Protect.0,
                v if v == PAGE_READONLY.0
                    || v == PAGE_READWRITE.0
                    || v == PAGE_WRITECOPY.0
                    || v == PAGE_EXECUTE_READ.0
                    || v == PAGE_EXECUTE_READWRITE.0
            );

            if readable {
                regions.push((base, base.saturating_add(size)));
            }
        }

        address = base.saturating_add(size);
        if address >= max_addr {
            break;
        }
    }

    Ok(regions)
}

/// Scan a single memory region for matching values
fn scan_region(
    _raw_handle: usize,
    start: usize,
    end: usize,
    target: &[u8],
    vtype: &ValueType,
    _is_64bit: bool,
    value_size: usize,
) -> Result<Vec<ScanResult>> {
    let region_size = end.saturating_sub(start);
    if region_size == 0 || target.is_empty() {
        return Ok(vec![]);
    }

    // Read the entire region in chunks
    let chunk_size = 1024 * 1024; // 1MB read chunks
    let mut offset = 0usize;
    let mut results = Vec::new();

    while offset < region_size {
        let read_size = chunk_size.min(region_size - offset);
        let addr = start + offset;

        // Reopen handle for each thread
        let buffer = match process::get_handle() {
            Some(h) => {
                let mut buf = vec![0u8; read_size];
                let mut bytes_read: usize = 0;
                let result = unsafe {
                    windows::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                        h,
                        addr as *const _,
                        buf.as_mut_ptr() as *mut _,
                        buf.len(),
                        Some(&mut bytes_read),
                    )
                };
                if result.is_err() {
                    offset += chunk_size;
                    continue;
                }
                buf.truncate(bytes_read);
                buf
            }
            None => {
                offset += chunk_size;
                continue;
            }
        };

        if buffer.is_empty() {
            offset += chunk_size;
            continue;
        }

        let scan_results = worker::scan_buffer(
            &buffer,
            addr,
            target,
            value_size,
            vtype,
        );

        results.extend(scan_results);
        offset += read_size;
    }

    Ok(results)
}

/// Parse scan value string into bytes
fn parse_scan_value(value: &str, vtype: &ValueType, is_64bit: bool) -> Result<Vec<u8>> {
    crate::engine::memory::parse_scan_value(value, vtype, is_64bit)
}

/// Run an AOB (Array of Bytes) pattern scan
pub fn aob_scan(pattern: &str, region: Option<(usize, usize)>) -> Result<()> {
    use crate::engine::scan::worker::parse_aob_pattern;

    let aob = parse_aob_pattern(pattern)
        .map_err(|e| anyhow::anyhow!("{}", e))?;

    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let _is_64bit = process::get_attached()
        .map(|a| a.is_64bit)
        .unwrap_or(true);

    // Enumerate memory regions
    let regions = if let Some((start, end)) = region {
        vec![(start, end)]
    } else {
        enumerate_regions(h)?
    };

    println!(
        "AOB scan: \"{}\" ({} bytes) across {} regions...",
        pattern,
        aob.len(),
        regions.len()
    );

    // Use same handle approach as first_scan_exact
    let raw_handle = h.0 as usize;

    let results: Vec<ScanResult> = regions
        .par_iter()
        .flat_map(|&(start, end)| {
            aob_scan_region(raw_handle, start, end, &aob)
                .unwrap_or_default()
        })
        .collect();

    // Store for potential next scan
    match SCAN_RESULTS.lock() {
        Ok(mut guard) => *guard = results.clone(),
        Err(e) => bail!("Failed to acquire scan results lock: {}", e),
    }
    SCAN_COUNT.store(1, std::sync::atomic::Ordering::SeqCst);

    if results.is_empty() {
        println!("No AOB matches found.");
    } else {
        let mut table = Table::new();
        table.set_header(vec!["#", "Address", "Bytes"]);
        let limit = results.len().min(100);
        for (i, r) in results[..limit].iter().enumerate() {
            let hex = r.raw_bytes.iter()
                .map(|b| format!("{:02X}", b))
                .collect::<Vec<_>>().join(" ");
            table.add_row(vec![
                (i + 1).to_string(),
                format!("0x{:X}", r.address),
                hex,
            ]);
        }
        println!("{}", table);
        if results.len() > limit {
            println!("... and {} more", results.len() - limit);
        }
        println!("Total: {} AOB matches", results.len());
    }
    Ok(())
}

/// Scan a single region for AOB
fn aob_scan_region(
    _raw_handle: usize,
    start: usize,
    end: usize,
    pattern: &[crate::engine::scan::worker::AobByte],
) -> Result<Vec<ScanResult>> {
    use crate::engine::scan::worker::scan_aob;

    let region_size = end.saturating_sub(start);
    if region_size < pattern.len() {
        return Ok(vec![]);
    }

    let chunk_size = 1024 * 1024; // 1MB
    let mut offset = 0usize;
    let mut results = Vec::new();
    let overlap = pattern.len(); // overlap to catch cross-chunk matches

    while offset < region_size {
        let read_size = (chunk_size + overlap).min(region_size - offset);
        let addr = start + offset;

        let buffer = match process::get_handle() {
            Some(h) => {
                let mut buf = vec![0u8; read_size];
                let mut bytes_read: usize = 0;
                let result = unsafe {
                    windows::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                        h, addr as *const _, buf.as_mut_ptr() as *mut _,
                        buf.len(), Some(&mut bytes_read),
                    )
                };
                if result.is_err() { offset += chunk_size; continue; }
                buf.truncate(bytes_read);
                buf
            }
            None => { offset += chunk_size; continue; }
        };

        if buffer.is_empty() { offset += chunk_size; continue; }

        let matches = scan_aob(&buffer, addr, pattern);
        results.extend(matches);
        offset += chunk_size;
    }

    Ok(results)
}

/// Display scan results in a table
fn display_results(
    results: &[ScanResult],
    vtype: &ValueType,
    is_64bit: bool,
    scan_num: usize,
) -> Result<()> {
    if results.is_empty() {
        println!("No results found.");
        return Ok(());
    }

    let display_limit = results.len().min(100);
    let mut table = Table::new();
    table.set_header(vec![
        "Scan#",
        "Address",
        "Value",
        "Type",
    ]);

    for r in &results[..display_limit] {
        let formatted = crate::engine::memory::format_value(&r.raw_bytes, vtype, is_64bit);
        table.add_row(vec![
            scan_num.to_string(),
            format!("0x{:X}", r.address),
            formatted,
            vtype.to_string(),
        ]);
    }

    println!("{}", table);

    if results.len() > display_limit {
        println!(
            "... and {} more results (showing first {})",
            results.len() - display_limit,
            display_limit
        );
    }

    println!("Total: {} results", results.len());
    Ok(())
}
