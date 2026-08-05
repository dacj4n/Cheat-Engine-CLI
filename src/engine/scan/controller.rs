//! Scan controller: orchestrates memory region enumeration and parallel scanning.
//!
//! Reference: CE's memscan.pas — TScanController.FirstScan / NextScan
//!

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

use crate::engine::context::{Engine, Session};
use crate::engine::process;
use crate::engine::scan::types::{
    ScanCompareMode, ScanMetadata, ScanResult, ScanSession, ValueType, SCAN_SESSION_SCHEMA_VERSION,
};
use crate::engine::scan::worker;
use crate::storage::scan_store::{
    GenerationSpec, GenerationWriter, ScanManifest, ScanParameters, ScanRange, ScanStore,
};

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub scan_id: String,
    pub generation: usize,
    pub operation: String,
    pub previous_matches: Option<u64>,
    pub matches: u64,
    pub metadata: ScanMetadata,
}

#[derive(Debug, Clone)]
pub struct ScanPage {
    pub results: Vec<ScanResult>,
    pub total: u64,
}

fn active_session(engine: &Engine) -> Result<std::sync::Arc<Session>> {
    engine
        .active_session()?
        .context("No process attached. Use 'attach PID' first.")
}

fn load_session(owner: &Session) -> Result<()> {
    let identity = owner.target().identity();
    let store = ScanStore::from_state_dir();
    let Some(manifest) = store.active_manifest(&identity)? else {
        return Ok(());
    };
    let scan = session_from_manifest(&manifest)?;
    owner.replace_scan(scan)?;
    Ok(())
}

fn begin_generation(
    owner: &Session,
    metadata: ScanMetadata,
    scan_number: usize,
    operation: &str,
    value_type: ValueType,
    value_size: usize,
) -> Result<GenerationWriter> {
    let identity = owner.target().identity();
    let store = ScanStore::from_state_dir();
    let scan_id = if scan_number == 1 {
        store.create_scan_id(&identity)?
    } else {
        scan_session(owner)?
            .scan_id
            .context("Current scan has no scan ID; run 'scan reset' and rescan")?
    };
    store.begin_generation(GenerationSpec {
        scan_id,
        identity,
        generation: scan_number as u64,
        value_type,
        value_size,
        operation: operation.to_string(),
        metadata,
    })
}

fn finish_generation(
    owner: &Session,
    mut writer: GenerationWriter,
    metadata: ScanMetadata,
) -> Result<ScanManifest> {
    writer.set_metadata(metadata);
    let manifest = writer.commit()?;
    owner.replace_scan(session_from_manifest(&manifest)?)?;
    Ok(manifest)
}

fn session_from_manifest(manifest: &ScanManifest) -> Result<ScanSession> {
    Ok(ScanSession {
        schema_version: SCAN_SESSION_SCHEMA_VERSION,
        scan_id: Some(manifest.scan_id.clone()),
        target_pid: manifest.target.pid,
        target_creation_time: Some(manifest.target.creation_time),
        target_image_path: Some(manifest.target.normalized_image_path.clone()),
        target_is_64bit: Some(manifest.target.is_64bit),
        target_pointer_width: Some(manifest.target.pointer_width),
        scan_number: usize::try_from(manifest.generation)?,
        result_count: manifest.result_count,
        value_type: Some(manifest.value_type),
        value_size: manifest.value_size as usize,
        results: Vec::new(),
        metadata: manifest.metadata.clone(),
    })
}

fn scan_session(owner: &Session) -> Result<ScanSession> {
    let in_memory = owner.scan_snapshot()?;
    if in_memory.scan_number > 0 {
        return Ok(in_memory);
    }
    load_session(owner)?;
    owner.scan_snapshot()
}

/// Get current scan results.
pub fn get_scan_results(engine: &Engine) -> Vec<ScanResult> {
    get_scan_manifest(engine)
        .and_then(|manifest| ScanStore::from_state_dir().read_all(&manifest))
        .unwrap_or_else(|error| {
            log::warn!("Failed to load scan session: {error:#}");
            Vec::new()
        })
}

pub fn get_scan_session(engine: &Engine) -> Result<ScanSession> {
    let owner = active_session(engine)?;
    scan_session(&owner)
}

pub fn get_scan_page(engine: &Engine, offset: u64, limit: usize) -> Result<ScanPage> {
    let owner = active_session(engine)?;
    let identity = owner.target().identity();
    let store = ScanStore::from_state_dir();
    let manifest = store
        .active_manifest(&identity)?
        .context("No previous scan results. Run 'scan exact' first")?;
    Ok(ScanPage {
        results: store.read_page(&manifest, offset, limit)?,
        total: manifest.result_count,
    })
}

pub fn get_scan_manifest(engine: &Engine) -> Result<ScanManifest> {
    let owner = active_session(engine)?;
    ScanStore::from_state_dir()
        .active_manifest(&owner.target().identity())?
        .context("No previous scan results. Run 'scan exact' first")
}

pub fn reset_session(engine: &Engine) -> Result<()> {
    if engine.active_target()?.is_some() {
        let owner = active_session(engine)?;
        ScanStore::from_state_dir().reset_active(&owner.target().identity())?;
        owner.reset_scan()?;
    }
    Ok(())
}

pub fn undo_scan(engine: &Engine) -> Result<ScanSummary> {
    let owner = active_session(engine)?;
    let identity = owner.target().identity();
    let store = ScanStore::from_state_dir();
    let current = store
        .active_manifest(&identity)?
        .context("No previous scan results. Run 'scan exact' first")?;
    let manifest = store.undo_active(&identity)?;
    owner.replace_scan(session_from_manifest(&manifest)?)?;
    Ok(ScanSummary {
        scan_id: manifest.scan_id.clone(),
        generation: usize::try_from(manifest.generation)?,
        operation: "undo".to_string(),
        previous_matches: Some(current.result_count),
        matches: manifest.result_count,
        metadata: manifest.metadata,
    })
}

/// Run an "unknown initial value" scan — capture all memory values
pub fn first_scan_unknown(engine: &Engine, vtype: &ValueType) -> Result<ScanSummary> {
    first_scan_unknown_in(engine, vtype, None)
}

/// Run an "unknown initial value" scan over an optional bounded region.
pub fn first_scan_unknown_in(
    engine: &Engine,
    vtype: &ValueType,
    region: Option<(usize, usize)>,
) -> Result<ScanSummary> {
    first_scan_unknown_with_filters(engine, vtype, region, false, false)
}

/// Run an unknown initial-value scan with optional page protection filters.
pub fn first_scan_unknown_with_filters(
    engine: &Engine,
    vtype: &ValueType,
    region: Option<(usize, usize)>,
    writable: bool,
    executable: bool,
) -> Result<ScanSummary> {
    let interrupt_generation = crate::interrupt::generation();
    let owner = active_session(engine)?;
    let target = owner.target();
    let is_64bit = target.info().is_64bit;

    let value_size = vtype.size(is_64bit).max(1);
    let regions = enumerate_regions_with_protection(&target, region, writable, executable)?;

    let mut metadata = ScanMetadata {
        complete: true,
        truncated: false,
        total_regions: regions.len(),
        scanned_regions: 0,
        skipped_regions: 0,
        error_count: 0,
        result_limit: None,
        total_bytes: total_region_bytes(&regions),
        scanned_bytes: 0,
        skipped_bytes: 0,
        alignment: 1,
    };
    let operation = format!("unknown:{vtype}");
    let mut writer = begin_generation(&owner, metadata.clone(), 1, &operation, *vtype, value_size)?;
    writer.set_parameters(scan_parameters_with_filters(
        "unknown", None, region, None, writable, executable,
    ));

    let mut progress = ScanProgress::new("unknown", metadata.total_bytes);
    for &(start, end) in &regions {
        let outcome = unknown_scan_region(
            &target,
            start,
            end,
            value_size,
            &mut writer,
            interrupt_generation,
        )?;
        metadata.error_count += outcome.error_count;
        metadata.scanned_bytes = metadata.scanned_bytes.saturating_add(outcome.scanned_bytes);
        metadata.skipped_bytes = metadata.skipped_bytes.saturating_add(outcome.skipped_bytes);
        if outcome.read_succeeded {
            metadata.scanned_regions += 1;
        } else {
            metadata.skipped_regions += 1;
        }
        progress.update(metadata.scanned_bytes, metadata.skipped_bytes);
    }
    metadata.complete = !metadata.truncated
        && metadata.error_count == 0
        && metadata.skipped_regions == 0
        && metadata.skipped_bytes == 0;

    progress.finish();
    let manifest = finish_generation(&owner, writer, metadata.clone())?;
    Ok(ScanSummary {
        scan_id: manifest.scan_id.clone(),
        generation: 1,
        operation,
        previous_matches: None,
        matches: manifest.result_count,
        metadata,
    })
}

/// Scan a region capturing all addresses
fn unknown_scan_region(
    target: &process::TargetProcess,
    start: usize,
    end: usize,
    value_size: usize,
    writer: &mut GenerationWriter,
    interrupt_generation: u64,
) -> Result<RegionScanOutcome> {
    let region_size = end.saturating_sub(start);
    if region_size < value_size {
        return Ok(RegionScanOutcome {
            read_succeeded: true,
            scanned_bytes: region_size as u64,
            ..RegionScanOutcome::default()
        });
    }

    scan_region_windows(
        target,
        start,
        end,
        512 * 1024,
        value_size.saturating_sub(1),
        interrupt_generation,
        |buffer, addr, primary_len| {
            if buffer.len() < value_size {
                return Ok(());
            }
            let end_pos = (buffer.len() - value_size + 1).min(primary_len);
            for i in 0..end_pos {
                if i % 4096 == 0 {
                    ensure_scan_not_cancelled(interrupt_generation)?;
                }
                writer.push_raw(addr + i, &buffer[i..i + value_size])?;
            }
            Ok(())
        },
    )
}

/// Run the first exact-value scan across memory regions
pub fn first_scan_exact(
    engine: &Engine,
    value: &str,
    vtype: &ValueType,
    region: Option<(usize, usize)>,
) -> Result<ScanSummary> {
    let interrupt_generation = crate::interrupt::generation();
    let owner = active_session(engine)?;
    let target = owner.target();
    let is_64bit = target.info().is_64bit;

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
    let regions = enumerate_regions(&target, region)?;

    let operation = format!("exact:{vtype}");
    let mut metadata = ScanMetadata {
        complete: true,
        truncated: false,
        total_regions: regions.len(),
        scanned_regions: 0,
        skipped_regions: 0,
        error_count: 0,
        result_limit: None,
        total_bytes: total_region_bytes(&regions),
        scanned_bytes: 0,
        skipped_bytes: 0,
        alignment: 1,
    };
    let mut writer = begin_generation(&owner, metadata.clone(), 1, &operation, *vtype, value_size)?;
    writer.set_parameters(scan_parameters("exact", Some(value), region, None));
    let mut progress = ScanProgress::new("exact", metadata.total_bytes);
    for &(start, end) in &regions {
        let outcome = scan_region(
            &target,
            ValueScanRequest {
                start,
                end,
                target_bytes: &target_bytes,
                value_type: vtype,
                value_size,
                interrupt_generation,
            },
            &mut writer,
        )?;
        metadata.error_count += outcome.error_count;
        metadata.scanned_bytes = metadata.scanned_bytes.saturating_add(outcome.scanned_bytes);
        metadata.skipped_bytes = metadata.skipped_bytes.saturating_add(outcome.skipped_bytes);
        if outcome.read_succeeded {
            metadata.scanned_regions += 1;
        } else {
            metadata.skipped_regions += 1;
        }
        progress.update(metadata.scanned_bytes, metadata.skipped_bytes);
    }
    metadata.complete =
        metadata.error_count == 0 && metadata.skipped_regions == 0 && metadata.skipped_bytes == 0;

    progress.finish();
    let manifest = finish_generation(&owner, writer, metadata.clone())?;
    Ok(ScanSummary {
        scan_id: manifest.scan_id.clone(),
        generation: 1,
        operation,
        previous_matches: None,
        matches: manifest.result_count,
        metadata,
    })
}

/// Parse a ValueBetween pair like "90..100" or "90 100"
fn parse_between_pair(value: &str, vtype: &ValueType, is_64bit: bool) -> Result<Vec<u8>> {
    let (min_str, max_str) = if let Some((a, b)) = value.split_once("..") {
        (a.trim(), b.trim())
    } else if let Some((a, b)) = value.split_once(' ') {
        (a.trim(), b.trim())
    } else {
        bail!(
            "ValueBetween requires two values like '90..100' or '90 100', got '{}'",
            value
        );
    };
    let min_bytes = parse_scan_value(min_str, vtype, is_64bit)?;
    let max_bytes = parse_scan_value(max_str, vtype, is_64bit)?;
    if min_bytes.len() != max_bytes.len() {
        bail!(
            "ValueBetween: min and max must have same type ({} vs {} bytes)",
            min_bytes.len(),
            max_bytes.len()
        );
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
    engine: &Engine,
    mode: ScanCompareMode,
    value: Option<&str>,
    vtype: Option<&ValueType>,
) -> Result<ScanSummary> {
    let interrupt_generation = crate::interrupt::generation();
    let owner = active_session(engine)?;
    let target = owner.target();
    let is_64bit = target.info().is_64bit;
    let store = ScanStore::from_state_dir();
    let previous_manifest = store
        .active_manifest(&target.identity())?
        .context("No previous scan results. Run 'scan exact' first.")?;
    if previous_manifest.result_count == 0 {
        bail!("No previous scan results. Run 'scan exact' first.");
    }
    if !previous_manifest.metadata.complete {
        bail!(
            "The previous scan is incomplete ({} skipped regions, {} read errors); reset and run a complete first scan before filtering",
            previous_manifest.metadata.skipped_regions,
            previous_manifest.metadata.error_count
        );
    }
    if vtype.is_some_and(|requested| *requested != previous_manifest.value_type) {
        bail!(
            "Next scan type must remain {} (requested {})",
            previous_manifest.value_type,
            vtype.unwrap()
        );
    }
    let actual_vtype = previous_manifest.value_type;

    // Parse comparison value, with special handling for ValueBetween
    let compare_bytes: Option<Vec<u8>> = if let Some(val_str) = value {
        Some(match mode {
            ScanCompareMode::ValueBetween => parse_between_pair(val_str, &actual_vtype, is_64bit)?,
            _ => parse_scan_value(val_str, &actual_vtype, is_64bit)?,
        })
    } else {
        None
    };

    let scan_generation = previous_manifest
        .generation
        .checked_add(1)
        .context("Scan generation overflow")?;
    let scan_num =
        usize::try_from(scan_generation).context("Scan generation exceeds host range")?;
    let operation = mode.to_string();
    let mut metadata = previous_manifest.metadata.clone();
    let value_size = previous_manifest.value_size as usize;
    let mut writer = begin_generation(
        &owner,
        metadata.clone(),
        scan_num,
        &operation,
        actual_vtype,
        value_size,
    )?;
    writer.set_parameters(ScanParameters {
        mode: Some(mode.to_string()),
        operand: value.map(str::to_string),
        region: previous_manifest.parameters.region,
        encoding: None,
        alignment: previous_manifest.parameters.alignment.max(1),
        writable: previous_manifest.parameters.writable,
        executable: previous_manifest.parameters.executable,
    });
    let mut reader = store.open_generation(&previous_manifest)?;
    let mut current_errors = 0usize;
    let filter = NextScanFilter {
        mode,
        value_type: actual_vtype,
        operand: compare_bytes.as_deref(),
        is_64bit,
        value_size,
    };
    const RESULT_BATCH_SIZE: usize = 65_536;
    while reader.remaining() > 0 {
        ensure_scan_not_cancelled(interrupt_generation)?;
        let previous = reader.read_batch(RESULT_BATCH_SIZE)?;
        current_errors = current_errors.saturating_add(filter_next_batch(
            &target,
            previous,
            &filter,
            &mut writer,
            interrupt_generation,
        )?);
    }

    let current_errors_u64 = current_errors as u64;
    metadata.error_count = current_errors;
    metadata.total_bytes = previous_manifest
        .result_count
        .saturating_mul(value_size as u64);
    metadata.skipped_bytes = current_errors_u64.saturating_mul(value_size as u64);
    metadata.scanned_bytes = metadata.total_bytes.saturating_sub(metadata.skipped_bytes);
    metadata.complete = current_errors == 0;
    metadata.truncated = false;
    metadata.result_limit = None;
    let manifest = finish_generation(&owner, writer, metadata.clone())?;
    Ok(ScanSummary {
        scan_id: manifest.scan_id.clone(),
        generation: scan_num,
        operation,
        previous_matches: Some(previous_manifest.result_count),
        matches: manifest.result_count,
        metadata,
    })
}

struct NextScanFilter<'a> {
    mode: ScanCompareMode,
    value_type: ValueType,
    operand: Option<&'a [u8]>,
    is_64bit: bool,
    value_size: usize,
}

fn filter_next_batch(
    target: &process::TargetProcess,
    previous: Vec<ScanResult>,
    filter: &NextScanFilter<'_>,
    writer: &mut GenerationWriter,
    interrupt_generation: u64,
) -> Result<usize> {
    const PAGE_SIZE: usize = 4096;
    let mut page_groups: BTreeMap<usize, Vec<ScanResult>> = BTreeMap::new();
    for result in previous {
        page_groups
            .entry(result.address / PAGE_SIZE)
            .or_default()
            .push(result);
    }

    let mut read_errors = 0usize;
    for (page, entries) in page_groups {
        ensure_scan_not_cancelled(interrupt_generation)?;
        let page_base = page
            .checked_mul(PAGE_SIZE)
            .context("Scan page address overflow")?;
        let page_data =
            crate::engine::memory::read_raw_with_target(target, page_base, PAGE_SIZE).ok();
        for (index, previous) in entries.into_iter().enumerate() {
            if index % 4096 == 0 {
                ensure_scan_not_cancelled(interrupt_generation)?;
            }
            let offset = previous.address.saturating_sub(page_base);
            let current = page_data
                .as_deref()
                .and_then(|data| data.get(offset..offset.saturating_add(filter.value_size)))
                .map(|bytes| bytes.to_vec())
                .or_else(|| {
                    crate::engine::memory::read_raw_with_target(
                        target,
                        previous.address,
                        filter.value_size,
                    )
                    .ok()
                    .filter(|bytes| bytes.len() == filter.value_size)
                });
            let Some(current) = current else {
                read_errors = read_errors.saturating_add(1);
                continue;
            };
            if worker::compare_value(
                &previous.raw_bytes,
                &current,
                filter.mode,
                filter.value_type,
                filter.operand,
                filter.is_64bit,
            ) {
                writer.push_raw(previous.address, &current)?;
            }
        }
    }
    Ok(read_errors)
}

/// String scan — search for ASCII or UTF-16 text in memory
pub fn scan_string(engine: &Engine, text: &str, is_unicode: bool) -> Result<ScanSummary> {
    scan_string_in(engine, text, is_unicode, None)
}

/// String scan over an optional bounded region.
pub fn scan_string_in(
    engine: &Engine,
    text: &str,
    is_unicode: bool,
    region: Option<(usize, usize)>,
) -> Result<ScanSummary> {
    scan_string_with_filters(engine, text, is_unicode, region, false, false)
}

/// Scan UTF-8/UTF-16 text with optional page protection filters.
pub fn scan_string_with_filters(
    engine: &Engine,
    text: &str,
    is_unicode: bool,
    region: Option<(usize, usize)>,
    writable: bool,
    executable: bool,
) -> Result<ScanSummary> {
    let interrupt_generation = crate::interrupt::generation();
    if text.is_empty() {
        bail!("String scan value cannot be empty");
    }
    let owner = active_session(engine)?;
    let target = owner.target();
    let regions = enumerate_regions_with_protection(&target, region, writable, executable)?;
    let target_bytes: Vec<u8> = if is_unicode {
        text.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    } else {
        text.as_bytes().to_vec()
    };

    let result_type = if is_unicode {
        ValueType::UnicodeString
    } else {
        ValueType::String
    };
    let mut metadata = ScanMetadata {
        complete: true,
        truncated: false,
        total_regions: regions.len(),
        scanned_regions: 0,
        skipped_regions: 0,
        error_count: 0,
        result_limit: None,
        total_bytes: total_region_bytes(&regions),
        scanned_bytes: 0,
        skipped_bytes: 0,
        alignment: 1,
    };
    let operation = if is_unicode {
        "string:utf16".to_string()
    } else {
        "string:utf8".to_string()
    };
    let mut writer = begin_generation(
        &owner,
        metadata.clone(),
        1,
        &operation,
        result_type,
        target_bytes.len(),
    )?;
    writer.set_parameters(scan_parameters_with_filters(
        "exact",
        Some(text),
        region,
        Some(if is_unicode { "utf16" } else { "utf8" }),
        writable,
        executable,
    ));

    let mut progress = ScanProgress::new("string", metadata.total_bytes);
    for &(start, end) in &regions {
        let outcome = scan_region(
            &target,
            ValueScanRequest {
                start,
                end,
                target_bytes: &target_bytes,
                value_type: &result_type,
                value_size: target_bytes.len(),
                interrupt_generation,
            },
            &mut writer,
        )?;
        metadata.error_count += outcome.error_count;
        metadata.scanned_bytes = metadata.scanned_bytes.saturating_add(outcome.scanned_bytes);
        metadata.skipped_bytes = metadata.skipped_bytes.saturating_add(outcome.skipped_bytes);
        if outcome.read_succeeded {
            metadata.scanned_regions += 1;
        } else {
            metadata.skipped_regions += 1;
        }
        progress.update(metadata.scanned_bytes, metadata.skipped_bytes);
    }
    metadata.complete = !metadata.truncated
        && metadata.error_count == 0
        && metadata.skipped_regions == 0
        && metadata.skipped_bytes == 0;

    progress.finish();
    let manifest = finish_generation(&owner, writer, metadata.clone())?;
    Ok(ScanSummary {
        scan_id: manifest.scan_id.clone(),
        generation: 1,
        operation,
        previous_matches: None,
        matches: manifest.result_count,
        metadata,
    })
}

/// Enumerate readable regions through the target backend.
fn enumerate_regions(
    target: &process::TargetProcess,
    range: Option<(usize, usize)>,
) -> Result<Vec<(usize, usize)>> {
    enumerate_regions_with_protection(target, range, false, false)
}

fn enumerate_regions_with_protection(
    target: &process::TargetProcess,
    range: Option<(usize, usize)>,
    writable: bool,
    executable: bool,
) -> Result<Vec<(usize, usize)>> {
    let range = range
        .map(|(start, end)| crate::engine::backend::AddressRange::new(start as u64, end as u64))
        .transpose()?;
    let mut regions = target
        .backend()
        .regions(range)?
        .into_iter()
        .map(|region| {
            Ok((
                usize::try_from(region.start).context("Region start exceeds host range")?,
                usize::try_from(region.end).context("Region end exceeds host range")?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    regions.sort_unstable_by_key(|&(start, end)| (start, end));
    for pair in regions.windows(2) {
        if pair[0].1 > pair[1].0 {
            bail!("Target backend returned overlapping scan regions");
        }
    }
    if !writable && !executable {
        return Ok(regions);
    }

    let mut filtered = Vec::new();
    for (start, end) in regions {
        let size = end.saturating_sub(start);
        if size == 0 {
            continue;
        }
        for protection in target.backend().protection_regions(start as u64, size)? {
            let segment_start = start.max(usize::try_from(protection.start)?);
            let segment_end = end.min(usize::try_from(
                protection.start.saturating_add(protection.size),
            )?);
            if segment_start >= segment_end {
                continue;
            }
            let matches_writable = !writable || protection.protection.is_writable();
            let matches_executable = !executable || protection.protection.is_executable();
            if matches_writable && matches_executable {
                filtered.push((segment_start, segment_end));
            }
        }
    }
    filtered.sort_unstable_by_key(|&(start, end)| (start, end));
    Ok(filtered)
}

fn total_region_bytes(regions: &[(usize, usize)]) -> u64 {
    regions.iter().fold(0u64, |total, &(start, end)| {
        total.saturating_add(end.saturating_sub(start) as u64)
    })
}

fn scan_parameters(
    mode: &str,
    operand: Option<&str>,
    region: Option<(usize, usize)>,
    encoding: Option<&str>,
) -> ScanParameters {
    scan_parameters_with_filters(mode, operand, region, encoding, false, false)
}

fn scan_parameters_with_filters(
    mode: &str,
    operand: Option<&str>,
    region: Option<(usize, usize)>,
    encoding: Option<&str>,
    writable: bool,
    executable: bool,
) -> ScanParameters {
    ScanParameters {
        mode: Some(mode.to_string()),
        operand: operand.map(str::to_string),
        region: region.map(|(start, end)| ScanRange {
            start: start as u64,
            end: end as u64,
        }),
        encoding: encoding.map(str::to_string),
        alignment: 1,
        writable,
        executable,
    }
}

#[derive(Default)]
struct RegionScanOutcome {
    error_count: usize,
    read_succeeded: bool,
    scanned_bytes: u64,
    skipped_bytes: u64,
}

fn scan_region_windows(
    target: &process::TargetProcess,
    start: usize,
    end: usize,
    chunk_size: usize,
    overlap: usize,
    interrupt_generation: u64,
    mut scan: impl FnMut(&[u8], usize, usize) -> Result<()>,
) -> Result<RegionScanOutcome> {
    let mut outcome = RegionScanOutcome::default();
    let mut address = start;
    while address < end {
        ensure_scan_not_cancelled(interrupt_generation)?;
        let primary_len = chunk_size.min(end - address);
        scan_window_with_recovery(
            target,
            RecoveryWindow {
                address,
                primary_len,
                region_end: end,
                overlap,
            },
            interrupt_generation,
            &mut outcome,
            &mut scan,
        )?;
        address = address
            .checked_add(primary_len)
            .context("Scan address overflow")?;
    }
    Ok(outcome)
}

#[derive(Clone, Copy)]
struct RecoveryWindow {
    address: usize,
    primary_len: usize,
    region_end: usize,
    overlap: usize,
}

fn scan_window_with_recovery(
    target: &process::TargetProcess,
    window: RecoveryWindow,
    interrupt_generation: u64,
    outcome: &mut RegionScanOutcome,
    scan: &mut impl FnMut(&[u8], usize, usize) -> Result<()>,
) -> Result<()> {
    ensure_scan_not_cancelled(interrupt_generation)?;
    let RecoveryWindow {
        address,
        primary_len,
        region_end,
        overlap,
    } = window;
    const RECOVERY_WINDOW_SIZE: usize = 4096;
    let available = region_end.saturating_sub(address);
    let read_size = primary_len.saturating_add(overlap).min(available);
    let read = crate::engine::memory::read_raw_with_target(target, address, read_size);
    let complete = read.as_ref().is_ok_and(|buffer| buffer.len() == read_size);

    if !complete && primary_len > RECOVERY_WINDOW_SIZE {
        let mut recovered = 0usize;
        while recovered < primary_len {
            let child_len = RECOVERY_WINDOW_SIZE.min(primary_len - recovered);
            scan_window_with_recovery(
                target,
                RecoveryWindow {
                    address: address
                        .checked_add(recovered)
                        .context("Recovery scan address overflow")?,
                    primary_len: child_len,
                    region_end,
                    overlap,
                },
                interrupt_generation,
                outcome,
                scan,
            )?;
            recovered += child_len;
        }
        return Ok(());
    }

    let buffer = match read {
        Ok(buffer) if !buffer.is_empty() => buffer,
        _ => {
            outcome.error_count = outcome.error_count.saturating_add(1);
            outcome.skipped_bytes = outcome.skipped_bytes.saturating_add(primary_len as u64);
            return Ok(());
        }
    };
    outcome.read_succeeded = true;
    let primary_read = buffer.len().min(primary_len);
    outcome.scanned_bytes = outcome.scanned_bytes.saturating_add(primary_read as u64);
    outcome.skipped_bytes = outcome
        .skipped_bytes
        .saturating_add(primary_len.saturating_sub(primary_read) as u64);
    if buffer.len() < read_size {
        outcome.error_count = outcome.error_count.saturating_add(1);
    }
    scan(&buffer, address, primary_read)
}

/// Scan a single memory region for matching values.
struct ValueScanRequest<'a> {
    start: usize,
    end: usize,
    target_bytes: &'a [u8],
    value_type: &'a ValueType,
    value_size: usize,
    interrupt_generation: u64,
}

fn scan_region(
    process: &process::TargetProcess,
    request: ValueScanRequest<'_>,
    writer: &mut GenerationWriter,
) -> Result<RegionScanOutcome> {
    let ValueScanRequest {
        start,
        end,
        target_bytes,
        value_type,
        value_size,
        interrupt_generation,
    } = request;
    let region_size = end.saturating_sub(start);
    if region_size == 0 || target_bytes.is_empty() {
        return Ok(RegionScanOutcome {
            read_succeeded: true,
            scanned_bytes: region_size as u64,
            ..RegionScanOutcome::default()
        });
    }

    scan_region_windows(
        process,
        start,
        end,
        1024 * 1024,
        value_size.saturating_sub(1),
        interrupt_generation,
        |buffer, addr, primary_len| {
            let scan_results = worker::scan_buffer_window(
                buffer,
                addr,
                target_bytes,
                value_size,
                value_type,
                primary_len,
            );

            for (index, result) in scan_results.into_iter().enumerate() {
                if index % 4096 == 0 {
                    ensure_scan_not_cancelled(interrupt_generation)?;
                }
                writer.push(&result)?;
            }
            Ok(())
        },
    )
}

/// Parse scan value string into bytes
fn parse_scan_value(value: &str, vtype: &ValueType, is_64bit: bool) -> Result<Vec<u8>> {
    crate::engine::memory::parse_scan_value(value, vtype, is_64bit)
}

/// Run an AOB (Array of Bytes) pattern scan
pub fn aob_scan(
    engine: &Engine,
    pattern: &str,
    region: Option<(usize, usize)>,
) -> Result<ScanSummary> {
    let interrupt_generation = crate::interrupt::generation();
    use crate::engine::scan::worker::parse_aob_pattern;

    let aob = parse_aob_pattern(pattern).map_err(|e| anyhow::anyhow!("{}", e))?;
    if aob.is_empty() {
        bail!("AOB pattern cannot be empty");
    }

    let owner = active_session(engine)?;
    let target = owner.target();

    // Enumerate memory regions
    let regions = enumerate_regions(&target, region)?;

    let mut metadata = ScanMetadata {
        complete: true,
        truncated: false,
        total_regions: regions.len(),
        scanned_regions: 0,
        skipped_regions: 0,
        error_count: 0,
        result_limit: None,
        total_bytes: total_region_bytes(&regions),
        scanned_bytes: 0,
        skipped_bytes: 0,
        alignment: 1,
    };
    let mut writer = begin_generation(
        &owner,
        metadata.clone(),
        1,
        "aob",
        ValueType::Bytes,
        aob.len(),
    )?;
    writer.set_parameters(scan_parameters("aob", Some(pattern), region, None));
    let mut progress = ScanProgress::new("aob", metadata.total_bytes);
    for &(start, end) in &regions {
        let outcome =
            aob_scan_region(&target, start, end, &aob, &mut writer, interrupt_generation)?;
        metadata.error_count += outcome.error_count;
        metadata.scanned_bytes = metadata.scanned_bytes.saturating_add(outcome.scanned_bytes);
        metadata.skipped_bytes = metadata.skipped_bytes.saturating_add(outcome.skipped_bytes);
        if outcome.read_succeeded {
            metadata.scanned_regions += 1;
        } else {
            metadata.skipped_regions += 1;
        }
        progress.update(metadata.scanned_bytes, metadata.skipped_bytes);
    }
    metadata.complete =
        metadata.error_count == 0 && metadata.skipped_regions == 0 && metadata.skipped_bytes == 0;

    progress.finish();
    let manifest = finish_generation(&owner, writer, metadata.clone())?;
    Ok(ScanSummary {
        scan_id: manifest.scan_id.clone(),
        generation: 1,
        operation: "aob".to_string(),
        previous_matches: None,
        matches: manifest.result_count,
        metadata,
    })
}

/// Resolve one AOB inside a bounded target range without publishing scan state.
/// Script execution uses this stricter form so ambiguous or incomplete scans
/// fail before a transaction journal or target mutation exists.
pub(crate) fn resolve_unique_aob(
    target: &process::TargetProcess,
    pattern: &str,
    range: (usize, usize),
) -> Result<u64> {
    let aob = worker::parse_aob_pattern(pattern).map_err(anyhow::Error::msg)?;
    if aob.is_empty() {
        bail!("AOB pattern cannot be empty");
    }
    let interrupt_generation = crate::interrupt::generation();
    let mut regions = enumerate_regions(target, Some(range))?;
    let mut merged = Vec::<(usize, usize)>::new();
    for (start, end) in regions.drain(..) {
        if let Some((_, previous_end)) = merged.last_mut() {
            if *previous_end == start {
                *previous_end = end;
                continue;
            }
        }
        merged.push((start, end));
    }
    if merged.is_empty() {
        bail!("AOB scan range contains no readable target memory");
    }

    let mut matches = Vec::with_capacity(2);
    for (start, end) in merged {
        let outcome = scan_region_windows(
            target,
            start,
            end,
            1024 * 1024,
            aob.len().saturating_sub(1),
            interrupt_generation,
            |buffer, address, primary_len| {
                for result in worker::scan_aob_window(buffer, address, &aob, primary_len) {
                    if matches.len() < 2 {
                        matches.push(result.address);
                    }
                }
                Ok(())
            },
        )?;
        if outcome.error_count != 0 || outcome.skipped_bytes != 0 {
            bail!("AOB scan was incomplete because part of the requested module was unreadable");
        }
    }
    match matches.as_slice() {
        [] => bail!("AOB pattern did not match the requested module"),
        [address] => Ok(*address as u64),
        _ => bail!("AOB pattern is ambiguous because it matched more than one address"),
    }
}

/// Scan a single region for AOB
fn aob_scan_region(
    target: &process::TargetProcess,
    start: usize,
    end: usize,
    pattern: &[crate::engine::scan::worker::AobByte],
    writer: &mut GenerationWriter,
    interrupt_generation: u64,
) -> Result<RegionScanOutcome> {
    let region_size = end.saturating_sub(start);
    if region_size < pattern.len() {
        return Ok(RegionScanOutcome {
            read_succeeded: true,
            scanned_bytes: region_size as u64,
            ..RegionScanOutcome::default()
        });
    }

    scan_region_windows(
        target,
        start,
        end,
        1024 * 1024,
        pattern.len().saturating_sub(1),
        interrupt_generation,
        |buffer, addr, primary_len| {
            let matches = worker::scan_aob_window(buffer, addr, pattern, primary_len);
            for (index, result) in matches.into_iter().enumerate() {
                if index % 4096 == 0 {
                    ensure_scan_not_cancelled(interrupt_generation)?;
                }
                writer.push(&result)?;
            }
            Ok(())
        },
    )
}

/// Emits bounded progress only when stdout/stderr are interactive terminals.
/// Machine-readable command output remains untouched on stdout.
struct ScanProgress {
    enabled: bool,
    label: &'static str,
    total_bytes: u64,
    last_emit: Instant,
}

impl ScanProgress {
    fn new(label: &'static str, total_bytes: u64) -> Self {
        Self {
            enabled: io::stderr().is_terminal(),
            label,
            total_bytes,
            last_emit: Instant::now() - Duration::from_secs(1),
        }
    }

    fn update(&mut self, scanned_bytes: u64, skipped_bytes: u64) {
        if !self.enabled || self.last_emit.elapsed() < Duration::from_millis(250) {
            return;
        }
        self.last_emit = Instant::now();
        let processed = scanned_bytes.saturating_add(skipped_bytes);
        let percent = if self.total_bytes == 0 {
            100
        } else {
            processed
                .saturating_mul(100)
                .min(self.total_bytes.saturating_mul(100))
                .checked_div(self.total_bytes)
                .unwrap_or(100)
        };
        let mut stderr = io::stderr();
        let _ = write!(
            stderr,
            "\rscan {label}: {percent:>3}% ({processed}/{total} bytes)",
            label = self.label,
            total = self.total_bytes
        );
        let _ = stderr.flush();
    }

    fn finish(&mut self) {
        if self.enabled {
            let _ = writeln!(io::stderr());
            self.enabled = false;
        }
    }
}

fn ensure_scan_not_cancelled(interrupt_generation: u64) -> Result<()> {
    if crate::interrupt::requested_since(interrupt_generation) {
        bail!("Scan cancelled by Ctrl+C");
    }
    Ok(())
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;

    #[test]
    fn scan_cancellation_generation_is_observed() {
        let baseline = crate::interrupt::generation();
        ensure_scan_not_cancelled(baseline).unwrap();
        crate::interrupt::simulate_interrupt();
        let error = ensure_scan_not_cancelled(baseline).unwrap_err();
        assert!(error.to_string().contains("Scan cancelled by Ctrl+C"));
    }
}

#[cfg(test)]
mod parameter_tests {
    use super::{scan_parameters, scan_parameters_with_filters};

    #[test]
    fn bounded_first_scan_parameters_preserve_region() {
        let parameters = scan_parameters("unknown", None, Some((0x1000, 0x2000)), None);
        let range = parameters.region.expect("region should be persisted");
        assert_eq!(range.start, 0x1000);
        assert_eq!(range.end, 0x2000);
    }

    #[test]
    fn protection_filters_are_persisted_in_scan_parameters() {
        let parameters = scan_parameters_with_filters("unknown", None, None, None, true, true);
        assert!(parameters.writable);
        assert!(parameters.executable);
    }
}
