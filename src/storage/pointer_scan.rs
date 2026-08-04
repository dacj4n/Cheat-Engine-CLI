//! Immutable, paged pointer-traversal result storage.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::backend::TargetIdentity;

pub const POINTER_SCAN_SCHEMA_VERSION: u32 = 1;
pub const MAX_POINTER_DEPTH: usize = 8;
const RECORD_BYTES: u64 = 80;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x100_0000_01b3;
static NEXT_SCAN: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerScanParameters {
    pub max_depth: u8,
    pub max_offset: u64,
    pub negative_offsets: bool,
    pub alignment: u32,
    pub module_allow: Vec<String>,
    pub module_deny: Vec<String>,
    pub max_nodes: u64,
    pub max_results: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerPath {
    pub module_path: String,
    pub module_offset: u64,
    pub offsets: Vec<i64>,
    pub offset_cost: u64,
    pub survival_count: u32,
    pub validation_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerScanManifest {
    pub schema_version: u32,
    pub id: String,
    pub map_id: String,
    pub source_target: TargetIdentity,
    pub target_address: u64,
    pub created_at_unix_ms: u64,
    pub parameters: PointerScanParameters,
    pub entries: u64,
    pub record_bytes: u32,
    pub data_file: String,
    pub data_bytes: u64,
    pub data_checksum: String,
    pub modules: Vec<String>,
    pub visited_nodes: u64,
    #[serde(default)]
    pub parent_scan_id: Option<String>,
    #[serde(default)]
    pub origin_target: Option<TargetIdentity>,
    #[serde(default)]
    pub rescan_generation: u32,
    #[serde(default)]
    pub input_entries: u64,
    #[serde(default)]
    pub rejected_entries: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PointerScanSummary {
    pub schema_version: u32,
    pub id: String,
    pub map_id: String,
    pub source_target: TargetIdentity,
    pub target_address: u64,
    pub created_at_unix_ms: u64,
    pub parameters: PointerScanParameters,
    pub entries: u64,
    pub data_bytes: u64,
    pub visited_nodes: u64,
    pub parent_scan_id: Option<String>,
    pub origin_target: TargetIdentity,
    pub rescan_generation: u32,
    pub input_entries: u64,
    pub rejected_entries: u64,
    pub survival_count: u32,
    pub validation_count: u32,
    pub checksum_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PointerResultsPage {
    pub scan_id: String,
    pub total: u64,
    pub offset: u64,
    pub limit: usize,
    pub returned: usize,
    pub results: Vec<PointerPath>,
    pub rescan_generation: u32,
}

#[derive(Debug, Clone)]
struct Publication {
    map_id: String,
    source_target: TargetIdentity,
    target_address: u64,
    parameters: PointerScanParameters,
    visited_nodes: u64,
    parent_scan_id: Option<String>,
    origin_target: TargetIdentity,
    rescan_generation: u32,
    input_entries: u64,
    rejected_entries: u64,
}

pub fn publish(
    map_id: &str,
    source_target: TargetIdentity,
    target_address: u64,
    parameters: PointerScanParameters,
    visited_nodes: u64,
    paths: &[PointerPath],
) -> Result<PointerScanSummary> {
    validate_parameters(&parameters)?;
    let entries = u64::try_from(paths.len()).context("Pointer result count overflow")?;
    let publication = Publication {
        map_id: map_id.to_string(),
        origin_target: source_target.clone(),
        source_target,
        target_address,
        parameters,
        visited_nodes,
        parent_scan_id: None,
        rescan_generation: 0,
        input_entries: entries,
        rejected_entries: 0,
    };
    publish_generation(publication, paths)
}

pub fn publish_rescan(
    parent: &PointerScanManifest,
    source_target: TargetIdentity,
    target_address: u64,
    paths: &[PointerPath],
) -> Result<PointerScanSummary> {
    let entries = u64::try_from(paths.len()).context("Pointer result count overflow")?;
    let rejected_entries = parent
        .entries
        .checked_sub(entries)
        .context("Pointer rescan produced more paths than its parent")?;
    let publication = Publication {
        map_id: parent.map_id.clone(),
        origin_target: parent
            .origin_target
            .clone()
            .unwrap_or_else(|| parent.source_target.clone()),
        source_target,
        target_address,
        parameters: parent.parameters.clone(),
        visited_nodes: parent.entries,
        parent_scan_id: Some(parent.id.clone()),
        rescan_generation: parent
            .rescan_generation
            .checked_add(1)
            .context("Pointer rescan generation overflow")?,
        input_entries: parent.entries,
        rejected_entries,
    };
    publish_generation(publication, paths)
}

fn publish_generation(
    publication: Publication,
    paths: &[PointerPath],
) -> Result<PointerScanSummary> {
    let root = repository_root();
    fs::create_dir_all(&root)?;
    let id = next_scan_id(publication.source_target.pid);
    let final_path = root.join(&id);
    let temporary = root.join(format!(
        ".{id}-{}-{}.tmp",
        std::process::id(),
        NEXT_SCAN.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&temporary)?;
    let result = publish_in(&temporary, &final_path, &id, publication, paths);
    if result.is_err() {
        let _ = fs::remove_dir_all(&temporary);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn publish_in(
    temporary: &Path,
    final_path: &Path,
    id: &str,
    publication: Publication,
    paths: &[PointerPath],
) -> Result<PointerScanSummary> {
    let mut module_indexes = BTreeMap::<String, u32>::new();
    for path in paths {
        validate_path(path, &publication.parameters, publication.rescan_generation)?;
        if !module_indexes.contains_key(&path.module_path) {
            let index = u32::try_from(module_indexes.len()).context("Too many pointer modules")?;
            module_indexes.insert(path.module_path.clone(), index);
        }
    }
    let mut modules = vec![String::new(); module_indexes.len()];
    for (path, index) in &module_indexes {
        modules[*index as usize] = path.clone();
    }
    let data_path = temporary.join("results.bin");
    let mut data = BufWriter::new(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&data_path)?,
    );
    let mut checksum = FNV_OFFSET;
    for path in paths {
        let mut record = [0u8; RECORD_BYTES as usize];
        record[0..4].copy_from_slice(&module_indexes[&path.module_path].to_le_bytes());
        record[4..8].copy_from_slice(&(path.offsets.len() as u32).to_le_bytes());
        record[8..16].copy_from_slice(&path.module_offset.to_le_bytes());
        for (index, offset) in path.offsets.iter().enumerate() {
            let start = 16 + index * 8;
            record[start..start + 8].copy_from_slice(&offset.to_le_bytes());
        }
        data.write_all(&record)?;
        update_checksum(&mut checksum, &record);
    }
    data.flush()?;
    data.get_ref().sync_all()?;
    drop(data);
    let entries = u64::try_from(paths.len()).context("Pointer result count overflow")?;
    let data_bytes = entries
        .checked_mul(RECORD_BYTES)
        .context("Pointer result size overflow")?;
    let manifest = PointerScanManifest {
        schema_version: POINTER_SCAN_SCHEMA_VERSION,
        id: id.to_string(),
        map_id: publication.map_id,
        source_target: publication.source_target,
        target_address: publication.target_address,
        created_at_unix_ms: unix_millis(),
        parameters: publication.parameters,
        entries,
        record_bytes: RECORD_BYTES as u32,
        data_file: "results.bin".into(),
        data_bytes,
        data_checksum: format!("{checksum:016X}"),
        modules,
        visited_nodes: publication.visited_nodes,
        parent_scan_id: publication.parent_scan_id,
        origin_target: Some(publication.origin_target),
        rescan_generation: publication.rescan_generation,
        input_entries: publication.input_entries,
        rejected_entries: publication.rejected_entries,
    };
    write_manifest(temporary, &manifest)?;
    validate_manifest(&manifest, temporary, true)?;
    fs::rename(temporary, final_path).context("Failed to publish pointer scan atomically")?;
    Ok(summary(&manifest, true))
}

pub fn show(id: &str) -> Result<PointerScanSummary> {
    let directory = directory_path(id)?;
    let manifest =
        load_manifest(&directory).with_context(|| format!("Pointer scan {id} was not found"))?;
    validate_manifest(&manifest, &directory, true)?;
    Ok(summary(&manifest, true))
}

pub fn load_verified(id: &str, max_paths: u64) -> Result<(PointerScanManifest, Vec<PointerPath>)> {
    let directory = directory_path(id)?;
    let manifest =
        load_manifest(&directory).with_context(|| format!("Pointer scan {id} was not found"))?;
    validate_manifest(&manifest, &directory, true)?;
    if manifest.entries > max_paths {
        bail!("Pointer rescan input exceeds the max-paths budget of {max_paths}");
    }
    let mut reader = BufReader::new(File::open(directory.join(&manifest.data_file))?);
    let mut paths = Vec::with_capacity(
        usize::try_from(manifest.entries).context("Pointer result count exceeds host range")?,
    );
    for _ in 0..manifest.entries {
        paths.push(read_path(&mut reader, &manifest)?);
    }
    Ok((manifest, paths))
}

pub fn list() -> Result<Vec<PointerScanSummary>> {
    let root = repository_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut scans = Vec::new();
    for entry in fs::read_dir(root)? {
        let directory = entry?.path();
        if !directory.is_dir()
            || directory
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with('.'))
        {
            continue;
        }
        let manifest = load_manifest(&directory)?;
        validate_manifest(&manifest, &directory, false)?;
        scans.push(summary(&manifest, false));
    }
    scans.sort_by(|left, right| {
        right
            .created_at_unix_ms
            .cmp(&left.created_at_unix_ms)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(scans)
}

pub fn page(id: &str, offset: u64, limit: usize) -> Result<PointerResultsPage> {
    if !(1..=10_000).contains(&limit) {
        bail!("Pointer result limit must be between 1 and 10000");
    }
    let directory = directory_path(id)?;
    let manifest =
        load_manifest(&directory).with_context(|| format!("Pointer scan {id} was not found"))?;
    validate_manifest(&manifest, &directory, true)?;
    let start = offset.min(manifest.entries);
    let count = (manifest.entries - start).min(limit as u64) as usize;
    let mut file = File::open(directory.join(&manifest.data_file))?;
    file.seek(SeekFrom::Start(
        start
            .checked_mul(RECORD_BYTES)
            .context("Pointer result offset overflow")?,
    ))?;
    let mut results = Vec::with_capacity(count);
    for _ in 0..count {
        results.push(read_path(&mut file, &manifest)?);
    }
    Ok(PointerResultsPage {
        scan_id: id.to_string(),
        total: manifest.entries,
        offset: start,
        limit,
        returned: results.len(),
        results,
        rescan_generation: manifest.rescan_generation,
    })
}

fn read_path(reader: &mut impl Read, manifest: &PointerScanManifest) -> Result<PointerPath> {
    let mut record = [0u8; RECORD_BYTES as usize];
    reader
        .read_exact(&mut record)
        .context("Pointer result data is truncated")?;
    let module_index = u32::from_le_bytes(record[0..4].try_into().unwrap()) as usize;
    let depth = u32::from_le_bytes(record[4..8].try_into().unwrap()) as usize;
    if module_index >= manifest.modules.len() || depth == 0 || depth > MAX_POINTER_DEPTH {
        bail!("Pointer result record is invalid");
    }
    let module_offset = u64::from_le_bytes(record[8..16].try_into().unwrap());
    let mut offsets = Vec::with_capacity(depth);
    for index in 0..depth {
        let start = 16 + index * 8;
        offsets.push(i64::from_le_bytes(
            record[start..start + 8].try_into().unwrap(),
        ));
    }
    let offset_cost = offsets.iter().try_fold(0u64, |sum, value| {
        sum.checked_add(value.unsigned_abs())
            .context("Pointer offset cost overflow")
    })?;
    let path = PointerPath {
        module_path: manifest.modules[module_index].clone(),
        module_offset,
        offsets,
        offset_cost,
        survival_count: manifest.rescan_generation.saturating_add(1),
        validation_count: manifest.rescan_generation.saturating_add(1),
    };
    validate_path(&path, &manifest.parameters, manifest.rescan_generation)?;
    Ok(path)
}

fn write_manifest(directory: &Path, manifest: &PointerScanManifest) -> Result<()> {
    let mut writer = BufWriter::new(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(directory.join("manifest.json"))?,
    );
    serde_json::to_writer_pretty(&mut writer, manifest)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(())
}

fn load_manifest(directory: &Path) -> Result<PointerScanManifest> {
    serde_json::from_reader(BufReader::new(File::open(directory.join("manifest.json"))?))
        .context("Invalid pointer scan manifest")
}

fn validate_manifest(
    manifest: &PointerScanManifest,
    directory: &Path,
    verify_checksum: bool,
) -> Result<()> {
    validate_parameters(&manifest.parameters)?;
    if manifest.schema_version != POINTER_SCAN_SCHEMA_VERSION
        || manifest.record_bytes != RECORD_BYTES as u32
        || manifest.data_file != "results.bin"
        || manifest.id.is_empty()
        || manifest.map_id.is_empty()
    {
        bail!("Unsupported or inconsistent pointer scan manifest");
    }
    if !matches!(manifest.source_target.pointer_width, 4 | 8)
        || manifest.source_target.is_64bit != (manifest.source_target.pointer_width == 8)
        || manifest.source_target.normalized_image_path.is_empty()
        || (manifest.source_target.pointer_width == 4
            && manifest.target_address > u64::from(u32::MAX))
        || manifest.modules.iter().any(String::is_empty)
        || (manifest.entries > 0 && manifest.modules.is_empty())
        || manifest.data_checksum.len() != 16
        || !manifest
            .data_checksum
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("Unsupported or inconsistent pointer scan manifest");
    }
    let legacy_counts = manifest.input_entries == 0 && manifest.rejected_entries == 0;
    if (!legacy_counts
        && manifest.input_entries
            != manifest
                .entries
                .checked_add(manifest.rejected_entries)
                .context("Pointer rescan entry count overflow")?)
        || manifest
            .parent_scan_id
            .as_ref()
            .is_some_and(|id| id.is_empty())
        || (manifest.rescan_generation == 0 && manifest.parent_scan_id.is_some())
        || (manifest.rescan_generation > 0 && manifest.parent_scan_id.is_none())
        || manifest.origin_target.as_ref().is_some_and(|target| {
            target.pointer_width != manifest.source_target.pointer_width
                || target.is_64bit != manifest.source_target.is_64bit
                || target.normalized_image_path.is_empty()
                || !target
                    .normalized_image_path
                    .eq_ignore_ascii_case(&manifest.source_target.normalized_image_path)
        })
    {
        bail!("Unsupported or inconsistent pointer scan lineage");
    }
    let directory_name = directory.file_name().and_then(|name| name.to_str());
    if directory_name.is_none_or(|name| name != manifest.id && !name.starts_with('.')) {
        bail!("Pointer scan identity is inconsistent");
    }
    let expected = manifest
        .entries
        .checked_mul(RECORD_BYTES)
        .context("Pointer result size overflow")?;
    if expected != manifest.data_bytes
        || fs::metadata(directory.join(&manifest.data_file))?.len() != expected
    {
        bail!("Pointer result data length is inconsistent");
    }
    if verify_checksum {
        let mut reader = BufReader::new(File::open(directory.join(&manifest.data_file))?);
        let mut checksum = FNV_OFFSET;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            update_checksum(&mut checksum, &buffer[..read]);
        }
        if format!("{checksum:016X}") != manifest.data_checksum {
            bail!("Pointer result checksum is inconsistent");
        }
        let mut reader = BufReader::new(File::open(directory.join(&manifest.data_file))?);
        let mut previous: Option<PointerPath> = None;
        for _ in 0..manifest.entries {
            let path = read_path(&mut reader, manifest)?;
            if previous
                .as_ref()
                .is_some_and(|previous| compare_paths(previous, &path).is_gt())
            {
                bail!("Pointer result data is not sorted");
            }
            previous = Some(path);
        }
    }
    Ok(())
}

fn validate_parameters(parameters: &PointerScanParameters) -> Result<()> {
    if parameters.max_depth == 0 || parameters.max_depth as usize > MAX_POINTER_DEPTH {
        bail!("Pointer depth must be between 1 and {MAX_POINTER_DEPTH}");
    }
    if parameters.alignment == 0
        || parameters.alignment > 4096
        || !parameters.alignment.is_power_of_two()
    {
        bail!("Pointer alignment must be a power of two between 1 and 4096");
    }
    if parameters.max_nodes == 0 || parameters.max_results == 0 {
        bail!("Pointer search budgets must be positive");
    }
    Ok(())
}

fn validate_path(
    path: &PointerPath,
    parameters: &PointerScanParameters,
    rescan_generation: u32,
) -> Result<()> {
    if path.module_path.is_empty()
        || path.offsets.is_empty()
        || path.offsets.len() > parameters.max_depth as usize
        || path.offsets.len() > MAX_POINTER_DEPTH
        || path
            .offsets
            .iter()
            .any(|offset| offset.unsigned_abs() > parameters.max_offset)
        || (!parameters.negative_offsets && path.offsets.iter().any(|offset| *offset < 0))
        || path.survival_count != rescan_generation.saturating_add(1)
        || path.validation_count != rescan_generation.saturating_add(1)
    {
        bail!("Pointer path is inconsistent with the search depth");
    }
    let cost = path.offsets.iter().try_fold(0u64, |sum, value| {
        sum.checked_add(value.unsigned_abs())
            .context("Pointer offset cost overflow")
    })?;
    if cost != path.offset_cost {
        bail!("Pointer path offset cost is inconsistent");
    }
    Ok(())
}

fn compare_paths(left: &PointerPath, right: &PointerPath) -> std::cmp::Ordering {
    right
        .survival_count
        .cmp(&left.survival_count)
        .then_with(|| right.validation_count.cmp(&left.validation_count))
        .then_with(|| left.offsets.len().cmp(&right.offsets.len()))
        .then_with(|| left.offset_cost.cmp(&right.offset_cost))
        .then_with(|| {
            left.module_path
                .to_ascii_lowercase()
                .cmp(&right.module_path.to_ascii_lowercase())
        })
        .then_with(|| left.module_offset.cmp(&right.module_offset))
        .then_with(|| left.offsets.cmp(&right.offsets))
}

fn summary(manifest: &PointerScanManifest, checksum_verified: bool) -> PointerScanSummary {
    PointerScanSummary {
        schema_version: manifest.schema_version,
        id: manifest.id.clone(),
        map_id: manifest.map_id.clone(),
        source_target: manifest.source_target.clone(),
        target_address: manifest.target_address,
        created_at_unix_ms: manifest.created_at_unix_ms,
        parameters: manifest.parameters.clone(),
        entries: manifest.entries,
        data_bytes: manifest.data_bytes,
        visited_nodes: manifest.visited_nodes,
        parent_scan_id: manifest.parent_scan_id.clone(),
        origin_target: manifest
            .origin_target
            .clone()
            .unwrap_or_else(|| manifest.source_target.clone()),
        rescan_generation: manifest.rescan_generation,
        input_entries: if manifest.input_entries == 0 && manifest.rejected_entries == 0 {
            manifest.entries
        } else {
            manifest.input_entries
        },
        rejected_entries: manifest.rejected_entries,
        survival_count: manifest.rescan_generation.saturating_add(1),
        validation_count: manifest.rescan_generation.saturating_add(1),
        checksum_verified,
    }
}

pub(crate) fn directory_path(id: &str) -> Result<PathBuf> {
    if id.is_empty()
        || !id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        bail!("Invalid pointer scan ID");
    }
    Ok(repository_root().join(id))
}

fn repository_root() -> PathBuf {
    crate::state::root().join("pointer-scans")
}

fn next_scan_id(pid: u32) -> String {
    format!(
        "PSCAN-{pid}-{:016X}-{:08X}",
        unix_millis(),
        NEXT_SCAN.fetch_add(1, Ordering::Relaxed)
    )
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn update_checksum(checksum: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *checksum ^= u64::from(*byte);
        *checksum = checksum.wrapping_mul(FNV_PRIME);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_v1_manifest_defaults_to_initial_lineage() {
        let manifest: PointerScanManifest = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "id": "PSCAN-1-fixture",
            "map_id": "pmap-1-fixture",
            "source_target": {
                "pid": 1,
                "creation_time": 2,
                "normalized_image_path": "c:\\fixture.exe",
                "is_64bit": true,
                "pointer_width": 8
            },
            "target_address": 4096,
            "created_at_unix_ms": 3,
            "parameters": {
                "max_depth": 4,
                "max_offset": 4096,
                "negative_offsets": false,
                "alignment": 8,
                "module_allow": [],
                "module_deny": [],
                "max_nodes": 1000,
                "max_results": 1000
            },
            "entries": 2,
            "record_bytes": 80,
            "data_file": "results.bin",
            "data_bytes": 160,
            "data_checksum": "CBF29CE484222325",
            "modules": ["c:\\fixture.exe"],
            "visited_nodes": 4
        }))
        .unwrap();
        assert_eq!(manifest.rescan_generation, 0);
        assert!(manifest.parent_scan_id.is_none());
        let summary = summary(&manifest, false);
        assert_eq!(summary.origin_target, manifest.source_target);
        assert_eq!(summary.input_entries, 2);
        assert_eq!(summary.survival_count, 1);
    }
}
