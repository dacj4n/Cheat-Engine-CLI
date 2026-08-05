//! Versioned, immutable pointer-map storage with external run sorting.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::backend::{BackendModule, TargetIdentity};

pub const POINTER_MAP_SCHEMA_VERSION: u32 = 1;
const RECORD_BYTES: u64 = 16;
#[cfg(not(test))]
const RUN_CAPACITY: usize = 262_144;
#[cfg(test)]
const RUN_CAPACITY: usize = 1_024;
const MERGE_FAN_IN: usize = 32;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x100_0000_01b3;
static NEXT_MAP: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerMapModule {
    pub path: String,
    pub base: u64,
    pub size: u64,
}

impl From<BackendModule> for PointerMapModule {
    fn from(module: BackendModule) -> Self {
        Self {
            path: module.path,
            base: module.base,
            size: module.size,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerMapManifest {
    pub schema_version: u32,
    pub id: String,
    pub target: TargetIdentity,
    pub created_at_unix_ms: u64,
    pub alignment: u32,
    pub pointer_width: u8,
    pub region_count: u64,
    pub bytes_scanned: u64,
    pub entries: u64,
    pub record_bytes: u32,
    pub data_file: String,
    pub data_bytes: u64,
    pub data_checksum: String,
    pub modules: Vec<PointerMapModule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PointerMapSummary {
    pub schema_version: u32,
    pub id: String,
    pub target: TargetIdentity,
    pub created_at_unix_ms: u64,
    pub alignment: u32,
    pub pointer_width: u8,
    pub region_count: u64,
    pub bytes_scanned: u64,
    pub entries: u64,
    pub data_bytes: u64,
    pub modules: usize,
    pub checksum_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PointerRecord {
    value: u64,
    location: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerMapEntry {
    pub value: u64,
    pub location: u64,
}

pub struct PointerMapReader {
    manifest: PointerMapManifest,
    data: File,
}

impl PointerMapReader {
    pub fn open(id: &str) -> Result<Self> {
        Self::open_in(repository_root(), id)
    }

    fn open_in(root: PathBuf, id: &str) -> Result<Self> {
        if id.is_empty()
            || !id
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            bail!("Invalid pointer map ID");
        }
        let path = root.join(id);
        let manifest =
            load_manifest(&path).with_context(|| format!("Pointer map {id} was not found"))?;
        validate_manifest(&manifest, &path, false)?;
        let data = File::open(path.join(&manifest.data_file))?;
        Ok(Self { manifest, data })
    }

    pub fn manifest(&self) -> &PointerMapManifest {
        &self.manifest
    }

    pub fn visit_value_range(
        &mut self,
        minimum: u64,
        maximum: u64,
        mut visit: impl FnMut(PointerMapEntry) -> Result<bool>,
    ) -> Result<()> {
        if minimum > maximum || self.manifest.entries == 0 {
            return Ok(());
        }
        let mut low = 0u64;
        let mut high = self.manifest.entries;
        while low < high {
            let middle = low + (high - low) / 2;
            let record = self.read_at(middle)?;
            if record.value < minimum {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        let mut index = low;
        while index < self.manifest.entries {
            let record = self.read_at(index)?;
            if record.value > maximum {
                break;
            }
            if !visit(PointerMapEntry {
                value: record.value,
                location: record.location,
            })? {
                break;
            }
            index += 1;
        }
        Ok(())
    }

    fn read_at(&mut self, index: u64) -> Result<PointerRecord> {
        let offset = index
            .checked_mul(RECORD_BYTES)
            .context("Pointer map record offset overflow")?;
        self.data.seek(SeekFrom::Start(offset))?;
        let mut bytes = [0u8; RECORD_BYTES as usize];
        self.data
            .read_exact(&mut bytes)
            .context("Pointer map data is truncated")?;
        Ok(PointerRecord {
            value: u64::from_le_bytes(bytes[..8].try_into().expect("fixed record")),
            location: u64::from_le_bytes(bytes[8..].try_into().expect("fixed record")),
        })
    }
}

pub struct PointerMapWriter {
    id: String,
    target: TargetIdentity,
    alignment: u32,
    modules: Vec<PointerMapModule>,
    temporary: PathBuf,
    final_path: PathBuf,
    buffer: Vec<PointerRecord>,
    runs: Vec<PathBuf>,
    entries: u64,
    committed: bool,
}

impl PointerMapWriter {
    pub fn begin(
        target: TargetIdentity,
        alignment: u32,
        modules: Vec<BackendModule>,
    ) -> Result<Self> {
        Self::begin_in(repository_root(), target, alignment, modules)
    }

    fn begin_in(
        root: PathBuf,
        target: TargetIdentity,
        alignment: u32,
        modules: Vec<BackendModule>,
    ) -> Result<Self> {
        validate_alignment(alignment, target.pointer_width)?;
        fs::create_dir_all(&root)?;
        let id = next_map_id(target.pid);
        let final_path = root.join(&id);
        if final_path.exists() {
            bail!("Pointer map {id} already exists");
        }
        let temporary = root.join(format!(
            ".{id}-{}-{}.tmp",
            std::process::id(),
            NEXT_MAP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&temporary)?;
        Ok(Self {
            id,
            target,
            alignment,
            modules: modules.into_iter().map(Into::into).collect(),
            temporary,
            final_path,
            buffer: Vec::with_capacity(RUN_CAPACITY),
            runs: Vec::new(),
            entries: 0,
            committed: false,
        })
    }

    pub fn push(&mut self, value: u64, location: u64) -> Result<()> {
        self.buffer.push(PointerRecord { value, location });
        self.entries = self
            .entries
            .checked_add(1)
            .context("Pointer map entry count overflow")?;
        if self.buffer.len() >= RUN_CAPACITY {
            self.flush_run()?;
        }
        Ok(())
    }

    pub fn commit(mut self, region_count: u64, bytes_scanned: u64) -> Result<PointerMapSummary> {
        self.flush_run()?;
        let entries_path = self.temporary.join("entries.bin");
        let (data_bytes, checksum) =
            merge_all_runs(&self.temporary, &mut self.runs, &entries_path)?;
        let expected_bytes = self
            .entries
            .checked_mul(RECORD_BYTES)
            .context("Pointer map data length overflow")?;
        if data_bytes != expected_bytes {
            bail!("Pointer map merge produced an inconsistent data length");
        }
        let manifest = PointerMapManifest {
            schema_version: POINTER_MAP_SCHEMA_VERSION,
            id: self.id.clone(),
            target: self.target.clone(),
            created_at_unix_ms: unix_millis(),
            alignment: self.alignment,
            pointer_width: self.target.pointer_width,
            region_count,
            bytes_scanned,
            entries: self.entries,
            record_bytes: RECORD_BYTES as u32,
            data_file: "entries.bin".into(),
            data_bytes,
            data_checksum: format!("{checksum:016X}"),
            modules: self.modules.clone(),
        };
        validate_manifest(&manifest, &self.temporary, false)?;
        let manifest_path = self.temporary.join("manifest.json");
        let mut manifest_file = BufWriter::new(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&manifest_path)?,
        );
        serde_json::to_writer_pretty(&mut manifest_file, &manifest)?;
        manifest_file.write_all(b"\n")?;
        manifest_file.flush()?;
        manifest_file.get_ref().sync_all()?;
        drop(manifest_file);
        fs::rename(&self.temporary, &self.final_path)
            .context("Failed to publish pointer map atomically")?;
        self.committed = true;
        Ok(summary(&manifest, true))
    }

    fn flush_run(&mut self) -> Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        self.buffer.sort_unstable();
        let path = self
            .temporary
            .join(format!("run-{:08}.bin", self.runs.len()));
        let mut writer = BufWriter::new(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?,
        );
        for record in self.buffer.drain(..) {
            write_record(&mut writer, record, None)?;
        }
        writer.flush()?;
        writer.get_ref().sync_all()?;
        self.runs.push(path);
        Ok(())
    }
}

impl Drop for PointerMapWriter {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.temporary);
        }
    }
}

pub fn list() -> Result<Vec<PointerMapSummary>> {
    let root = repository_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut maps = Vec::new();
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if !path.is_dir()
            || path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with('.'))
        {
            continue;
        }
        let manifest = load_manifest(&path)?;
        validate_manifest(&manifest, &path, false)?;
        maps.push(summary(&manifest, false));
    }
    maps.sort_by(|left, right| {
        right
            .created_at_unix_ms
            .cmp(&left.created_at_unix_ms)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(maps)
}

pub fn show(id: &str) -> Result<PointerMapSummary> {
    let path = directory_path(id)?;
    let manifest =
        load_manifest(&path).with_context(|| format!("Pointer map {id} was not found"))?;
    validate_manifest(&manifest, &path, true)?;
    Ok(summary(&manifest, true))
}

pub(crate) fn directory_path(id: &str) -> Result<PathBuf> {
    if id.is_empty()
        || !id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        bail!("Invalid pointer map ID");
    }
    Ok(repository_root().join(id))
}

fn repository_root() -> PathBuf {
    crate::state::root().join("pointer-maps")
}

fn load_manifest(path: &Path) -> Result<PointerMapManifest> {
    serde_json::from_reader(BufReader::new(File::open(path.join("manifest.json"))?))
        .context("Invalid pointer map manifest")
}

fn validate_manifest(manifest: &PointerMapManifest, directory: &Path, verify: bool) -> Result<()> {
    if manifest.schema_version != POINTER_MAP_SCHEMA_VERSION
        || manifest.record_bytes != RECORD_BYTES as u32
        || manifest.pointer_width != manifest.target.pointer_width
        || manifest.data_file != "entries.bin"
    {
        bail!("Unsupported or inconsistent pointer map manifest");
    }
    let expected = manifest
        .entries
        .checked_mul(RECORD_BYTES)
        .context("Pointer map data length overflow")?;
    if expected != manifest.data_bytes {
        bail!("Pointer map manifest data length is inconsistent");
    }
    validate_alignment(manifest.alignment, manifest.pointer_width)?;
    let directory_name = directory.file_name().and_then(|name| name.to_str());
    if manifest.id.is_empty()
        || directory_name.is_none_or(|name| name != manifest.id && !name.starts_with('.'))
    {
        bail!("Pointer map identity is inconsistent");
    }
    let data_path = directory.join(&manifest.data_file);
    if fs::metadata(&data_path)?.len() != manifest.data_bytes {
        bail!("Pointer map data file length is inconsistent");
    }
    if verify {
        let (count, checksum) =
            verify_data(&data_path).context("Pointer map data checksum verification failed")?;
        if count != manifest.entries || format!("{checksum:016X}") != manifest.data_checksum {
            bail!("Pointer map data checksum or entry count is inconsistent");
        }
    }
    Ok(())
}

fn summary(manifest: &PointerMapManifest, checksum_verified: bool) -> PointerMapSummary {
    PointerMapSummary {
        schema_version: manifest.schema_version,
        id: manifest.id.clone(),
        target: manifest.target.clone(),
        created_at_unix_ms: manifest.created_at_unix_ms,
        alignment: manifest.alignment,
        pointer_width: manifest.pointer_width,
        region_count: manifest.region_count,
        bytes_scanned: manifest.bytes_scanned,
        entries: manifest.entries,
        data_bytes: manifest.data_bytes,
        modules: manifest.modules.len(),
        checksum_verified,
    }
}

fn validate_alignment(alignment: u32, pointer_width: u8) -> Result<()> {
    if alignment == 0 || alignment > 4096 || !alignment.is_power_of_two() {
        bail!("Pointer map alignment must be a power of two between 1 and 4096");
    }
    if !matches!(pointer_width, 4 | 8) {
        bail!("Pointer map target pointer width must be 4 or 8 bytes");
    }
    Ok(())
}

fn merge_all_runs(
    temporary: &Path,
    runs: &mut Vec<PathBuf>,
    destination: &Path,
) -> Result<(u64, u64)> {
    if runs.is_empty() {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(destination)?;
        file.sync_all()?;
        return Ok((0, FNV_OFFSET));
    }
    let mut pass = 0usize;
    while runs.len() > MERGE_FAN_IN {
        let mut next = Vec::new();
        for (group, chunk) in runs.chunks(MERGE_FAN_IN).enumerate() {
            let path = temporary.join(format!("merge-{pass:04}-{group:08}.bin"));
            merge_runs(chunk, &path, false)?;
            next.push(path);
        }
        for path in runs.drain(..) {
            fs::remove_file(path)?;
        }
        *runs = next;
        pass += 1;
    }
    let result = merge_runs(runs, destination, true)?;
    for path in runs.drain(..) {
        fs::remove_file(path)?;
    }
    Ok(result)
}

fn merge_runs(paths: &[PathBuf], destination: &Path, checksum: bool) -> Result<(u64, u64)> {
    let mut readers = paths
        .iter()
        .map(|path| RunReader::open(path))
        .collect::<Result<Vec<_>>>()?;
    let mut heap = BinaryHeap::new();
    for (index, reader) in readers.iter().enumerate() {
        if let Some(record) = reader.current {
            heap.push(Reverse((record, index)));
        }
    }
    let mut writer = BufWriter::new(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(destination)?,
    );
    let mut hash = FNV_OFFSET;
    let mut bytes = 0u64;
    while let Some(Reverse((record, index))) = heap.pop() {
        write_record(&mut writer, record, checksum.then_some(&mut hash))?;
        bytes = bytes
            .checked_add(RECORD_BYTES)
            .context("Pointer map size overflow")?;
        readers[index].advance()?;
        if let Some(next) = readers[index].current {
            heap.push(Reverse((next, index)));
        }
    }
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok((bytes, hash))
}

struct RunReader {
    reader: BufReader<File>,
    current: Option<PointerRecord>,
}

impl RunReader {
    fn open(path: &Path) -> Result<Self> {
        let mut reader = Self {
            reader: BufReader::new(File::open(path)?),
            current: None,
        };
        reader.advance()?;
        Ok(reader)
    }

    fn advance(&mut self) -> Result<()> {
        let mut bytes = [0u8; RECORD_BYTES as usize];
        let mut read = 0usize;
        while read < bytes.len() {
            let count = self.reader.read(&mut bytes[read..])?;
            if count == 0 {
                if read != 0 {
                    bail!("Pointer map sort run is truncated");
                }
                self.current = None;
                return Ok(());
            }
            read += count;
        }
        self.current = Some(PointerRecord {
            value: u64::from_le_bytes(bytes[..8].try_into().expect("fixed record")),
            location: u64::from_le_bytes(bytes[8..].try_into().expect("fixed record")),
        });
        Ok(())
    }
}

fn write_record(
    writer: &mut BufWriter<File>,
    record: PointerRecord,
    mut checksum: Option<&mut u64>,
) -> Result<()> {
    for bytes in [record.value.to_le_bytes(), record.location.to_le_bytes()] {
        writer.write_all(&bytes)?;
        if let Some(hash) = checksum.as_deref_mut() {
            for byte in bytes {
                *hash ^= u64::from(byte);
                *hash = hash.wrapping_mul(FNV_PRIME);
            }
        }
    }
    Ok(())
}

fn verify_data(path: &Path) -> Result<(u64, u64)> {
    let mut reader = RunReader::open(path)?;
    let mut previous = None;
    let mut count = 0u64;
    let mut hash = FNV_OFFSET;
    while let Some(record) = reader.current {
        if previous.is_some_and(|previous| previous > record) {
            bail!("Pointer map data is not sorted");
        }
        for byte in record
            .value
            .to_le_bytes()
            .into_iter()
            .chain(record.location.to_le_bytes())
        {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        count = count
            .checked_add(1)
            .context("Pointer map entry count overflow")?;
        previous = Some(record);
        reader.advance()?;
    }
    Ok((count, hash))
}

fn next_map_id(pid: u32) -> String {
    format!(
        "pmap-{pid}-{}-{}-{}",
        unix_millis(),
        std::process::id(),
        NEXT_MAP.fetch_add(1, Ordering::Relaxed)
    )
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiple_sort_runs_merge_in_value_location_order() {
        let directory = tempfile::tempdir().unwrap();
        let target = TargetIdentity {
            pid: 4242,
            creation_time: 7,
            normalized_image_path: r"c:\fixture.exe".into(),
            is_64bit: true,
            pointer_width: 8,
        };
        let mut writer =
            PointerMapWriter::begin_in(directory.path().to_path_buf(), target, 8, Vec::new())
                .unwrap();
        for index in (0..(RUN_CAPACITY * 3 + 17)).rev() {
            writer.push((index / 3) as u64, (index * 8) as u64).unwrap();
        }
        let summary = writer.commit(1, 4096).unwrap();
        assert_eq!(summary.entries, (RUN_CAPACITY * 3 + 17) as u64);
        let map = directory.path().join(&summary.id);
        let manifest = load_manifest(&map).unwrap();
        validate_manifest(&manifest, &map, true).unwrap();
        let mut reader =
            PointerMapReader::open_in(directory.path().to_path_buf(), &summary.id).unwrap();
        let mut records = Vec::new();
        reader
            .visit_value_range(2, 3, |record| {
                records.push((record.value, record.location));
                Ok(true)
            })
            .unwrap();
        assert!(!records.is_empty());
        assert!(records.iter().all(|record| (2..=3).contains(&record.0)));
        assert!(records.windows(2).all(|pair| pair[0] <= pair[1]));
        assert!(!std::fs::read_dir(&map).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("run-")));
    }
}
