use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::backend::TargetIdentity;
use crate::engine::scan::types::{ScanMetadata, ScanResult, ValueType};

const MANIFEST_SCHEMA_VERSION: u32 = 2;
const FILE_SCHEMA_VERSION: u32 = 1;
const HEADER_SIZE: u64 = 32;
const CHECKSUM_SCHEMA_VERSION: u32 = 1;
const CHECKSUM_BLOCK_SIZE: usize = 1024 * 1024;
const CHECKSUM_ALGORITHM: &str = "fnv1a64";
const ADDRESS_MAGIC: &[u8; 8] = b"CEADDR01";
const VALUE_MAGIC: &[u8; 8] = b"CEVALS01";
const ENDIAN_MARKER: u32 = 0x0102_0304;
static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanManifest {
    pub schema_version: u32,
    pub scan_id: String,
    pub target: TargetIdentity,
    pub generation: u64,
    pub result_count: u64,
    pub value_type: ValueType,
    pub value_size: u32,
    pub operation: String,
    #[serde(default)]
    pub parameters: ScanParameters,
    pub metadata: ScanMetadata,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanParameters {
    pub mode: Option<String>,
    pub operand: Option<String>,
    pub region: Option<ScanRange>,
    pub encoding: Option<String>,
    #[serde(default = "default_alignment")]
    pub alignment: u32,
    #[serde(default)]
    pub writable: bool,
    #[serde(default)]
    pub executable: bool,
}

impl Default for ScanParameters {
    fn default() -> Self {
        Self {
            mode: None,
            operand: None,
            region: None,
            encoding: None,
            alignment: default_alignment(),
            writable: false,
            executable: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ScanRange {
    pub start: u64,
    pub end: u64,
}

fn default_alignment() -> u32 {
    1
}

#[derive(Debug, Serialize, Deserialize)]
struct ActiveScan {
    schema_version: u32,
    scan_id: String,
    target: TargetIdentity,
}

#[derive(Debug, Serialize, Deserialize)]
struct GenerationChecksum {
    schema_version: u32,
    algorithm: String,
    block_size: u32,
    addresses: Vec<String>,
    values: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ScanStore {
    root: PathBuf,
}

#[derive(Debug, Clone)]
pub struct GenerationSpec {
    pub scan_id: String,
    pub identity: TargetIdentity,
    pub generation: u64,
    pub value_type: ValueType,
    pub value_size: usize,
    pub operation: String,
    pub metadata: ScanMetadata,
}

impl ScanStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn from_state_dir() -> Self {
        Self::new(crate::state::root().join("scans"))
    }

    pub fn create_scan_id(&self, identity: &TargetIdentity) -> Result<String> {
        fs::create_dir_all(self.root.join("active"))?;
        let timestamp = unix_millis()?;
        let counter = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
        Ok(format!(
            "{:08X}-{:016X}-{timestamp:016X}-{counter:08X}",
            identity.pid, identity.creation_time
        ))
    }

    pub fn begin_generation(&self, spec: GenerationSpec) -> Result<GenerationWriter> {
        let lock = ScanWriteLock::acquire(&self.root, &spec.identity)?;
        self.cleanup_orphaned_temporary()?;
        if spec.generation == 0 {
            bail!("Scan generation must be greater than zero");
        }
        if spec.value_size == 0 {
            bail!("Stored scan values must have a fixed non-zero width");
        }
        let value_size = u32::try_from(spec.value_size).context("Scan value size exceeds u32")?;
        if spec.generation > 1 {
            let active = self
                .active_manifest(&spec.identity)?
                .context("No active scan exists for the requested next generation")?;
            if active.scan_id != spec.scan_id
                || active.generation.checked_add(1) != Some(spec.generation)
            {
                bail!("The active scan changed before the next generation could start");
            }
        }
        let scan_dir = self.scan_dir(&spec.scan_id);
        let generations_dir = scan_dir.join("generations");
        let temp_root = scan_dir.join("tmp");
        fs::create_dir_all(&generations_dir)?;
        fs::create_dir_all(&temp_root)?;
        let temporary = temp_root.join(unique_name("generation"));
        fs::create_dir(&temporary)?;
        let mut addresses = File::create(temporary.join("addresses.bin"))?;
        let mut values = File::create(temporary.join("values.bin"))?;
        write_header(
            &mut addresses,
            ADDRESS_MAGIC,
            spec.identity.pointer_width,
            8,
            0,
        )?;
        write_header(
            &mut values,
            VALUE_MAGIC,
            spec.identity.pointer_width,
            value_size,
            0,
        )?;
        Ok(GenerationWriter {
            store: self.clone(),
            scan_id: spec.scan_id,
            identity: spec.identity,
            generation: spec.generation,
            value_type: spec.value_type,
            value_size,
            operation: spec.operation,
            parameters: ScanParameters::default(),
            metadata: spec.metadata,
            temporary,
            addresses: Some(BufWriter::new(addresses)),
            values: Some(BufWriter::new(values)),
            count: 0,
            last_address: None,
            address_checksum: ChecksumBuilder::new(),
            value_checksum: ChecksumBuilder::new(),
            _lock: lock,
        })
    }

    pub fn open_generation(&self, manifest: &ScanManifest) -> Result<GenerationReader> {
        let generation = self.generation_dir(&manifest.scan_id, manifest.generation);
        let mut addresses = File::open(generation.join("addresses.bin"))?;
        let mut values = File::open(generation.join("values.bin"))?;
        validate_header(
            &mut addresses,
            ADDRESS_MAGIC,
            manifest.target.pointer_width,
            8,
            manifest.result_count,
        )?;
        validate_header(
            &mut values,
            VALUE_MAGIC,
            manifest.target.pointer_width,
            manifest.value_size,
            manifest.result_count,
        )?;
        let checksum = self.read_checksum(manifest)?;
        Ok(GenerationReader {
            addresses: BufReader::new(addresses),
            values: BufReader::new(values),
            remaining: manifest.result_count,
            value_type: manifest.value_type,
            value_size: manifest.value_size as usize,
            address_checksum: StreamChecksumVerifier::new(checksum.addresses)?,
            value_checksum: StreamChecksumVerifier::new(checksum.values)?,
        })
    }

    pub fn active_manifest(&self, identity: &TargetIdentity) -> Result<Option<ScanManifest>> {
        let active_path = self.active_path(identity);
        if !active_path.exists() {
            return Ok(None);
        }
        let active: ActiveScan = serde_json::from_slice(&fs::read(&active_path)?)
            .context("Invalid active scan pointer")?;
        if active.schema_version != MANIFEST_SCHEMA_VERSION {
            bail!(
                "Unsupported active scan schema version {}",
                active.schema_version
            );
        }
        if active.target != *identity {
            bail!("Active scan target identity does not match the attached process");
        }
        let manifest = self.manifest(&active.scan_id)?;
        if manifest.target != *identity {
            bail!("Scan manifest target identity does not match the attached process");
        }
        Ok(Some(manifest))
    }

    pub fn manifest(&self, scan_id: &str) -> Result<ScanManifest> {
        let path = self.scan_dir(scan_id).join("manifest.json");
        let manifest: ScanManifest = serde_json::from_slice(
            &fs::read(&path).with_context(|| format!("Failed to read scan manifest {path:?}"))?,
        )
        .context("Invalid scan manifest")?;
        if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
            bail!(
                "Unsupported scan manifest schema version {}",
                manifest.schema_version
            );
        }
        Ok(manifest)
    }

    pub fn read_page(
        &self,
        manifest: &ScanManifest,
        offset: u64,
        limit: usize,
    ) -> Result<Vec<ScanResult>> {
        if offset >= manifest.result_count || limit == 0 {
            return Ok(Vec::new());
        }
        let available = manifest.result_count - offset;
        let count = usize::try_from(available.min(limit as u64))?;
        let generation = self.generation_dir(&manifest.scan_id, manifest.generation);
        let mut addresses = File::open(generation.join("addresses.bin"))?;
        let mut values = File::open(generation.join("values.bin"))?;
        validate_header(
            &mut addresses,
            ADDRESS_MAGIC,
            manifest.target.pointer_width,
            8,
            manifest.result_count,
        )?;
        validate_header(
            &mut values,
            VALUE_MAGIC,
            manifest.target.pointer_width,
            manifest.value_size,
            manifest.result_count,
        )?;
        let checksum = self.read_checksum(manifest)?;
        validate_checksum_range(
            &mut addresses,
            &checksum.addresses,
            manifest
                .result_count
                .checked_mul(8)
                .context("Address file size overflow")?,
            offset
                .checked_mul(8)
                .context("Address page offset overflow")?,
            (count as u64)
                .checked_mul(8)
                .context("Address page size overflow")?,
        )?;
        let value_size = u64::from(manifest.value_size);
        validate_checksum_range(
            &mut values,
            &checksum.values,
            manifest
                .result_count
                .checked_mul(value_size)
                .context("Value file size overflow")?,
            offset
                .checked_mul(value_size)
                .context("Value page offset overflow")?,
            (count as u64)
                .checked_mul(value_size)
                .context("Value page size overflow")?,
        )?;
        addresses.seek(SeekFrom::Start(
            HEADER_SIZE
                + offset
                    .checked_mul(8)
                    .context("Address page offset overflow")?,
        ))?;
        values.seek(SeekFrom::Start(
            HEADER_SIZE
                + offset
                    .checked_mul(u64::from(manifest.value_size))
                    .context("Value page offset overflow")?,
        ))?;
        let mut result = Vec::with_capacity(count);
        for _ in 0..count {
            let mut address = [0u8; 8];
            addresses.read_exact(&mut address)?;
            let mut value = vec![0u8; manifest.value_size as usize];
            values.read_exact(&mut value)?;
            result.push(ScanResult::new(
                usize::try_from(u64::from_le_bytes(address))
                    .context("Stored address exceeds host range")?,
                value,
                manifest.value_type,
            ));
        }
        Ok(result)
    }

    pub fn read_all(&self, manifest: &ScanManifest) -> Result<Vec<ScanResult>> {
        let count = usize::try_from(manifest.result_count)
            .context("Stored result count exceeds the host addressable range")?;
        self.read_page(manifest, 0, count)
    }

    pub fn reset_active(&self, identity: &TargetIdentity) -> Result<()> {
        let _lock = ScanWriteLock::acquire(&self.root, identity)?;
        let active_path = self.active_path(identity);
        if !active_path.exists() {
            return Ok(());
        }
        let active: ActiveScan = serde_json::from_slice(&fs::read(&active_path)?)?;
        let scan_dir = self.scan_dir(&active.scan_id);
        if scan_dir.exists() {
            fs::remove_dir_all(scan_dir)?;
        }
        fs::remove_file(&active_path)?;
        Ok(())
    }

    pub fn undo_active(&self, identity: &TargetIdentity) -> Result<ScanManifest> {
        let _lock = ScanWriteLock::acquire(&self.root, identity)?;
        let current = self
            .active_manifest(identity)?
            .context("No previous scan results. Run 'scan exact' first")?;
        let previous_generation = current
            .generation
            .checked_sub(1)
            .filter(|generation| *generation > 0)
            .context("The current scan is already at its first generation")?;
        let previous_path = self
            .generation_dir(&current.scan_id, previous_generation)
            .join("generation.json");
        let previous: ScanManifest =
            serde_json::from_slice(&fs::read(&previous_path).with_context(|| {
                format!("Failed to read generation manifest {previous_path:?}")
            })?)
            .context("Invalid generation manifest")?;
        if previous.schema_version != MANIFEST_SCHEMA_VERSION
            || previous.scan_id != current.scan_id
            || previous.target != *identity
            || previous.generation != previous_generation
        {
            bail!("Previous generation manifest does not match the active scan");
        }
        self.publish_manifest(&previous)?;
        let _ = fs::remove_dir_all(self.generation_dir(&current.scan_id, current.generation));
        Ok(previous)
    }

    pub fn cleanup_orphaned_temporary(&self) -> Result<usize> {
        if !self.root.exists() {
            return Ok(0);
        }
        let mut removed = 0usize;
        for scan in fs::read_dir(&self.root)? {
            let scan = scan?;
            if !scan.file_type()?.is_dir() || scan.file_name() == "active" {
                continue;
            }
            let temporary_root = scan.path().join("tmp");
            if !temporary_root.is_dir() {
                continue;
            }
            for temporary in fs::read_dir(temporary_root)? {
                let temporary = temporary?;
                let Some(owner_pid) = temporary_owner_pid(&temporary.file_name()) else {
                    continue;
                };
                if !crate::platform::windows::process_exists(owner_pid)? {
                    let path = temporary.path();
                    if temporary.file_type()?.is_dir() {
                        fs::remove_dir_all(path)?;
                    } else {
                        fs::remove_file(path)?;
                    }
                    removed = removed.saturating_add(1);
                }
            }
        }
        Ok(removed)
    }

    fn publish_manifest(&self, manifest: &ScanManifest) -> Result<()> {
        let scan_dir = self.scan_dir(&manifest.scan_id);
        fs::create_dir_all(&scan_dir)?;
        let active_path = self.active_path(&manifest.target);
        let previous = if active_path.exists() {
            Some(
                serde_json::from_slice::<ActiveScan>(&fs::read(&active_path)?)
                    .context("Invalid active scan pointer")?,
            )
        } else {
            None
        };
        atomic_json(&scan_dir.join("manifest.json"), manifest)?;
        if previous
            .as_ref()
            .is_some_and(|active| active.scan_id == manifest.scan_id)
        {
            return Ok(());
        }
        let active = ActiveScan {
            schema_version: MANIFEST_SCHEMA_VERSION,
            scan_id: manifest.scan_id.clone(),
            target: manifest.target.clone(),
        };
        atomic_json(&active_path, &active)?;
        if let Some(previous) = previous.filter(|active| active.scan_id != manifest.scan_id) {
            let old_scan = self.scan_dir(&previous.scan_id);
            if old_scan.exists() {
                let _ = fs::remove_dir_all(old_scan);
            }
        }
        Ok(())
    }

    fn scan_dir(&self, scan_id: &str) -> PathBuf {
        self.root.join(scan_id)
    }

    fn generation_dir(&self, scan_id: &str, generation: u64) -> PathBuf {
        self.scan_dir(scan_id)
            .join("generations")
            .join(format!("{generation:06}"))
    }

    fn active_path(&self, identity: &TargetIdentity) -> PathBuf {
        self.root
            .join("active")
            .join(format!("{}.json", identity_key(identity)))
    }

    fn read_checksum(&self, manifest: &ScanManifest) -> Result<GenerationChecksum> {
        let path = self
            .generation_dir(&manifest.scan_id, manifest.generation)
            .join("checksum.json");
        let checksum: GenerationChecksum = serde_json::from_slice(
            &fs::read(&path).with_context(|| format!("Failed to read checksum file {path:?}"))?,
        )
        .context("Invalid generation checksum")?;
        if checksum.schema_version != CHECKSUM_SCHEMA_VERSION
            || checksum.algorithm != CHECKSUM_ALGORITHM
            || checksum.block_size as usize != CHECKSUM_BLOCK_SIZE
        {
            bail!("Unsupported generation checksum format");
        }
        validate_checksum_count(
            &checksum.addresses,
            manifest
                .result_count
                .checked_mul(8)
                .context("Address file size overflow")?,
        )?;
        validate_checksum_count(
            &checksum.values,
            manifest
                .result_count
                .checked_mul(u64::from(manifest.value_size))
                .context("Value file size overflow")?,
        )?;
        Ok(checksum)
    }
}

pub struct GenerationWriter {
    store: ScanStore,
    scan_id: String,
    identity: TargetIdentity,
    generation: u64,
    value_type: ValueType,
    value_size: u32,
    operation: String,
    parameters: ScanParameters,
    metadata: ScanMetadata,
    temporary: PathBuf,
    addresses: Option<BufWriter<File>>,
    values: Option<BufWriter<File>>,
    count: u64,
    last_address: Option<u64>,
    address_checksum: ChecksumBuilder,
    value_checksum: ChecksumBuilder,
    _lock: ScanWriteLock,
}

struct ScanWriteLock {
    path: PathBuf,
    file: Option<File>,
}

impl ScanWriteLock {
    fn acquire(root: &Path, identity: &TargetIdentity) -> Result<Self> {
        let lock_root = root.join("locks");
        fs::create_dir_all(&lock_root)?;
        let path = lock_root.join(format!("{}.lock", identity_key(identity)));
        for _ in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    let mut lock = Self {
                        path: path.clone(),
                        file: Some(file),
                    };
                    let file = lock.file.as_mut().context("Scan lock file is closed")?;
                    writeln!(file, "{}", std::process::id())?;
                    file.sync_all()?;
                    return Ok(lock);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let owner = fs::read_to_string(&path)
                        .ok()
                        .and_then(|value| value.trim().parse::<u32>().ok());
                    if owner.is_some_and(|pid| {
                        crate::platform::windows::process_exists(pid).unwrap_or(true)
                    }) {
                        bail!("Another scan operation is already running for this target");
                    }
                    fs::remove_file(&path)
                        .with_context(|| format!("Failed to remove stale scan lock {path:?}"))?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        bail!("Failed to acquire scan operation lock")
    }
}

impl Drop for ScanWriteLock {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

impl GenerationWriter {
    pub fn push(&mut self, result: &ScanResult) -> Result<()> {
        if result.vtype != self.value_type {
            bail!("Scan generation contains mixed value types");
        }
        self.push_raw(result.address, &result.raw_bytes)
    }

    pub fn push_raw(&mut self, address: usize, raw_bytes: &[u8]) -> Result<()> {
        if raw_bytes.len() != self.value_size as usize {
            bail!(
                "Scan value width mismatch: expected {}, got {}",
                self.value_size,
                raw_bytes.len()
            );
        }
        let address = address as u64;
        if self
            .last_address
            .is_some_and(|last_address| address < last_address)
        {
            bail!("Scan generation addresses must be stored in ascending order");
        }
        let address_bytes = address.to_le_bytes();
        self.addresses
            .as_mut()
            .context("Generation address writer is closed")?
            .write_all(&address_bytes)?;
        self.values
            .as_mut()
            .context("Generation value writer is closed")?
            .write_all(raw_bytes)?;
        self.address_checksum.update(&address_bytes);
        self.value_checksum.update(raw_bytes);
        self.count = self
            .count
            .checked_add(1)
            .context("Scan result count overflow")?;
        self.last_address = Some(address);
        Ok(())
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn set_metadata(&mut self, metadata: ScanMetadata) {
        self.metadata = metadata;
    }

    pub fn set_parameters(&mut self, parameters: ScanParameters) {
        self.parameters = parameters;
    }

    pub fn commit(mut self) -> Result<ScanManifest> {
        let mut addresses = self
            .addresses
            .take()
            .context("Generation address writer is closed")?;
        let mut values = self
            .values
            .take()
            .context("Generation value writer is closed")?;
        addresses.flush()?;
        values.flush()?;
        let mut addresses = addresses.into_inner()?;
        let mut values = values.into_inner()?;
        update_count(&mut addresses, self.count)?;
        update_count(&mut values, self.count)?;
        addresses.sync_all()?;
        values.sync_all()?;
        drop(addresses);
        drop(values);

        let now = unix_millis()?;
        let manifest_path = self.store.scan_dir(&self.scan_id).join("manifest.json");
        let is_new_scan = !manifest_path.exists();
        let created = if !is_new_scan {
            self.store.manifest(&self.scan_id)?.created_unix_ms
        } else {
            now
        };
        let manifest = ScanManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            scan_id: self.scan_id.clone(),
            target: self.identity.clone(),
            generation: self.generation,
            result_count: self.count,
            value_type: self.value_type,
            value_size: self.value_size,
            operation: self.operation.clone(),
            parameters: self.parameters.clone(),
            metadata: self.metadata.clone(),
            created_unix_ms: created,
            updated_unix_ms: now,
        };
        let checksum = GenerationChecksum {
            schema_version: CHECKSUM_SCHEMA_VERSION,
            algorithm: CHECKSUM_ALGORITHM.to_string(),
            block_size: CHECKSUM_BLOCK_SIZE as u32,
            addresses: self.address_checksum.finish(),
            values: self.value_checksum.finish(),
        };
        atomic_json(&self.temporary.join("checksum.json"), &checksum)?;
        atomic_json(&self.temporary.join("generation.json"), &manifest)?;

        let destination = self.store.generation_dir(&self.scan_id, self.generation);
        if destination.exists() {
            bail!("Scan generation {} already exists", self.generation);
        }
        fs::rename(&self.temporary, &destination)?;
        if let Err(error) = self.store.publish_manifest(&manifest) {
            if is_new_scan {
                let _ = fs::remove_dir_all(self.store.scan_dir(&self.scan_id));
            } else {
                let _ = fs::remove_dir_all(&destination);
            }
            return Err(error);
        }
        Ok(manifest)
    }
}

pub struct GenerationReader {
    addresses: BufReader<File>,
    values: BufReader<File>,
    remaining: u64,
    value_type: ValueType,
    value_size: usize,
    address_checksum: StreamChecksumVerifier,
    value_checksum: StreamChecksumVerifier,
}

impl GenerationReader {
    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    pub fn read_batch(&mut self, limit: usize) -> Result<Vec<ScanResult>> {
        if limit == 0 || self.remaining == 0 {
            return Ok(Vec::new());
        }
        let count = usize::try_from(self.remaining.min(limit as u64))?;
        let mut results = Vec::with_capacity(count);
        for _ in 0..count {
            let mut address = [0u8; 8];
            self.addresses.read_exact(&mut address)?;
            let mut raw_bytes = vec![0u8; self.value_size];
            self.values.read_exact(&mut raw_bytes)?;
            self.address_checksum.update(&address)?;
            self.value_checksum.update(&raw_bytes)?;
            results.push(ScanResult::new(
                usize::try_from(u64::from_le_bytes(address))
                    .context("Stored address exceeds host range")?,
                raw_bytes,
                self.value_type,
            ));
        }
        self.remaining -= count as u64;
        if self.remaining == 0 {
            self.address_checksum.finish()?;
            self.value_checksum.finish()?;
        }
        Ok(results)
    }
}

impl Drop for GenerationWriter {
    fn drop(&mut self) {
        if self.temporary.exists() {
            let _ = fs::remove_dir_all(&self.temporary);
        }
    }
}

#[derive(Debug)]
struct ChecksumBuilder {
    state: u64,
    filled: usize,
    blocks: Vec<String>,
}

impl ChecksumBuilder {
    fn new() -> Self {
        Self {
            state: fnv_offset(),
            filled: 0,
            blocks: Vec::new(),
        }
    }

    fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let available = CHECKSUM_BLOCK_SIZE - self.filled;
            let take = available.min(bytes.len());
            self.state = fnv_update(self.state, &bytes[..take]);
            self.filled += take;
            bytes = &bytes[take..];
            if self.filled == CHECKSUM_BLOCK_SIZE {
                self.blocks.push(format!("{:016X}", self.state));
                self.state = fnv_offset();
                self.filled = 0;
            }
        }
    }

    fn finish(&mut self) -> Vec<String> {
        if self.filled > 0 {
            self.blocks.push(format!("{:016X}", self.state));
            self.state = fnv_offset();
            self.filled = 0;
        }
        std::mem::take(&mut self.blocks)
    }
}

struct StreamChecksumVerifier {
    expected: Vec<u64>,
    block_index: usize,
    state: u64,
    filled: usize,
}

impl StreamChecksumVerifier {
    fn new(expected: Vec<String>) -> Result<Self> {
        Ok(Self {
            expected: expected
                .into_iter()
                .map(|value| {
                    u64::from_str_radix(&value, 16).context("Invalid generation checksum value")
                })
                .collect::<Result<Vec<_>>>()?,
            block_index: 0,
            state: fnv_offset(),
            filled: 0,
        })
    }

    fn update(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let available = CHECKSUM_BLOCK_SIZE - self.filled;
            let take = available.min(bytes.len());
            self.state = fnv_update(self.state, &bytes[..take]);
            self.filled += take;
            bytes = &bytes[take..];
            if self.filled == CHECKSUM_BLOCK_SIZE {
                self.verify_block()?;
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.filled > 0 {
            self.verify_block()?;
        }
        if self.block_index != self.expected.len() {
            bail!("Generation checksum block count does not match result data");
        }
        Ok(())
    }

    fn verify_block(&mut self) -> Result<()> {
        let expected = self
            .expected
            .get(self.block_index)
            .context("Generation checksum is missing a data block")?;
        if self.state != *expected {
            bail!("Scan result checksum mismatch");
        }
        self.block_index += 1;
        self.state = fnv_offset();
        self.filled = 0;
        Ok(())
    }
}

fn validate_checksum_count(checksums: &[String], data_length: u64) -> Result<()> {
    let block_size = CHECKSUM_BLOCK_SIZE as u64;
    let expected = data_length.div_ceil(block_size);
    if checksums.len() as u64 != expected {
        bail!("Generation checksum block count does not match result data");
    }
    Ok(())
}

fn validate_checksum_range(
    file: &mut File,
    checksums: &[String],
    data_length: u64,
    offset: u64,
    length: u64,
) -> Result<()> {
    if length == 0 {
        return Ok(());
    }
    let end = offset
        .checked_add(length)
        .context("Checksum range overflow")?;
    if end > data_length {
        bail!("Checksum range exceeds result data");
    }
    let block_size = CHECKSUM_BLOCK_SIZE as u64;
    let first_block = offset / block_size;
    let last_block = (end - 1) / block_size;
    for block_index in first_block..=last_block {
        let block_offset = block_index
            .checked_mul(block_size)
            .context("Checksum block offset overflow")?;
        let block_length = (data_length - block_offset).min(block_size);
        let mut bytes = vec![0u8; usize::try_from(block_length)?];
        file.seek(SeekFrom::Start(
            HEADER_SIZE
                .checked_add(block_offset)
                .context("Checksum file offset overflow")?,
        ))?;
        file.read_exact(&mut bytes)?;
        let actual = fnv_update(fnv_offset(), &bytes);
        let expected = checksums
            .get(usize::try_from(block_index)?)
            .context("Generation checksum is missing a data block")?;
        let expected =
            u64::from_str_radix(expected, 16).context("Invalid generation checksum value")?;
        if actual != expected {
            bail!("Scan result checksum mismatch");
        }
    }
    Ok(())
}

fn fnv_offset() -> u64 {
    0xcbf2_9ce4_8422_2325
}

fn fnv_update(mut state: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        state ^= u64::from(*byte);
        state = state.wrapping_mul(0x1000_0000_01b3);
    }
    state
}

fn write_header(
    file: &mut File,
    magic: &[u8; 8],
    pointer_width: u8,
    record_size: u32,
    count: u64,
) -> Result<()> {
    file.write_all(magic)?;
    file.write_all(&FILE_SCHEMA_VERSION.to_le_bytes())?;
    file.write_all(&ENDIAN_MARKER.to_le_bytes())?;
    file.write_all(&[pointer_width, 0, 0, 0])?;
    file.write_all(&record_size.to_le_bytes())?;
    file.write_all(&count.to_le_bytes())?;
    Ok(())
}

fn update_count(file: &mut File, count: u64) -> Result<()> {
    file.seek(SeekFrom::Start(24))?;
    file.write_all(&count.to_le_bytes())?;
    file.seek(SeekFrom::End(0))?;
    Ok(())
}

fn validate_header(
    file: &mut File,
    expected_magic: &[u8; 8],
    pointer_width: u8,
    record_size: u32,
    count: u64,
) -> Result<()> {
    let mut header = [0u8; HEADER_SIZE as usize];
    file.read_exact(&mut header)?;
    if &header[..8] != expected_magic {
        bail!("Invalid scan result file magic");
    }
    if u32::from_le_bytes(header[8..12].try_into().unwrap()) != FILE_SCHEMA_VERSION {
        bail!("Unsupported scan result file version");
    }
    if u32::from_le_bytes(header[12..16].try_into().unwrap()) != ENDIAN_MARKER {
        bail!("Scan result endianness marker does not match");
    }
    if header[16] != pointer_width {
        bail!("Scan result pointer width does not match manifest");
    }
    if u32::from_le_bytes(header[20..24].try_into().unwrap()) != record_size {
        bail!("Scan result record size does not match manifest");
    }
    if u64::from_le_bytes(header[24..32].try_into().unwrap()) != count {
        bail!("Scan result count does not match manifest");
    }
    let expected_length = HEADER_SIZE
        .checked_add(
            count
                .checked_mul(u64::from(record_size))
                .context("Result file size overflow")?,
        )
        .context("Result file size overflow")?;
    if file.metadata()?.len() != expected_length {
        bail!("Scan result file length does not match its header");
    }
    Ok(())
}

fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path
        .parent()
        .context("State file has no parent directory")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(unique_name("json"));
    let mut file = BufWriter::new(File::create(&temporary)?);
    serde_json::to_writer_pretty(&mut file, value)?;
    file.flush()?;
    let file = file.into_inner()?;
    file.sync_all()?;
    drop(file);
    let publish = if path.exists() {
        crate::platform::windows::atomic_replace(&temporary, path)
    } else {
        fs::rename(&temporary, path).map_err(Into::into)
    };
    if let Err(error) = publish {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

fn identity_key(identity: &TargetIdentity) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in identity
        .normalized_image_path
        .as_bytes()
        .iter()
        .copied()
        .chain(identity.creation_time.to_le_bytes())
        .chain([identity.pointer_width, u8::from(identity.is_64bit)])
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    format!("{:08X}-{hash:016X}", identity.pid)
}

fn unique_name(prefix: &str) -> String {
    let counter = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(".{prefix}.tmp-{}-{counter}", std::process::id())
}

fn temporary_owner_pid(name: &std::ffi::OsStr) -> Option<u32> {
    name.to_str()?
        .strip_prefix(".generation.tmp-")?
        .split('-')
        .next()?
        .parse()
        .ok()
}

fn unix_millis() -> Result<u64> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("System clock is before the Unix epoch")?
        .as_millis();
    u64::try_from(millis).context("System time exceeds u64 milliseconds")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> TargetIdentity {
        TargetIdentity {
            pid: 42,
            creation_time: 123,
            normalized_image_path: "c:\\game.exe".into(),
            is_64bit: true,
            pointer_width: 8,
        }
    }

    #[test]
    fn generation_roundtrip_and_paging() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let mut writer = store
            .begin_generation(GenerationSpec {
                scan_id: scan_id.clone(),
                identity: identity.clone(),
                generation: 1,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "exact:i32".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap();
        writer.set_parameters(ScanParameters {
            mode: Some("exact".into()),
            operand: Some("14".into()),
            region: Some(ScanRange {
                start: 0x1000,
                end: 0x2000,
            }),
            encoding: None,
            alignment: 1,
            writable: false,
            executable: false,
        });
        for index in 0..25usize {
            writer
                .push(&ScanResult::new(
                    0x1000 + index * 4,
                    (index as i32).to_le_bytes().to_vec(),
                    ValueType::I32,
                ))
                .unwrap();
        }
        let manifest = writer.commit().unwrap();
        assert_eq!(manifest.result_count, 25);
        assert_eq!(manifest.parameters.mode.as_deref(), Some("exact"));
        assert_eq!(manifest.parameters.operand.as_deref(), Some("14"));
        let page = store.read_page(&manifest, 10, 5).unwrap();
        assert_eq!(page.len(), 5);
        assert_eq!(page[0].address, 0x1028);
        assert_eq!(page[4].raw_bytes, 14i32.to_le_bytes());
        assert_eq!(
            store.active_manifest(&identity).unwrap().unwrap().scan_id,
            scan_id
        );

        let mut reader = store.open_generation(&manifest).unwrap();
        assert_eq!(reader.remaining(), 25);
        assert_eq!(reader.read_batch(7).unwrap().len(), 7);
        assert_eq!(reader.remaining(), 18);
        assert_eq!(reader.read_batch(100).unwrap().len(), 18);
        assert_eq!(reader.remaining(), 0);
        assert!(reader.read_batch(1).unwrap().is_empty());
    }

    #[test]
    fn ten_million_result_generation_is_paged_without_loading_all_results() {
        const RESULT_COUNT: usize = 10_000_000;
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let mut writer = store
            .begin_generation(GenerationSpec {
                scan_id,
                identity,
                generation: 1,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "stage9-pressure".into(),
                metadata: ScanMetadata::complete(RESULT_COUNT),
            })
            .unwrap();

        for index in 0..RESULT_COUNT {
            writer
                .push_raw(0x1000 + index * 4, &(index as u32).to_le_bytes())
                .unwrap();
        }
        let manifest = writer.commit().unwrap();
        assert_eq!(manifest.result_count, RESULT_COUNT as u64);

        let page = store
            .read_page(&manifest, RESULT_COUNT as u64 - 20, 20)
            .unwrap();
        assert_eq!(page.len(), 20);
        assert_eq!(page[0].address, 0x1000 + (RESULT_COUNT - 20) * 4);
        assert_eq!(
            page[19].raw_bytes,
            ((RESULT_COUNT - 1) as u32).to_le_bytes()
        );

        let generation = store.generation_dir(&manifest.scan_id, manifest.generation);
        assert_eq!(
            fs::metadata(generation.join("addresses.bin"))
                .unwrap()
                .len(),
            HEADER_SIZE + RESULT_COUNT as u64 * 8
        );
        assert_eq!(
            fs::metadata(generation.join("values.bin")).unwrap().len(),
            HEADER_SIZE + RESULT_COUNT as u64 * 4
        );
    }

    #[test]
    fn corrupt_file_length_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let mut writer = store
            .begin_generation(GenerationSpec {
                scan_id: scan_id.clone(),
                identity,
                generation: 1,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "exact:i32".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap();
        writer
            .push(&ScanResult::new(
                0x1000,
                1i32.to_le_bytes().to_vec(),
                ValueType::I32,
            ))
            .unwrap();
        let manifest = writer.commit().unwrap();
        let values = store
            .generation_dir(&manifest.scan_id, manifest.generation)
            .join("values.bin");
        File::options()
            .append(true)
            .open(values)
            .unwrap()
            .write_all(&[0])
            .unwrap();
        assert!(store.read_page(&manifest, 0, 1).is_err());
    }

    #[test]
    fn same_length_corruption_is_rejected_by_page_and_stream_readers() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let mut writer = store
            .begin_generation(GenerationSpec {
                scan_id,
                identity,
                generation: 1,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "exact:i32".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap();
        writer.push_raw(0x1000, &1i32.to_le_bytes()).unwrap();
        let manifest = writer.commit().unwrap();
        let values = store
            .generation_dir(&manifest.scan_id, manifest.generation)
            .join("values.bin");
        let mut file = File::options().write(true).open(values).unwrap();
        file.seek(SeekFrom::Start(HEADER_SIZE)).unwrap();
        file.write_all(&[0xFF]).unwrap();

        assert!(store.read_page(&manifest, 0, 1).is_err());
        let mut reader = store.open_generation(&manifest).unwrap();
        assert!(reader.read_batch(1).is_err());
    }

    #[test]
    fn failed_generation_does_not_replace_active_manifest() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let first = store
            .begin_generation(GenerationSpec {
                scan_id: scan_id.clone(),
                identity: identity.clone(),
                generation: 1,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "exact:i32".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap()
            .commit()
            .unwrap();

        let second = store
            .begin_generation(GenerationSpec {
                scan_id: scan_id.clone(),
                identity: identity.clone(),
                generation: 2,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "changed".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap();
        fs::create_dir(store.generation_dir(&scan_id, 2)).unwrap();
        assert!(second.commit().is_err());
        assert_eq!(
            store
                .active_manifest(&identity)
                .unwrap()
                .unwrap()
                .generation,
            first.generation
        );
    }

    #[test]
    fn active_pointer_publish_failure_removes_new_scan_generation() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let mut writer = store
            .begin_generation(GenerationSpec {
                scan_id: scan_id.clone(),
                identity: identity.clone(),
                generation: 1,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "publish-failure".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap();
        writer.push_raw(0x1000, &1i32.to_le_bytes()).unwrap();

        fs::create_dir(store.active_path(&identity)).unwrap();
        assert!(writer.commit().is_err());
        assert!(!store.scan_dir(&scan_id).exists());
        assert!(store.active_manifest(&identity).is_err());
    }

    #[test]
    fn corrupt_manifest_active_pointer_and_checksum_fail_explicitly() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let mut writer = store
            .begin_generation(GenerationSpec {
                scan_id: scan_id.clone(),
                identity: identity.clone(),
                generation: 1,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "corruption-contract".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap();
        writer.push_raw(0x1000, &1i32.to_le_bytes()).unwrap();
        let manifest = writer.commit().unwrap();

        let manifest_path = store.scan_dir(&scan_id).join("manifest.json");
        let valid_manifest = fs::read(&manifest_path).unwrap();
        fs::write(&manifest_path, b"{").unwrap();
        let error = store.manifest(&scan_id).unwrap_err().to_string();
        assert!(error.contains("Invalid scan manifest"));
        fs::write(&manifest_path, valid_manifest).unwrap();

        let active_path = store.active_path(&identity);
        let valid_active = fs::read(&active_path).unwrap();
        fs::write(&active_path, b"not-json").unwrap();
        let error = store.active_manifest(&identity).unwrap_err().to_string();
        assert!(error.contains("Invalid active scan pointer"));
        fs::write(&active_path, valid_active).unwrap();

        let checksum_path = store
            .generation_dir(&scan_id, manifest.generation)
            .join("checksum.json");
        fs::write(&checksum_path, b"[]").unwrap();
        let error = store.read_page(&manifest, 0, 1).unwrap_err().to_string();
        assert!(error.contains("Invalid generation checksum"));
    }

    #[test]
    fn undo_restores_previous_generation_and_removes_the_abandoned_tip() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let first = store
            .begin_generation(GenerationSpec {
                scan_id: scan_id.clone(),
                identity: identity.clone(),
                generation: 1,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "exact:i32".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap()
            .commit()
            .unwrap();
        let second = store
            .begin_generation(GenerationSpec {
                scan_id: scan_id.clone(),
                identity: identity.clone(),
                generation: 2,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "changed".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap()
            .commit()
            .unwrap();

        assert_eq!(second.generation, 2);
        let restored = store.undo_active(&identity).unwrap();
        assert_eq!(restored.generation, first.generation);
        assert_eq!(
            store
                .active_manifest(&identity)
                .unwrap()
                .unwrap()
                .generation,
            1
        );
        assert!(!store.generation_dir(&scan_id, 2).exists());
    }

    #[test]
    fn writer_rejects_descending_addresses() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let mut writer = store
            .begin_generation(GenerationSpec {
                scan_id,
                identity,
                generation: 1,
                value_type: ValueType::I32,
                value_size: 4,
                operation: "exact:i32".into(),
                metadata: ScanMetadata::complete(1),
            })
            .unwrap();
        writer.push_raw(0x2000, &1i32.to_le_bytes()).unwrap();
        assert!(writer.push_raw(0x1000, &2i32.to_le_bytes()).is_err());
    }

    #[test]
    fn orphaned_generation_temporary_directories_are_removed() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let orphan = directory
            .path()
            .join("orphan-scan")
            .join("tmp")
            .join(".generation.tmp-4294967295-0");
        fs::create_dir_all(&orphan).unwrap();
        File::create(orphan.join("partial.bin")).unwrap();

        assert_eq!(store.cleanup_orphaned_temporary().unwrap(), 1);
        assert!(!orphan.exists());
    }

    #[test]
    fn dropping_uncommitted_generation_removes_temporary_state() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let temporary = {
            let mut writer = store
                .begin_generation(GenerationSpec {
                    scan_id,
                    identity,
                    generation: 1,
                    value_type: ValueType::I32,
                    value_size: 4,
                    operation: "cancelled".into(),
                    metadata: ScanMetadata::complete(1),
                })
                .unwrap();
            writer.push_raw(0x1000, &1i32.to_le_bytes()).unwrap();
            writer.temporary.clone()
        };
        assert!(!temporary.exists());
    }

    #[test]
    fn mutated_manifest_corpus_never_panics_or_skips_schema_validation() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let scan_id = "mutation-corpus";
        let scan_dir = store.scan_dir(scan_id);
        fs::create_dir_all(&scan_dir).unwrap();
        let path = scan_dir.join("manifest.json");
        let mut state = 0xA409_3822_299F_31D0u64;

        for case in 0..2_000usize {
            let length = 1 + (state as usize % 512);
            let bytes = (0..length)
                .map(|_| {
                    state = state
                        .wrapping_mul(2_862_933_555_777_941_757)
                        .wrapping_add(3_037_000_493);
                    0x20 + (state % 95) as u8
                })
                .collect::<Vec<_>>();
            fs::write(&path, bytes).unwrap();
            if let Ok(manifest) = store.manifest(scan_id) {
                assert_eq!(
                    manifest.schema_version, MANIFEST_SCHEMA_VERSION,
                    "case {case}"
                );
            }
        }
    }

    #[test]
    fn only_one_generation_writer_can_mutate_a_target() {
        let directory = tempfile::tempdir().unwrap();
        let store = ScanStore::new(directory.path());
        let identity = identity();
        let scan_id = store.create_scan_id(&identity).unwrap();
        let spec = GenerationSpec {
            scan_id,
            identity,
            generation: 1,
            value_type: ValueType::I32,
            value_size: 4,
            operation: "exact:i32".into(),
            metadata: ScanMetadata::complete(1),
        };
        let writer = store.begin_generation(spec.clone()).unwrap();
        assert!(store.begin_generation(spec.clone()).is_err());
        drop(writer);
        assert!(store.begin_generation(spec).is_ok());
    }
}
