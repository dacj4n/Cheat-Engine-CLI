//! Versioned structure definitions and immutable multi-instance snapshots.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::backend::TargetIdentity;

pub const STRUCTURE_DEFINITION_SCHEMA_VERSION: u32 = 1;
pub const STRUCTURE_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const MAX_STRUCTURE_SIZE: u32 = 1024 * 1024;
pub const MAX_STRUCTURE_FIELDS: usize = 1024;
pub const MAX_STRUCTURE_INSTANCES: usize = 256;
pub const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x100_0000_01b3;
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StructureFieldType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    Pointer,
    Bytes { length: u32 },
    Utf8 { length: u32 },
    Utf16 { characters: u32 },
    Nested { definition_id: String, size: u32 },
}

impl StructureFieldType {
    pub fn byte_size(&self, pointer_width: u8) -> Result<u32> {
        let size = match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::F64 => 8,
            Self::Pointer => u32::from(pointer_width),
            Self::Bytes { length } | Self::Utf8 { length } => *length,
            Self::Utf16 { characters } => characters
                .checked_mul(2)
                .context("UTF-16 structure field size overflow")?,
            Self::Nested { size, .. } => *size,
        };
        if size == 0 {
            bail!("Structure fields cannot have zero size");
        }
        Ok(size)
    }

    pub fn label(&self) -> String {
        match self {
            Self::I8 => "i8".into(),
            Self::U8 => "u8".into(),
            Self::I16 => "i16".into(),
            Self::U16 => "u16".into(),
            Self::I32 => "i32".into(),
            Self::U32 => "u32".into(),
            Self::I64 => "i64".into(),
            Self::U64 => "u64".into(),
            Self::F32 => "f32".into(),
            Self::F64 => "f64".into(),
            Self::Pointer => "ptr".into(),
            Self::Bytes { length } => format!("bytes[{length}]"),
            Self::Utf8 { length } => format!("utf8[{length}]"),
            Self::Utf16 { characters } => format!("utf16[{characters}]"),
            Self::Nested { definition_id, .. } => format!("struct[{definition_id}]"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureField {
    pub name: String,
    pub offset: u32,
    pub field_type: StructureFieldType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureDefinition {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub size: u32,
    pub fields: Vec<StructureField>,
    pub created_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureSnapshotInstance {
    pub expression: String,
    pub address: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureSnapshotManifest {
    pub schema_version: u32,
    pub id: String,
    pub definition: StructureDefinition,
    pub target: TargetIdentity,
    pub instances: Vec<StructureSnapshotInstance>,
    pub created_at_unix_ms: u64,
    pub stride: u32,
    pub data_file: String,
    pub data_bytes: u64,
    pub data_checksum: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StructureSnapshotSummary {
    pub schema_version: u32,
    pub id: String,
    pub definition_id: String,
    pub definition_name: String,
    pub target: TargetIdentity,
    pub instances: usize,
    pub stride: u32,
    pub data_bytes: u64,
    pub created_at_unix_ms: u64,
    pub checksum_verified: bool,
}

#[derive(Debug, Clone)]
pub struct LoadedStructureSnapshot {
    pub manifest: StructureSnapshotManifest,
    pub data: Vec<u8>,
}

pub fn create_definition(
    name: String,
    size: u32,
    fields: Vec<StructureField>,
) -> Result<StructureDefinition> {
    let id = next_id("STRUCT");
    let definition = StructureDefinition {
        schema_version: STRUCTURE_DEFINITION_SCHEMA_VERSION,
        id: id.clone(),
        name,
        size,
        fields,
        created_at_unix_ms: unix_millis(),
    };
    validate_definition(&definition)?;
    let root = definitions_root();
    fs::create_dir_all(&root)?;
    write_json_atomic(&root.join(format!("{id}.json")), &definition)?;
    Ok(definition)
}

pub fn list_definitions() -> Result<Vec<StructureDefinition>> {
    let root = definitions_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut definitions = Vec::new();
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let definition: StructureDefinition = read_json(&path)?;
        validate_definition(&definition)?;
        if path.file_stem().and_then(|value| value.to_str()) != Some(&definition.id) {
            bail!("Structure definition identity is inconsistent");
        }
        definitions.push(definition);
    }
    definitions.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(definitions)
}

pub fn load_definition(id: &str) -> Result<StructureDefinition> {
    validate_id(id)?;
    let definition: StructureDefinition = read_json(&definition_path(id))
        .with_context(|| format!("Structure definition {id} was not found"))?;
    validate_definition(&definition)?;
    if definition.id != id {
        bail!("Structure definition identity is inconsistent");
    }
    Ok(definition)
}

pub fn remove_definition(id: &str) -> Result<StructureDefinition> {
    let definition = load_definition(id)?;
    for other in list_definitions()? {
        if other.id != id
            && other.fields.iter().any(|field| {
                matches!(
                    &field.field_type,
                    StructureFieldType::Nested { definition_id, .. } if definition_id == id
                )
            })
        {
            bail!("Structure definition {id} is referenced by {}", other.id);
        }
    }
    if list_snapshots()?
        .iter()
        .any(|snapshot| snapshot.definition_id == id)
    {
        bail!("Structure definition {id} is referenced by a snapshot");
    }
    let source = definition_path(id);
    let destination = crate::state::root()
        .join("structures/removed/definitions")
        .join(format!("{id}.json"));
    if destination.exists() {
        bail!("Removed structure quarantine already contains {id}");
    }
    fs::create_dir_all(destination.parent().expect("fixed parent"))?;
    fs::rename(source, destination)?;
    Ok(definition)
}

pub fn publish_snapshot(
    definition: StructureDefinition,
    target: TargetIdentity,
    instances: Vec<StructureSnapshotInstance>,
    data: &[u8],
) -> Result<StructureSnapshotSummary> {
    validate_definition(&definition)?;
    if instances.is_empty() || instances.len() > MAX_STRUCTURE_INSTANCES {
        bail!("Structure snapshots require between 1 and {MAX_STRUCTURE_INSTANCES} instances");
    }
    let expected = u64::from(definition.size)
        .checked_mul(instances.len() as u64)
        .context("Structure snapshot size overflow")?;
    if expected > MAX_SNAPSHOT_BYTES || data.len() as u64 != expected {
        bail!("Structure snapshot data size is inconsistent or exceeds the 16 MiB budget");
    }
    let id = next_id("SSNAP");
    let stride = definition.size;
    let root = snapshots_root();
    fs::create_dir_all(&root)?;
    let temporary = root.join(format!(".{id}-{}.tmp", std::process::id()));
    let final_path = root.join(&id);
    fs::create_dir(&temporary)?;
    let result = (|| {
        let data_file = "data.bin";
        let data_path = temporary.join(data_file);
        let mut writer = BufWriter::new(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&data_path)?,
        );
        writer.write_all(data)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        drop(writer);
        let manifest = StructureSnapshotManifest {
            schema_version: STRUCTURE_SNAPSHOT_SCHEMA_VERSION,
            id: id.clone(),
            definition,
            target,
            instances,
            created_at_unix_ms: unix_millis(),
            stride,
            data_file: data_file.into(),
            data_bytes: expected,
            data_checksum: checksum(data),
        };
        write_json_new(&temporary.join("manifest.json"), &manifest)?;
        validate_snapshot(&manifest, &temporary, true)?;
        fs::rename(&temporary, &final_path)?;
        Ok(snapshot_summary(&manifest, true))
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&temporary);
    }
    result
}

pub fn list_snapshots() -> Result<Vec<StructureSnapshotSummary>> {
    let root = snapshots_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut snapshots = Vec::new();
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
        let manifest = load_snapshot_manifest(&directory)?;
        validate_snapshot(&manifest, &directory, false)?;
        snapshots.push(snapshot_summary(&manifest, false));
    }
    snapshots.sort_by(|left, right| {
        right
            .created_at_unix_ms
            .cmp(&left.created_at_unix_ms)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(snapshots)
}

pub fn show_snapshot(id: &str) -> Result<StructureSnapshotSummary> {
    let snapshot = load_snapshot(id)?;
    Ok(snapshot_summary(&snapshot.manifest, true))
}

pub fn load_snapshot(id: &str) -> Result<LoadedStructureSnapshot> {
    let directory = snapshot_path(id)?;
    let manifest = load_snapshot_manifest(&directory)
        .with_context(|| format!("Structure snapshot {id} was not found"))?;
    validate_snapshot(&manifest, &directory, true)?;
    let data = fs::read(directory.join(&manifest.data_file))?;
    Ok(LoadedStructureSnapshot { manifest, data })
}

pub(crate) fn snapshot_path(id: &str) -> Result<PathBuf> {
    validate_id(id)?;
    Ok(snapshots_root().join(id))
}

fn validate_definition(definition: &StructureDefinition) -> Result<()> {
    validate_id(&definition.id)?;
    if definition.schema_version != STRUCTURE_DEFINITION_SCHEMA_VERSION
        || definition.name.trim().is_empty()
        || definition.name.len() > 128
        || definition.size == 0
        || definition.size > MAX_STRUCTURE_SIZE
        || definition.fields.len() > MAX_STRUCTURE_FIELDS
    {
        bail!("Unsupported or inconsistent structure definition");
    }
    let mut names = std::collections::BTreeSet::new();
    for field in &definition.fields {
        if field.name.trim().is_empty()
            || field.name.len() > 128
            || !names.insert(field.name.to_ascii_lowercase())
        {
            bail!("Structure field names must be non-empty and unique");
        }
        let size = field.field_type.byte_size(8)?;
        if field
            .offset
            .checked_add(size)
            .is_none_or(|end| end > definition.size)
        {
            bail!("Structure field {} exceeds the definition size", field.name);
        }
    }
    Ok(())
}

fn validate_snapshot(
    manifest: &StructureSnapshotManifest,
    directory: &Path,
    verify_checksum: bool,
) -> Result<()> {
    validate_definition(&manifest.definition)?;
    validate_id(&manifest.id)?;
    if manifest.schema_version != STRUCTURE_SNAPSHOT_SCHEMA_VERSION
        || manifest.stride != manifest.definition.size
        || manifest.data_file != "data.bin"
        || manifest.instances.is_empty()
        || manifest.instances.len() > MAX_STRUCTURE_INSTANCES
        || manifest
            .instances
            .iter()
            .any(|instance| instance.expression.is_empty())
        || manifest.target.is_64bit != (manifest.target.pointer_width == 8)
    {
        bail!("Unsupported or inconsistent structure snapshot manifest");
    }
    let expected = u64::from(manifest.stride)
        .checked_mul(manifest.instances.len() as u64)
        .context("Structure snapshot size overflow")?;
    if expected != manifest.data_bytes
        || expected > MAX_SNAPSHOT_BYTES
        || fs::metadata(directory.join(&manifest.data_file))?.len() != expected
    {
        bail!("Structure snapshot data length is inconsistent");
    }
    if directory
        .file_name()
        .and_then(|name| name.to_str())
        .is_none_or(|name| name != manifest.id && !name.starts_with('.'))
    {
        bail!("Structure snapshot identity is inconsistent");
    }
    if verify_checksum {
        let data = fs::read(directory.join(&manifest.data_file))?;
        if checksum(&data) != manifest.data_checksum {
            bail!("Structure snapshot checksum is inconsistent");
        }
    }
    Ok(())
}

fn snapshot_summary(
    manifest: &StructureSnapshotManifest,
    checksum_verified: bool,
) -> StructureSnapshotSummary {
    StructureSnapshotSummary {
        schema_version: manifest.schema_version,
        id: manifest.id.clone(),
        definition_id: manifest.definition.id.clone(),
        definition_name: manifest.definition.name.clone(),
        target: manifest.target.clone(),
        instances: manifest.instances.len(),
        stride: manifest.stride,
        data_bytes: manifest.data_bytes,
        created_at_unix_ms: manifest.created_at_unix_ms,
        checksum_verified,
    }
}

fn load_snapshot_manifest(directory: &Path) -> Result<StructureSnapshotManifest> {
    read_json(&directory.join("manifest.json"))
}

fn definition_path(id: &str) -> PathBuf {
    definitions_root().join(format!("{id}.json"))
}

fn definitions_root() -> PathBuf {
    crate::state::root().join("structures/definitions")
}

fn snapshots_root() -> PathBuf {
    crate::state::root().join("structures/snapshots")
}

fn validate_id(id: &str) -> Result<()> {
    if id.is_empty()
        || !id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        bail!("Invalid structure state ID");
    }
    Ok(())
}

fn next_id(prefix: &str) -> String {
    format!(
        "{prefix}-{:016X}-{:08X}",
        unix_millis(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    )
}

fn write_json_atomic(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path
        .parent()
        .context("Structure state path has no parent")?;
    let temporary = parent.join(format!(
        ".{}-{}-{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    write_json_new(&temporary, value)?;
    if path.exists() {
        let _ = fs::remove_file(&temporary);
        bail!("Structure state already exists");
    }
    fs::rename(&temporary, path)?;
    Ok(())
}

fn write_json_new(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut writer = BufWriter::new(OpenOptions::new().create_new(true).write(true).open(path)?);
    serde_json::to_writer_pretty(&mut writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    serde_json::from_reader(BufReader::new(File::open(path)?)).context("Invalid structure state")
}

fn checksum(bytes: &[u8]) -> String {
    let mut checksum = FNV_OFFSET;
    for byte in bytes {
        checksum ^= u64::from(*byte);
        checksum = checksum.wrapping_mul(FNV_PRIME);
    }
    format!("{checksum:016X}")
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
