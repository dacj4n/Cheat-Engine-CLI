//! Structure definition parsing, atomic capture, and offline comparison.

use std::collections::BTreeSet;

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::engine::Session;
use crate::storage::structure_store::{
    self, LoadedStructureSnapshot, StructureField, StructureFieldType, StructureSnapshotInstance,
    StructureSnapshotSummary, MAX_STRUCTURE_INSTANCES,
};

/// Convert persisted data-trace effective addresses into bounded, de-duplicated
/// structure instances. Execute traces intentionally do not qualify because
/// they have no memory operand address.
pub fn instances_from_trace(
    trace_id: &str,
    max_instances: usize,
) -> Result<(crate::engine::backend::TargetIdentity, Vec<(String, u64)>)> {
    if !(1..=MAX_STRUCTURE_INSTANCES).contains(&max_instances) {
        bail!("Trace-to-structure instance limit must be between 1 and {MAX_STRUCTURE_INSTANCES}");
    }
    let record = crate::storage::trace_store::show(trace_id)?;
    let mut seen = BTreeSet::new();
    let mut instances = Vec::new();
    let hits = match record.trace {
        crate::storage::trace_store::StoredTraceResult::Writes(result)
        | crate::storage::trace_store::StoredTraceResult::Accesses(result) => result.hits,
        crate::storage::trace_store::StoredTraceResult::Execute(_) => {
            bail!("Trace session {trace_id} has no effective memory addresses")
        }
    };
    for hit in hits {
        let Some(memory) = hit.memory else { continue };
        let value = parse_trace_address(&memory.effective_address)?;
        if seen.insert(value) {
            instances.push((memory.effective_address, value));
            if instances.len() >= max_instances {
                break;
            }
        }
    }
    if instances.is_empty() {
        bail!("Trace session {trace_id} contains no effective memory addresses");
    }
    Ok((record.target, instances))
}

fn parse_trace_address(value: &str) -> Result<u64> {
    let literal = value.trim();
    let digits = literal
        .strip_prefix("0x")
        .or_else(|| literal.strip_prefix("0X"))
        .context("Trace effective address is not hexadecimal")?;
    u64::from_str_radix(digits, 16).context("Trace effective address is invalid")
}

#[cfg(test)]
mod trace_import_tests {
    use super::*;
    use crate::engine::backend::TargetIdentity;
    use crate::engine::trace::{
        DataTraceAccess, DataTraceBackend, DataTraceHit, DataTraceMemory, DataTraceResult,
    };

    #[test]
    fn imports_unique_effective_addresses_with_a_bound() {
        let directory = tempfile::tempdir().unwrap();
        crate::state::configure(directory.path());
        let target = TargetIdentity {
            pid: 7,
            creation_time: 9,
            normalized_image_path: "target.exe".into(),
            is_64bit: true,
            pointer_width: 8,
        };
        let hit = |address: &str, sequence| DataTraceHit {
            sequence,
            elapsed_ms: 0,
            thread_id: 1,
            accessed_address: address.into(),
            instruction_address: None,
            next_instruction_address: "0x10".into(),
            instruction: None,
            module: None,
            context: None,
            memory: Some(DataTraceMemory {
                effective_address: address.into(),
                size: 4,
                access: "write".into(),
                base_register: None,
                base_value: None,
                index_register: None,
                index_value: None,
                scale: 1,
                displacement: "0".into(),
            }),
        };
        let mut result = DataTraceResult {
            trace_id: None,
            pid: target.pid,
            access: DataTraceAccess::Writes,
            backend: DataTraceBackend::Hardware,
            address: "0x1000".into(),
            size: 4,
            requested_hits: 3,
            captured_hits: 3,
            timed_out: false,
            target_exited: false,
            duration_ms: 1,
            warnings: Vec::new(),
            hits: vec![hit("0x1000", 1), hit("0x1000", 2), hit("0x2000", 3)],
        };
        let summary = crate::storage::trace_store::persist_data(target, &mut result).unwrap();
        let (identity, instances) = instances_from_trace(&summary.id, 1).unwrap();
        assert_eq!(identity.pid, 7);
        assert_eq!(instances, vec![("0x1000".into(), 0x1000)]);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructureCompareFilter {
    All,
    Same,
    Different,
    Changed,
}

impl std::str::FromStr for StructureCompareFilter {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "same" => Ok(Self::Same),
            "different" => Ok(Self::Different),
            "changed" => Ok(Self::Changed),
            _ => bail!("Structure compare filter must be all, same, different, or changed"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StructureCandidate {
    pub source: String,
    pub field_name: Option<String>,
    pub offset: u32,
    pub field_type: String,
    pub byte_size: u32,
    pub sample_count: usize,
    pub distinct_values: usize,
    pub same: bool,
    pub different: bool,
    pub changed: bool,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StructureComparison {
    pub definition_id: String,
    pub snapshot_ids: Vec<String>,
    pub snapshot_count: usize,
    pub instance_samples: usize,
    pub filter: String,
    pub auto_guess: bool,
    pub total: usize,
    pub candidates: Vec<StructureCandidate>,
}

pub fn parse_field(specification: &str) -> Result<StructureField> {
    let (name, remainder) = specification
        .split_once('@')
        .context("Structure field must use NAME@OFFSET:TYPE syntax")?;
    let (offset, field_type) = remainder
        .split_once(':')
        .context("Structure field must use NAME@OFFSET:TYPE syntax")?;
    let offset = parse_u32_literal(offset).context("Invalid structure field offset")?;
    let field_type = parse_field_type(field_type)?;
    Ok(StructureField {
        name: name.to_string(),
        offset,
        field_type,
    })
}

fn parse_field_type(value: &str) -> Result<StructureFieldType> {
    let lower = value.to_ascii_lowercase();
    let simple = match lower.as_str() {
        "i8" => Some(StructureFieldType::I8),
        "u8" => Some(StructureFieldType::U8),
        "i16" => Some(StructureFieldType::I16),
        "u16" => Some(StructureFieldType::U16),
        "i32" => Some(StructureFieldType::I32),
        "u32" => Some(StructureFieldType::U32),
        "i64" => Some(StructureFieldType::I64),
        "u64" => Some(StructureFieldType::U64),
        "f32" => Some(StructureFieldType::F32),
        "f64" => Some(StructureFieldType::F64),
        "ptr" | "pointer" => Some(StructureFieldType::Pointer),
        _ => None,
    };
    if let Some(field_type) = simple {
        return Ok(field_type);
    }
    let (kind, argument) = lower
        .strip_suffix(']')
        .and_then(|value| value.split_once('['))
        .context("Unsupported structure field type")?;
    match kind {
        "bytes" => Ok(StructureFieldType::Bytes {
            length: parse_positive_size(argument)?,
        }),
        "utf8" => Ok(StructureFieldType::Utf8 {
            length: parse_positive_size(argument)?,
        }),
        "utf16" => Ok(StructureFieldType::Utf16 {
            characters: parse_positive_size(argument)?,
        }),
        "struct" => {
            let definition = structure_store::load_definition(argument)?;
            Ok(StructureFieldType::Nested {
                definition_id: definition.id,
                size: definition.size,
            })
        }
        _ => bail!("Unsupported structure field type"),
    }
}

pub fn snapshot(
    session: &Session,
    definition_id: &str,
    instances: &[(String, u64)],
) -> Result<StructureSnapshotSummary> {
    if instances.is_empty() || instances.len() > MAX_STRUCTURE_INSTANCES {
        bail!("Structure snapshots require between 1 and {MAX_STRUCTURE_INSTANCES} instances");
    }
    let definition = structure_store::load_definition(definition_id)?;
    let target = session.target();
    let interrupt_generation = crate::interrupt::generation();
    let total = usize::try_from(
        u64::from(definition.size)
            .checked_mul(instances.len() as u64)
            .context("Structure snapshot size overflow")?,
    )
    .context("Structure snapshot exceeds host range")?;
    let mut data = Vec::with_capacity(total);
    let mut stored_instances = Vec::with_capacity(instances.len());
    for (expression, address) in instances {
        if crate::interrupt::requested_since(interrupt_generation) {
            bail!("Structure snapshot cancelled by Ctrl+C");
        }
        let mut bytes = vec![0u8; definition.size as usize];
        let outcome = target
            .backend()
            .read(*address, &mut bytes)
            .with_context(|| format!("Structure snapshot read failed at 0x{address:X}"))?;
        if !outcome.is_complete() {
            bail!(
                "Structure snapshot read at 0x{address:X} was partial: expected {}, read {}",
                bytes.len(),
                outcome.actual
            );
        }
        data.extend_from_slice(&bytes);
        stored_instances.push(StructureSnapshotInstance {
            expression: expression.clone(),
            address: *address,
        });
    }
    if crate::interrupt::requested_since(interrupt_generation) {
        bail!("Structure snapshot cancelled by Ctrl+C");
    }
    structure_store::publish_snapshot(definition, target.identity(), stored_instances, &data)
}

pub fn compare(
    snapshot_ids: &[String],
    filter: StructureCompareFilter,
    auto_guess: bool,
    guess_limit: usize,
) -> Result<StructureComparison> {
    if snapshot_ids.is_empty() || snapshot_ids.len() > 64 {
        bail!("Structure comparison requires between 1 and 64 snapshots");
    }
    if auto_guess && !(1..=4096).contains(&guess_limit) {
        bail!("Structure auto-guess limit must be between 1 and 4096");
    }
    let unique = snapshot_ids.iter().collect::<BTreeSet<_>>();
    if unique.len() != snapshot_ids.len() {
        bail!("Structure comparison snapshot IDs must be unique");
    }
    let interrupt_generation = crate::interrupt::generation();
    let mut snapshots = Vec::with_capacity(snapshot_ids.len());
    for id in snapshot_ids {
        if crate::interrupt::requested_since(interrupt_generation) {
            bail!("Structure comparison cancelled by Ctrl+C");
        }
        snapshots.push(structure_store::load_snapshot(id)?);
    }
    let definition = snapshots[0].manifest.definition.clone();
    if snapshots
        .iter()
        .any(|snapshot| snapshot.manifest.definition != definition)
    {
        bail!("Structure comparison snapshots use different definitions");
    }
    let pointer_width = snapshots[0].manifest.target.pointer_width;
    if snapshots
        .iter()
        .any(|snapshot| snapshot.manifest.target.pointer_width != pointer_width)
    {
        bail!("Structure comparison snapshots use different pointer widths");
    }
    let mut candidates = Vec::new();
    for field in &definition.fields {
        let candidate = candidate_for_field(&snapshots, field, pointer_width)?;
        if matches_filter(&candidate, filter) {
            candidates.push(candidate);
        }
    }
    if auto_guess {
        let defined_offsets = definition
            .fields
            .iter()
            .map(|field| field.offset)
            .collect::<BTreeSet<_>>();
        let mut guessed_count = 0usize;
        for offset in (0..definition.size.saturating_sub(3)).step_by(4) {
            if guessed_count >= guess_limit {
                break;
            }
            if defined_offsets.contains(&offset) {
                continue;
            }
            for field_type in [
                StructureFieldType::U32,
                StructureFieldType::I32,
                StructureFieldType::F32,
                StructureFieldType::Pointer,
            ] {
                let size = field_type.byte_size(pointer_width)?;
                if offset
                    .checked_add(size)
                    .is_none_or(|end| end > definition.size)
                {
                    continue;
                }
                let field = StructureField {
                    name: format!("candidate_{offset:04X}"),
                    offset,
                    field_type,
                };
                let mut candidate = candidate_for_field(&snapshots, &field, pointer_width)?;
                candidate.source = "auto_guess".into();
                candidate.field_name = None;
                if candidate.different && matches_filter(&candidate, filter) {
                    candidates.push(candidate);
                    guessed_count += 1;
                    if guessed_count >= guess_limit {
                        break;
                    }
                }
            }
        }
    }
    candidates.sort_by(|left, right| {
        left.offset
            .cmp(&right.offset)
            .then_with(|| left.source.cmp(&right.source))
            .then_with(|| left.field_type.cmp(&right.field_type))
    });
    let instance_samples = snapshots
        .iter()
        .map(|snapshot| snapshot.manifest.instances.len())
        .sum();
    Ok(StructureComparison {
        definition_id: definition.id,
        snapshot_ids: snapshot_ids.to_vec(),
        snapshot_count: snapshots.len(),
        instance_samples,
        filter: match filter {
            StructureCompareFilter::All => "all",
            StructureCompareFilter::Same => "same",
            StructureCompareFilter::Different => "different",
            StructureCompareFilter::Changed => "changed",
        }
        .into(),
        auto_guess,
        total: candidates.len(),
        candidates,
    })
}

fn candidate_for_field(
    snapshots: &[LoadedStructureSnapshot],
    field: &StructureField,
    pointer_width: u8,
) -> Result<StructureCandidate> {
    let size = field.field_type.byte_size(pointer_width)?;
    let end = field
        .offset
        .checked_add(size)
        .context("Structure field range overflow")?;
    let mut raw_values = Vec::new();
    let mut values = Vec::new();
    for snapshot in snapshots {
        for index in 0..snapshot.manifest.instances.len() {
            let start = index * snapshot.manifest.stride as usize + field.offset as usize;
            let bytes = &snapshot.data[start..start + size as usize];
            raw_values.push(bytes.to_vec());
            values.push(format_value(bytes, &field.field_type, pointer_width));
        }
    }
    let distinct_values = raw_values.iter().collect::<BTreeSet<_>>().len();
    let changed = snapshots.len() > 1
        && (0..snapshots
            .iter()
            .map(|snapshot| snapshot.manifest.instances.len())
            .min()
            .unwrap_or(0))
            .any(|index| {
                let first = field_bytes(&snapshots[0], index, field.offset, end);
                snapshots[1..]
                    .iter()
                    .any(|snapshot| field_bytes(snapshot, index, field.offset, end) != first)
            });
    Ok(StructureCandidate {
        source: "defined".into(),
        field_name: Some(field.name.clone()),
        offset: field.offset,
        field_type: field.field_type.label(),
        byte_size: size,
        sample_count: raw_values.len(),
        distinct_values,
        same: distinct_values <= 1,
        different: distinct_values > 1,
        changed,
        values,
    })
}

fn field_bytes(snapshot: &LoadedStructureSnapshot, index: usize, offset: u32, end: u32) -> &[u8] {
    let base = index * snapshot.manifest.stride as usize;
    &snapshot.data[base + offset as usize..base + end as usize]
}

fn matches_filter(candidate: &StructureCandidate, filter: StructureCompareFilter) -> bool {
    match filter {
        StructureCompareFilter::All => true,
        StructureCompareFilter::Same => candidate.same,
        StructureCompareFilter::Different => candidate.different,
        StructureCompareFilter::Changed => candidate.changed,
    }
}

fn format_value(bytes: &[u8], field_type: &StructureFieldType, pointer_width: u8) -> String {
    let hex = || {
        bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    match field_type {
        StructureFieldType::I8 => (bytes[0] as i8).to_string(),
        StructureFieldType::U8 => bytes[0].to_string(),
        StructureFieldType::I16 => i16::from_le_bytes(bytes.try_into().unwrap()).to_string(),
        StructureFieldType::U16 => u16::from_le_bytes(bytes.try_into().unwrap()).to_string(),
        StructureFieldType::I32 => i32::from_le_bytes(bytes.try_into().unwrap()).to_string(),
        StructureFieldType::U32 => u32::from_le_bytes(bytes.try_into().unwrap()).to_string(),
        StructureFieldType::I64 => i64::from_le_bytes(bytes.try_into().unwrap()).to_string(),
        StructureFieldType::U64 => u64::from_le_bytes(bytes.try_into().unwrap()).to_string(),
        StructureFieldType::F32 => f32::from_le_bytes(bytes.try_into().unwrap()).to_string(),
        StructureFieldType::F64 => f64::from_le_bytes(bytes.try_into().unwrap()).to_string(),
        StructureFieldType::Pointer if pointer_width == 8 => {
            format!("0x{:X}", u64::from_le_bytes(bytes.try_into().unwrap()))
        }
        StructureFieldType::Pointer => {
            format!("0x{:X}", u32::from_le_bytes(bytes.try_into().unwrap()))
        }
        StructureFieldType::Utf8 { .. } => String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string(),
        StructureFieldType::Utf16 { .. } => {
            if !bytes.len().is_multiple_of(2) {
                return hex();
            }
            let units = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|chunk| u16::from_le_bytes(*chunk))
                .take_while(|unit| *unit != 0)
                .collect::<Vec<_>>();
            String::from_utf16_lossy(&units)
        }
        StructureFieldType::Bytes { .. } | StructureFieldType::Nested { .. } => hex(),
    }
}

fn parse_positive_size(value: &str) -> Result<u32> {
    let value = parse_u32_literal(value)?;
    if value == 0 || value > structure_store::MAX_STRUCTURE_SIZE {
        bail!("Structure field length must be between 1 and 1048576");
    }
    Ok(value)
}

fn parse_u32_literal(value: &str) -> Result<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).context("Invalid hexadecimal integer")
    } else {
        value.parse::<u32>().context("Invalid decimal integer")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_parser_covers_scalar_and_bounded_buffer_types() {
        assert_eq!(parse_field("team@0x10:u32").unwrap().offset, 0x10);
        assert!(matches!(
            parse_field("name@32:utf8[16]").unwrap().field_type,
            StructureFieldType::Utf8 { length: 16 }
        ));
        assert!(parse_field("broken").is_err());
        assert!(parse_field("zero@0:bytes[0]").is_err());
    }
}
