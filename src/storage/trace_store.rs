//! Immutable, atomically published finite trace sessions.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::backend::TargetIdentity;
use crate::engine::trace::{DataTraceAccess, DataTraceResult, ExecuteTraceResult};

pub const TRACE_STORE_SCHEMA_VERSION: u32 = 1;
const MAX_TRACE_RECORD_BYTES: u64 = 64 * 1024 * 1024;
static NEXT_TRACE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceKind {
    Execute,
    Writes,
    Accesses,
}

impl TraceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Execute => "execute",
            Self::Writes => "writes",
            Self::Accesses => "accesses",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceCompletion {
    Complete,
    TimedOut,
    TargetExited,
}

impl TraceCompletion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::TimedOut => "timed_out",
            Self::TargetExited => "target_exited",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "result", rename_all = "snake_case")]
pub enum StoredTraceResult {
    Execute(ExecuteTraceResult),
    Writes(DataTraceResult),
    Accesses(DataTraceResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRecord {
    pub schema_version: u32,
    pub id: String,
    pub target: TargetIdentity,
    pub completed_at_unix_ms: u64,
    pub trace: StoredTraceResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceSummary {
    pub schema_version: u32,
    pub id: String,
    pub kind: TraceKind,
    pub target: TargetIdentity,
    pub address: String,
    pub size: Option<u32>,
    pub backend: Option<crate::engine::trace::DataTraceBackend>,
    pub requested_hits: u64,
    pub captured_hits: u64,
    pub completion: TraceCompletion,
    pub duration_ms: u64,
    pub completed_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceListPage {
    pub schema_version: u32,
    pub offset: usize,
    pub limit: usize,
    pub total: usize,
    pub returned: usize,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    pub traces: Vec<TraceSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceListQuery {
    pub kind: Option<TraceKind>,
    pub target_pid: Option<u32>,
    pub offset: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceHitQuery {
    pub thread_id: Option<u32>,
    pub module: Option<String>,
    pub instruction: Option<String>,
    pub unique_instruction: bool,
    pub offset: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum StoredTraceHit {
    Execute(Box<crate::engine::trace::ExecuteTraceHit>),
    Data(Box<crate::engine::trace::DataTraceHit>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceHitPage {
    pub schema_version: u32,
    pub session: TraceSummary,
    pub total_hits: usize,
    pub filtered_hits: usize,
    pub offset: usize,
    pub limit: usize,
    pub returned: usize,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    pub hits: Vec<StoredTraceHit>,
}

/// A writer candidate shared by multiple data traces. The address is the
/// instruction that generated the data breakpoint, while the remaining
/// fields preserve the debugger's decoded effective-address metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MergedWriter {
    pub instruction_address: String,
    pub instruction: Option<String>,
    pub module: Option<String>,
    pub trace_count: usize,
    pub hit_count: usize,
    pub accessed_addresses: Vec<String>,
    pub base_registers: Vec<String>,
    pub displacements: Vec<String>,
    pub threads: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceMergeResult {
    pub schema_version: u32,
    pub target: TargetIdentity,
    pub trace_ids: Vec<String>,
    pub access: DataTraceAccess,
    pub writers: Vec<MergedWriter>,
}

/// Merge several persisted data traces and keep only instruction addresses
/// present in every trace. This closes the common Shared Code discovery loop
/// without requiring the caller to copy/paste and compare trace output.
pub fn merge_data_traces(ids: &[String]) -> Result<TraceMergeResult> {
    if ids.len() < 2 {
        bail!("Trace merge requires at least two trace IDs");
    }
    let mut records = Vec::with_capacity(ids.len());
    let mut seen_ids = HashSet::new();
    for id in ids {
        if !seen_ids.insert(id) {
            bail!("Trace merge contains duplicate trace ID {id}");
        }
        records.push(show(id)?);
    }
    let target = records[0].target.clone();
    let mut access = None;
    let mut per_trace = Vec::with_capacity(records.len());
    for record in &records {
        if record.target != target {
            bail!("Trace merge requires all traces to belong to the same target identity");
        }
        let result = match &record.trace {
            StoredTraceResult::Writes(result) | StoredTraceResult::Accesses(result) => result,
            StoredTraceResult::Execute(_) => {
                bail!("Trace merge accepts only writes/accesses traces")
            }
        };
        if let Some(expected) = access {
            if expected != result.access {
                bail!("Trace merge cannot mix writes and accesses traces");
            }
        } else {
            access = Some(result.access);
        }
        per_trace.push(result);
    }

    #[derive(Default)]
    struct Aggregate {
        instruction: Option<String>,
        module: Option<String>,
        traces: BTreeSet<String>,
        hit_count: usize,
        accessed_addresses: BTreeSet<String>,
        base_registers: BTreeSet<String>,
        displacements: BTreeSet<String>,
        threads: BTreeSet<u32>,
    }
    let mut merged = BTreeMap::<u64, Aggregate>::new();
    for (trace_id, result) in ids.iter().zip(per_trace.iter()) {
        for hit in &result.hits {
            let Some(address) = hit.instruction_address.as_deref() else {
                continue;
            };
            let address_value = parse_trace_address(address)?;
            let entry = merged.entry(address_value).or_default();
            if entry.instruction.is_none() {
                entry.instruction = hit.instruction.clone();
            }
            if entry.module.is_none() {
                entry.module = hit.module.as_ref().map(|module| module.name.clone());
            }
            entry.hit_count += 1;
            entry.traces.insert(trace_id.clone());
            entry.threads.insert(hit.thread_id);
            entry
                .accessed_addresses
                .insert(hit.accessed_address.clone());
            if let Some(memory) = &hit.memory {
                if let Some(base) = &memory.base_register {
                    entry.base_registers.insert(base.clone());
                }
                entry.displacements.insert(memory.displacement.clone());
            }
        }
    }
    let required = ids.len();
    let writers = merged
        .into_iter()
        .filter(|(_, aggregate)| aggregate.traces.len() == required)
        .map(|(address, aggregate)| MergedWriter {
            instruction_address: format!("0x{address:X}"),
            instruction: aggregate.instruction,
            module: aggregate.module,
            trace_count: aggregate.traces.len(),
            hit_count: aggregate.hit_count,
            accessed_addresses: aggregate.accessed_addresses.into_iter().collect(),
            base_registers: aggregate.base_registers.into_iter().collect(),
            displacements: aggregate.displacements.into_iter().collect(),
            threads: aggregate.threads.into_iter().collect(),
        })
        .collect();
    Ok(TraceMergeResult {
        schema_version: TRACE_STORE_SCHEMA_VERSION,
        target,
        trace_ids: ids.to_vec(),
        access: access.expect("records always contain a data trace"),
        writers,
    })
}

fn parse_trace_address(value: &str) -> Result<u64> {
    let trimmed = value.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(digits, 16)
        .with_context(|| format!("Invalid trace instruction address {value}"))
}

pub fn persist_execute(
    target: TargetIdentity,
    result: &mut ExecuteTraceResult,
) -> Result<TraceSummary> {
    let id = next_trace_id(target.pid);
    result.trace_id = Some(id.clone());
    persist(TraceRecord {
        schema_version: TRACE_STORE_SCHEMA_VERSION,
        id,
        target,
        completed_at_unix_ms: unix_millis(),
        trace: StoredTraceResult::Execute(result.clone()),
    })
}

pub fn persist_data(target: TargetIdentity, result: &mut DataTraceResult) -> Result<TraceSummary> {
    let id = next_trace_id(target.pid);
    result.trace_id = Some(id.clone());
    let trace = match result.access {
        DataTraceAccess::Writes => StoredTraceResult::Writes(result.clone()),
        DataTraceAccess::Accesses => StoredTraceResult::Accesses(result.clone()),
    };
    persist(TraceRecord {
        schema_version: TRACE_STORE_SCHEMA_VERSION,
        id,
        target,
        completed_at_unix_ms: unix_millis(),
        trace,
    })
}

pub fn list() -> Result<Vec<TraceSummary>> {
    let mut summaries = load_all()?
        .iter()
        .map(summary)
        .collect::<Result<Vec<_>>>()?;
    summaries.sort_by(|left, right| {
        right
            .completed_at_unix_ms
            .cmp(&left.completed_at_unix_ms)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(summaries)
}

pub fn list_page(query: &TraceListQuery) -> Result<TraceListPage> {
    validate_page(query.offset, query.limit)?;
    let filtered = list()?
        .into_iter()
        .filter(|trace| query.kind.is_none_or(|kind| trace.kind == kind))
        .filter(|trace| query.target_pid.is_none_or(|pid| trace.target.pid == pid))
        .collect::<Vec<_>>();
    let total = filtered.len();
    let traces = filtered
        .into_iter()
        .skip(query.offset)
        .take(query.limit)
        .collect::<Vec<_>>();
    let returned = traces.len();
    let next = query.offset.saturating_add(returned);
    let has_more = next < total;
    Ok(TraceListPage {
        schema_version: TRACE_STORE_SCHEMA_VERSION,
        offset: query.offset,
        limit: query.limit,
        total,
        returned,
        has_more,
        next_offset: has_more.then_some(next),
        traces,
    })
}

pub fn show(id: &str) -> Result<TraceRecord> {
    let path = record_path(id)?;
    let record = load_record(&path).with_context(|| format!("Trace session {id} was not found"))?;
    validate(&record).with_context(|| format!("Invalid trace session journal {path:?}"))?;
    Ok(record)
}

pub fn show_page(id: &str, query: &TraceHitQuery) -> Result<TraceHitPage> {
    validate_page(query.offset, query.limit)?;
    let record = show(id)?;
    let session = summary(&record)?;
    let total_hits = session.captured_hits as usize;
    let instruction_filter = query
        .instruction
        .as_deref()
        .map(|value| value.to_ascii_lowercase());
    let module_filter = query
        .module
        .as_deref()
        .map(|value| value.to_ascii_lowercase());
    let mut seen = HashSet::new();
    let filtered = trace_hits(&record)
        .into_iter()
        .filter(|hit| {
            module_filter
                .as_deref()
                .is_none_or(|needle| hit_matches_module(hit, needle))
        })
        .filter(|hit| {
            query
                .thread_id
                .is_none_or(|thread| hit_thread(hit) == thread)
        })
        .filter(|hit| {
            instruction_filter
                .as_deref()
                .is_none_or(|needle| hit_matches_instruction(hit, needle))
        })
        .filter(|hit| !query.unique_instruction || seen.insert(hit_instruction_key(hit)))
        .collect::<Vec<_>>();
    let filtered_hits = filtered.len();
    let hits = filtered
        .into_iter()
        .skip(query.offset)
        .take(query.limit)
        .collect::<Vec<_>>();
    let returned = hits.len();
    let next = query.offset.saturating_add(returned);
    let has_more = next < filtered_hits;
    Ok(TraceHitPage {
        schema_version: TRACE_STORE_SCHEMA_VERSION,
        session,
        total_hits,
        filtered_hits,
        offset: query.offset,
        limit: query.limit,
        returned,
        has_more,
        next_offset: has_more.then_some(next),
        hits,
    })
}

fn persist(record: TraceRecord) -> Result<TraceSummary> {
    validate(&record)?;
    let root = repository_root();
    fs::create_dir_all(&root)?;
    let path = record_path(&record.id)?;
    if path.exists() {
        bail!("Trace session {} already exists", record.id);
    }
    let temporary = root.join(format!(
        ".trace-{}-{}.tmp",
        std::process::id(),
        NEXT_TRACE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        let mut writer = BufWriter::new(file);
        serde_json::to_writer_pretty(&mut writer, &record)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        fs::rename(&temporary, &path).context("Failed to publish trace session atomically")
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    summary(&record)
}

fn load_all() -> Result<Vec<TraceRecord>> {
    let root = repository_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    for entry in fs::read_dir(&root)? {
        let path = entry?.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let record = load_record(&path)?;
        validate(&record).with_context(|| format!("Invalid trace session journal {path:?}"))?;
        records.push(record);
    }
    Ok(records)
}

fn load_record(path: &Path) -> Result<TraceRecord> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_TRACE_RECORD_BYTES {
        bail!("Trace session journal exceeds the 64 MiB safety limit");
    }
    serde_json::from_reader(BufReader::new(File::open(path)?))
        .context("Invalid trace session journal")
}

fn validate(record: &TraceRecord) -> Result<()> {
    if record.schema_version != TRACE_STORE_SCHEMA_VERSION {
        bail!(
            "Unsupported trace session schema version {}",
            record.schema_version
        );
    }
    let _ = record_path(&record.id)?;
    let (pid, trace_id, requested, captured, hit_count, access, sequences_valid) =
        match &record.trace {
            StoredTraceResult::Execute(result) => (
                result.pid,
                result.trace_id.as_deref(),
                result.requested_hits,
                result.captured_hits,
                result.hits.len(),
                None,
                result.hits.iter().enumerate().all(|(index, hit)| {
                    hit.sequence == index as u64 + 1 && hit.elapsed_ms <= result.duration_ms
                }),
            ),
            StoredTraceResult::Writes(result) => (
                result.pid,
                result.trace_id.as_deref(),
                result.requested_hits,
                result.captured_hits,
                result.hits.len(),
                Some(result.access),
                result.hits.iter().enumerate().all(|(index, hit)| {
                    hit.sequence == index as u64 + 1 && hit.elapsed_ms <= result.duration_ms
                }),
            ),
            StoredTraceResult::Accesses(result) => (
                result.pid,
                result.trace_id.as_deref(),
                result.requested_hits,
                result.captured_hits,
                result.hits.len(),
                Some(result.access),
                result.hits.iter().enumerate().all(|(index, hit)| {
                    hit.sequence == index as u64 + 1 && hit.elapsed_ms <= result.duration_ms
                }),
            ),
        };
    if pid != record.target.pid || trace_id != Some(record.id.as_str()) {
        bail!("Trace session identity fields are inconsistent");
    }
    if requested == 0
        || requested > 10_000
        || captured != hit_count as u64
        || captured > requested
        || !sequences_valid
    {
        bail!("Trace session hit counts are inconsistent");
    }
    match (&record.trace, access) {
        (StoredTraceResult::Writes(_), Some(DataTraceAccess::Writes))
        | (StoredTraceResult::Accesses(_), Some(DataTraceAccess::Accesses))
        | (StoredTraceResult::Execute(_), None) => {}
        _ => bail!("Trace session kind and data access are inconsistent"),
    }
    if let StoredTraceResult::Writes(result) | StoredTraceResult::Accesses(result) = &record.trace {
        if result.size == 0 || result.size > 1_048_576 {
            bail!("Trace session watchpoint size is invalid");
        }
        if result.backend == crate::engine::trace::DataTraceBackend::Hardware {
            let valid =
                matches!(result.size, 1 | 2 | 4) || (result.size == 8 && record.target.is_64bit);
            if !valid {
                bail!("Trace session hardware-watchpoint size is invalid");
            }
        }
    }
    Ok(())
}

fn summary(record: &TraceRecord) -> Result<TraceSummary> {
    validate(record)?;
    let (
        kind,
        address,
        size,
        backend,
        requested_hits,
        captured_hits,
        timed_out,
        target_exited,
        duration_ms,
    ) = match &record.trace {
        StoredTraceResult::Execute(result) => (
            TraceKind::Execute,
            result.address.clone(),
            None,
            None,
            result.requested_hits,
            result.captured_hits,
            result.timed_out,
            result.target_exited,
            result.duration_ms,
        ),
        StoredTraceResult::Writes(result) => (
            TraceKind::Writes,
            result.address.clone(),
            Some(result.size),
            Some(result.backend),
            result.requested_hits,
            result.captured_hits,
            result.timed_out,
            result.target_exited,
            result.duration_ms,
        ),
        StoredTraceResult::Accesses(result) => (
            TraceKind::Accesses,
            result.address.clone(),
            Some(result.size),
            Some(result.backend),
            result.requested_hits,
            result.captured_hits,
            result.timed_out,
            result.target_exited,
            result.duration_ms,
        ),
    };
    let completion = if target_exited {
        TraceCompletion::TargetExited
    } else if timed_out {
        TraceCompletion::TimedOut
    } else {
        TraceCompletion::Complete
    };
    Ok(TraceSummary {
        schema_version: TRACE_STORE_SCHEMA_VERSION,
        id: record.id.clone(),
        kind,
        target: record.target.clone(),
        address,
        size,
        backend,
        requested_hits,
        captured_hits,
        completion,
        duration_ms,
        completed_at_unix_ms: record.completed_at_unix_ms,
    })
}

fn repository_root() -> PathBuf {
    crate::state::root().join("traces")
}

pub(crate) fn record_path(id: &str) -> Result<PathBuf> {
    if id.is_empty()
        || !id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        bail!("Invalid trace session ID");
    }
    Ok(repository_root().join(format!("{id}.json")))
}

fn validate_page(offset: usize, limit: usize) -> Result<()> {
    if limit == 0 || limit > 10_000 {
        bail!("Trace page limit must be between 1 and 10000");
    }
    let _ = offset
        .checked_add(limit)
        .context("Trace page range overflow")?;
    Ok(())
}

fn trace_hits(record: &TraceRecord) -> Vec<StoredTraceHit> {
    match &record.trace {
        StoredTraceResult::Execute(result) => result
            .hits
            .iter()
            .cloned()
            .map(Box::new)
            .map(StoredTraceHit::Execute)
            .collect(),
        StoredTraceResult::Writes(result) | StoredTraceResult::Accesses(result) => result
            .hits
            .iter()
            .cloned()
            .map(Box::new)
            .map(StoredTraceHit::Data)
            .collect(),
    }
}

fn hit_thread(hit: &StoredTraceHit) -> u32 {
    match hit {
        StoredTraceHit::Execute(hit) => hit.thread_id,
        StoredTraceHit::Data(hit) => hit.thread_id,
    }
}

fn hit_matches_instruction(hit: &StoredTraceHit, needle: &str) -> bool {
    match hit {
        StoredTraceHit::Execute(hit) => hit
            .instruction_address
            .to_ascii_lowercase()
            .contains(needle),
        StoredTraceHit::Data(hit) => {
            hit.instruction_address
                .as_deref()
                .unwrap_or(&hit.next_instruction_address)
                .to_ascii_lowercase()
                .contains(needle)
                || hit
                    .instruction
                    .as_deref()
                    .is_some_and(|instruction| instruction.to_ascii_lowercase().contains(needle))
        }
    }
}

fn hit_matches_module(hit: &StoredTraceHit, needle: &str) -> bool {
    let module = match hit {
        StoredTraceHit::Execute(hit) => hit.module.as_ref(),
        StoredTraceHit::Data(hit) => hit.module.as_ref(),
    };
    module.is_some_and(|module| {
        module.name.to_ascii_lowercase().contains(needle)
            || module.path.to_ascii_lowercase().contains(needle)
    })
}

fn hit_instruction_key(hit: &StoredTraceHit) -> String {
    match hit {
        StoredTraceHit::Execute(hit) => hit.instruction_address.to_ascii_lowercase(),
        StoredTraceHit::Data(hit) => hit
            .instruction_address
            .as_deref()
            .unwrap_or(&hit.next_instruction_address)
            .to_ascii_lowercase(),
    }
}

fn next_trace_id(target_pid: u32) -> String {
    format!(
        "trace-{target_pid}-{}-{}-{}",
        unix_millis(),
        std::process::id(),
        NEXT_TRACE.fetch_add(1, Ordering::Relaxed)
    )
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
