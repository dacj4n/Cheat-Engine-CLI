//! Conservative, recoverable pruning of released journal records.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::engine::auto_assembler::{ScriptInstance, ScriptInstanceState};
use crate::engine::backend::TargetIdentity;
use crate::engine::patch::{PatchRecord, PatchState};
use crate::engine::state_inventory::StateDomain;

pub const STATE_PRUNE_SCHEMA_VERSION: u32 = 1;
const MILLIS_PER_DAY: u64 = 24 * 60 * 60 * 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatePruneEntry {
    pub domain: StateDomain,
    pub id: String,
    pub state: String,
    pub target: TargetIdentity,
    pub updated_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatePruneBlocked {
    pub domain: StateDomain,
    pub id: String,
    pub reason: String,
    pub referenced_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatePrunePlan {
    pub schema_version: u32,
    pub root: String,
    pub older_than_days: u64,
    pub cutoff_unix_ms: u64,
    pub total: usize,
    pub blocked_total: usize,
    pub candidates: Vec<StatePruneEntry>,
    pub blocked: Vec<StatePruneBlocked>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatePruneAppliedEntry {
    #[serde(flatten)]
    pub entry: StatePruneEntry,
    pub quarantined_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatePruneResult {
    pub schema_version: u32,
    pub root: String,
    pub older_than_days: u64,
    pub cutoff_unix_ms: u64,
    pub total: usize,
    pub entries: Vec<StatePruneAppliedEntry>,
}

pub fn plan(older_than_days: u64) -> Result<StatePrunePlan> {
    plan_at(older_than_days, unix_millis())
}

pub fn apply(older_than_days: u64) -> Result<StatePruneResult> {
    let plan = plan(older_than_days)?;
    if plan.candidates.is_empty() {
        return Ok(StatePruneResult {
            schema_version: STATE_PRUNE_SCHEMA_VERSION,
            root: plan.root,
            older_than_days,
            cutoff_unix_ms: plan.cutoff_unix_ms,
            total: 0,
            entries: Vec::new(),
        });
    }

    let operations = plan
        .candidates
        .iter()
        .map(|entry| {
            let source = source_path(entry)?;
            let destination = quarantine_path(entry)?;
            if !is_within_root(&source) || !is_within_root(&destination) {
                bail!("State prune path escaped the configured state root");
            }
            if !source.is_file() && !source.is_dir() {
                bail!(
                    "State prune source disappeared before apply: {}",
                    source.display()
                );
            }
            if destination.exists() {
                bail!(
                    "State prune quarantine already contains {}:{}; no records were moved",
                    entry.domain.as_str(),
                    entry.id
                );
            }
            Ok((entry.clone(), source, destination))
        })
        .collect::<Result<Vec<_>>>()?;

    for (_, _, destination) in &operations {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed to create state prune quarantine {}",
                    parent.display()
                )
            })?;
        }
    }

    let mut moved = Vec::new();
    for (entry, source, destination) in &operations {
        if let Err(error) = fs::rename(source, destination) {
            let rollback_errors = rollback(&moved);
            if rollback_errors.is_empty() {
                return Err(error).with_context(|| {
                    format!(
                        "State prune failed while quarantining {}:{}; earlier moves were rolled back",
                        entry.domain.as_str(),
                        entry.id
                    )
                });
            }
            bail!(
                "State prune failed while quarantining {}:{}: {error}; rollback also failed: {}",
                entry.domain.as_str(),
                entry.id,
                rollback_errors.join("; ")
            );
        }
        moved.push((source.clone(), destination.clone()));
    }

    let entries = operations
        .into_iter()
        .map(|(entry, _, destination)| StatePruneAppliedEntry {
            entry,
            quarantined_path: destination.to_string_lossy().into_owned(),
        })
        .collect::<Vec<_>>();
    Ok(StatePruneResult {
        schema_version: STATE_PRUNE_SCHEMA_VERSION,
        root: plan.root,
        older_than_days,
        cutoff_unix_ms: plan.cutoff_unix_ms,
        total: entries.len(),
        entries,
    })
}

fn plan_at(older_than_days: u64, now_unix_ms: u64) -> Result<StatePrunePlan> {
    let retention = older_than_days
        .checked_mul(MILLIS_PER_DAY)
        .context("State prune retention period overflow")?;
    let cutoff = now_unix_ms.saturating_sub(retention);
    let patches = crate::engine::patch::load_records_read_only()?;
    let scripts = crate::engine::auto_assembler::load_instances_read_only()?;
    let traces = crate::storage::trace_store::list()?;
    let pointer_maps = crate::storage::pointer_map::list()?;
    let pointer_scans = crate::storage::pointer_scan::list()?;
    let structure_snapshots = crate::storage::structure_store::list_snapshots()?;

    let script_candidates = scripts
        .iter()
        .filter(|instance| script_is_released(instance) && instance.updated_at_unix_ms <= cutoff)
        .map(script_entry)
        .collect::<Vec<_>>();
    let pruned_script_ids = script_candidates
        .iter()
        .map(|entry| entry.id.as_str())
        .collect::<BTreeSet<_>>();
    let retained_patch_references = scripts
        .iter()
        .filter(|instance| !pruned_script_ids.contains(instance.id.as_str()))
        .filter_map(|instance| {
            instance
                .patch_id
                .as_ref()
                .map(|patch_id| (patch_id.clone(), instance.id.clone()))
        })
        .fold(BTreeMap::<String, Vec<String>>::new(), |mut map, item| {
            map.entry(item.0).or_default().push(item.1);
            map
        });

    let mut candidates = script_candidates;
    candidates.extend(
        traces
            .iter()
            .filter(|trace| trace.completed_at_unix_ms <= cutoff)
            .map(|trace| StatePruneEntry {
                domain: StateDomain::Trace,
                id: trace.id.clone(),
                state: trace.completion.as_str().into(),
                target: trace.target.clone(),
                updated_at_unix_ms: trace.completed_at_unix_ms,
            }),
    );
    candidates.extend(
        pointer_maps
            .iter()
            .filter(|map| map.created_at_unix_ms <= cutoff)
            .map(|map| StatePruneEntry {
                domain: StateDomain::PointerMap,
                id: map.id.clone(),
                state: "complete".into(),
                target: map.target.clone(),
                updated_at_unix_ms: map.created_at_unix_ms,
            }),
    );
    candidates.extend(
        pointer_scans
            .iter()
            .filter(|scan| scan.created_at_unix_ms <= cutoff)
            .map(|scan| StatePruneEntry {
                domain: StateDomain::PointerScan,
                id: scan.id.clone(),
                state: "complete".into(),
                target: scan.source_target.clone(),
                updated_at_unix_ms: scan.created_at_unix_ms,
            }),
    );
    candidates.extend(
        structure_snapshots
            .iter()
            .filter(|snapshot| snapshot.created_at_unix_ms <= cutoff)
            .map(|snapshot| StatePruneEntry {
                domain: StateDomain::StructureSnapshot,
                id: snapshot.id.clone(),
                state: "complete".into(),
                target: snapshot.target.clone(),
                updated_at_unix_ms: snapshot.created_at_unix_ms,
            }),
    );
    let mut blocked = Vec::new();
    for record in patches
        .iter()
        .filter(|record| patch_is_released(record) && record.updated_at_unix_ms <= cutoff)
    {
        if let Some(references) = retained_patch_references.get(&record.id) {
            let mut references = references.clone();
            references.sort();
            blocked.push(StatePruneBlocked {
                domain: StateDomain::Patch,
                id: record.id.clone(),
                reason: "patch journal is still referenced by a retained script journal".into(),
                referenced_by: references,
            });
        } else {
            candidates.push(patch_entry(record));
        }
    }
    candidates.sort_by(|left, right| {
        domain_key(left.domain)
            .cmp(&domain_key(right.domain))
            .then_with(|| left.updated_at_unix_ms.cmp(&right.updated_at_unix_ms))
            .then_with(|| left.id.cmp(&right.id))
    });
    blocked.sort_by(|left, right| {
        domain_key(left.domain)
            .cmp(&domain_key(right.domain))
            .then_with(|| left.id.cmp(&right.id))
    });

    Ok(StatePrunePlan {
        schema_version: STATE_PRUNE_SCHEMA_VERSION,
        root: crate::state::root().to_string_lossy().into_owned(),
        older_than_days,
        cutoff_unix_ms: cutoff,
        total: candidates.len(),
        blocked_total: blocked.len(),
        candidates,
        blocked,
    })
}

fn source_path(entry: &StatePruneEntry) -> Result<PathBuf> {
    match entry.domain {
        StateDomain::Patch => crate::engine::patch::record_path(&entry.id),
        StateDomain::Script => crate::engine::auto_assembler::instance_path(&entry.id),
        StateDomain::Trace => crate::storage::trace_store::record_path(&entry.id),
        StateDomain::PointerMap => crate::storage::pointer_map::directory_path(&entry.id),
        StateDomain::PointerScan => crate::storage::pointer_scan::directory_path(&entry.id),
        StateDomain::StructureSnapshot => crate::storage::structure_store::snapshot_path(&entry.id),
    }
}

fn quarantine_path(entry: &StatePruneEntry) -> Result<PathBuf> {
    let source = source_path(entry)?;
    let file_name = source
        .file_name()
        .context("State journal has no file name")?;
    Ok(crate::state::root()
        .join("pruned")
        .join(match entry.domain {
            StateDomain::Patch => "patches",
            StateDomain::Script => "scripts",
            StateDomain::Trace => "traces",
            StateDomain::PointerMap => "pointer-maps",
            StateDomain::PointerScan => "pointer-scans",
            StateDomain::StructureSnapshot => "structure-snapshots",
        })
        .join(file_name))
}

fn rollback(moved: &[(PathBuf, PathBuf)]) -> Vec<String> {
    moved
        .iter()
        .rev()
        .filter_map(|(source, destination)| {
            fs::rename(destination, source)
                .err()
                .map(|error| format!("{} -> {}: {error}", destination.display(), source.display()))
        })
        .collect()
}

fn script_is_released(instance: &ScriptInstance) -> bool {
    matches!(
        instance.state,
        ScriptInstanceState::Disabled | ScriptInstanceState::FailedRolledBack
    )
}

fn patch_is_released(record: &PatchRecord) -> bool {
    matches!(
        record.state,
        PatchState::Restored | PatchState::FailedRolledBack
    )
}

fn script_entry(instance: &ScriptInstance) -> StatePruneEntry {
    StatePruneEntry {
        domain: StateDomain::Script,
        id: instance.id.clone(),
        state: instance.state.as_str().into(),
        target: instance.target.clone(),
        updated_at_unix_ms: instance.updated_at_unix_ms,
    }
}

fn patch_entry(record: &PatchRecord) -> StatePruneEntry {
    StatePruneEntry {
        domain: StateDomain::Patch,
        id: record.id.clone(),
        state: record.state.as_str().into(),
        target: record.target.clone(),
        updated_at_unix_ms: record.updated_at_unix_ms,
    }
}

fn domain_key(domain: StateDomain) -> u8 {
    match domain {
        StateDomain::Patch => 0,
        StateDomain::Script => 1,
        StateDomain::Trace => 2,
        StateDomain::PointerMap => 3,
        StateDomain::PointerScan => 4,
        StateDomain::StructureSnapshot => 5,
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn is_within_root(path: &Path) -> bool {
    path.starts_with(crate::state::root())
}
