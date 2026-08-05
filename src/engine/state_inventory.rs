//! Read-only inventory of persistent state owned by the CLI.

use anyhow::Result;
use serde::Serialize;

use crate::engine::auto_assembler::{ScriptInstance, ScriptInstanceKind, ScriptInstanceState};
use crate::engine::backend::TargetIdentity;
use crate::engine::context::Engine;
use crate::engine::patch::{PatchRecord, PatchState};

pub const STATE_INVENTORY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StateDomain {
    Patch,
    Script,
    Trace,
    PointerMap,
    PointerScan,
    StructureSnapshot,
}

impl StateDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Script => "script",
            Self::Trace => "trace",
            Self::PointerMap => "pointer_map",
            Self::PointerScan => "pointer_scan",
            Self::StructureSnapshot => "structure_snapshot",
        }
    }

    fn sort_key(self) -> u8 {
        match self {
            Self::Patch => 0,
            Self::Script => 1,
            Self::Trace => 2,
            Self::PointerMap => 3,
            Self::PointerScan => 4,
            Self::StructureSnapshot => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StateOwnership {
    Active,
    Released,
    Uncertain,
}

impl StateOwnership {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Released => "released",
            Self::Uncertain => "uncertain",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StateTargetStatus {
    Current,
    Stale,
    Detached,
}

impl StateTargetStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Stale => "stale",
            Self::Detached => "detached",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateInventoryEntry {
    pub domain: StateDomain,
    pub id: String,
    pub kind: String,
    pub state: String,
    pub ownership: StateOwnership,
    pub target_status: StateTargetStatus,
    pub target: TargetIdentity,
    pub updated_at_unix_ms: u64,
    pub recoverable: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateInventory {
    pub schema_version: u32,
    pub root: String,
    pub total: usize,
    pub active: usize,
    pub released: usize,
    pub uncertain: usize,
    pub current: usize,
    pub stale: usize,
    pub detached: usize,
    pub entries: Vec<StateInventoryEntry>,
}

/// Inspect all currently supported journals. This function deliberately does
/// not acquire repository locks because those locks create directories and
/// clean orphan temporary files. Published journals use atomic replacement,
/// so opening them directly is sufficient for a non-mutating snapshot.
pub fn list(engine: &Engine) -> Result<StateInventory> {
    let active_identity = engine.active_target()?.map(|target| target.identity());
    let mut entries = crate::engine::patch::load_records_read_only()?
        .into_iter()
        .map(|record| patch_entry(record, active_identity.as_ref()))
        .chain(
            crate::engine::auto_assembler::load_instances_read_only()?
                .into_iter()
                .map(|instance| script_entry(instance, active_identity.as_ref())),
        )
        .chain(
            crate::storage::trace_store::list()?
                .into_iter()
                .map(|trace| trace_entry(trace, active_identity.as_ref())),
        )
        .chain(
            crate::storage::pointer_map::list()?
                .into_iter()
                .map(|map| pointer_map_entry(map, active_identity.as_ref())),
        )
        .chain(
            crate::storage::pointer_scan::list()?
                .into_iter()
                .map(|scan| pointer_scan_entry(scan, active_identity.as_ref())),
        )
        .chain(
            crate::storage::structure_store::list_snapshots()?
                .into_iter()
                .map(|snapshot| structure_snapshot_entry(snapshot, active_identity.as_ref())),
        )
        .collect::<Vec<_>>();

    entries.sort_by(|left, right| {
        left.domain
            .sort_key()
            .cmp(&right.domain.sort_key())
            .then_with(|| right.updated_at_unix_ms.cmp(&left.updated_at_unix_ms))
            .then_with(|| left.id.cmp(&right.id))
    });

    Ok(StateInventory {
        schema_version: STATE_INVENTORY_SCHEMA_VERSION,
        root: crate::state::root().to_string_lossy().into_owned(),
        total: entries.len(),
        active: count_ownership(&entries, StateOwnership::Active),
        released: count_ownership(&entries, StateOwnership::Released),
        uncertain: count_ownership(&entries, StateOwnership::Uncertain),
        current: count_status(&entries, StateTargetStatus::Current),
        stale: count_status(&entries, StateTargetStatus::Stale),
        detached: count_status(&entries, StateTargetStatus::Detached),
        entries,
    })
}

fn patch_entry(
    record: PatchRecord,
    active_identity: Option<&TargetIdentity>,
) -> StateInventoryEntry {
    let ownership = match record.state {
        PatchState::Applied => StateOwnership::Active,
        PatchState::Restored | PatchState::FailedRolledBack => StateOwnership::Released,
        PatchState::Prepared | PatchState::Unknown => StateOwnership::Uncertain,
    };
    let recoverable = ownership != StateOwnership::Released;
    StateInventoryEntry {
        domain: StateDomain::Patch,
        id: record.id,
        kind: if record.allocation.is_some() {
            "code_cave".into()
        } else {
            "memory_patch".into()
        },
        state: record.state.as_str().into(),
        ownership,
        target_status: target_status(&record.target, active_identity),
        target: record.target,
        updated_at_unix_ms: record.updated_at_unix_ms,
        recoverable,
        last_error: record.last_error,
    }
}

fn script_entry(
    instance: ScriptInstance,
    active_identity: Option<&TargetIdentity>,
) -> StateInventoryEntry {
    let ownership = match instance.state {
        ScriptInstanceState::Enabled => StateOwnership::Active,
        ScriptInstanceState::Disabled | ScriptInstanceState::FailedRolledBack => {
            StateOwnership::Released
        }
        ScriptInstanceState::Prepared | ScriptInstanceState::Unknown => StateOwnership::Uncertain,
    };
    let recoverable = ownership != StateOwnership::Released && instance.patch_id.is_some();
    StateInventoryEntry {
        domain: StateDomain::Script,
        id: instance.id,
        kind: match instance.kind {
            ScriptInstanceKind::SingleWrite => "single_write",
            ScriptInstanceKind::CodeCave => "code_cave",
        }
        .into(),
        state: instance.state.as_str().into(),
        ownership,
        target_status: target_status(&instance.target, active_identity),
        target: instance.target,
        updated_at_unix_ms: instance.updated_at_unix_ms,
        recoverable,
        last_error: instance.last_error,
    }
}

fn trace_entry(
    trace: crate::storage::trace_store::TraceSummary,
    active_identity: Option<&TargetIdentity>,
) -> StateInventoryEntry {
    StateInventoryEntry {
        domain: StateDomain::Trace,
        id: trace.id,
        kind: trace.kind.as_str().into(),
        state: trace.completion.as_str().into(),
        ownership: StateOwnership::Released,
        target_status: target_status(&trace.target, active_identity),
        target: trace.target,
        updated_at_unix_ms: trace.completed_at_unix_ms,
        recoverable: false,
        last_error: None,
    }
}

fn pointer_map_entry(
    map: crate::storage::pointer_map::PointerMapSummary,
    active_identity: Option<&TargetIdentity>,
) -> StateInventoryEntry {
    StateInventoryEntry {
        domain: StateDomain::PointerMap,
        id: map.id,
        kind: "reverse_index".into(),
        state: "complete".into(),
        ownership: StateOwnership::Released,
        target_status: target_status(&map.target, active_identity),
        target: map.target,
        updated_at_unix_ms: map.created_at_unix_ms,
        recoverable: false,
        last_error: None,
    }
}

fn pointer_scan_entry(
    scan: crate::storage::pointer_scan::PointerScanSummary,
    active_identity: Option<&TargetIdentity>,
) -> StateInventoryEntry {
    StateInventoryEntry {
        domain: StateDomain::PointerScan,
        id: scan.id,
        kind: if scan.rescan_generation == 0 {
            "module_root_traversal"
        } else {
            "pointer_rescan"
        }
        .into(),
        state: "complete".into(),
        ownership: StateOwnership::Released,
        target_status: target_status(&scan.source_target, active_identity),
        target: scan.source_target,
        updated_at_unix_ms: scan.created_at_unix_ms,
        recoverable: false,
        last_error: None,
    }
}

fn structure_snapshot_entry(
    snapshot: crate::storage::structure_store::StructureSnapshotSummary,
    active_identity: Option<&TargetIdentity>,
) -> StateInventoryEntry {
    StateInventoryEntry {
        domain: StateDomain::StructureSnapshot,
        id: snapshot.id,
        kind: "structure_snapshot".into(),
        state: "complete".into(),
        ownership: StateOwnership::Released,
        target_status: target_status(&snapshot.target, active_identity),
        target: snapshot.target,
        updated_at_unix_ms: snapshot.created_at_unix_ms,
        recoverable: false,
        last_error: None,
    }
}

fn target_status(
    target: &TargetIdentity,
    active_identity: Option<&TargetIdentity>,
) -> StateTargetStatus {
    match active_identity {
        Some(active) if active == target => StateTargetStatus::Current,
        Some(_) => StateTargetStatus::Stale,
        None => StateTargetStatus::Detached,
    }
}

fn count_ownership(entries: &[StateInventoryEntry], ownership: StateOwnership) -> usize {
    entries
        .iter()
        .filter(|entry| entry.ownership == ownership)
        .count()
}

fn count_status(entries: &[StateInventoryEntry], status: StateTargetStatus) -> usize {
    entries
        .iter()
        .filter(|entry| entry.target_status == status)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn target(pid: u32) -> TargetIdentity {
        TargetIdentity {
            pid,
            creation_time: u64::from(pid) * 10,
            normalized_image_path: format!(r"c:\target-{pid}.exe"),
            is_64bit: true,
            pointer_width: 8,
        }
    }

    fn patch(state: PatchState) -> PatchRecord {
        PatchRecord {
            schema_version: 1,
            id: "patch-1".into(),
            target: target(1),
            address_expression: "0x1000".into(),
            resolved_address: "0x1000".into(),
            original_bytes: "90".into(),
            patched_bytes: "CC".into(),
            protections: Vec::new(),
            created_at_unix_ms: 1,
            updated_at_unix_ms: 2,
            state,
            last_error: None,
            allocation: None,
        }
    }

    fn script(state: ScriptInstanceState, patch_id: Option<&str>) -> ScriptInstance {
        ScriptInstance {
            schema_version: 1,
            id: "script-1".into(),
            source: "test.cea".into(),
            kind: ScriptInstanceKind::SingleWrite,
            target: target(1),
            address_expression: "0x1000".into(),
            resolved_address: "0x1000".into(),
            expected_bytes: vec![0x90],
            replacement_bytes: vec![0xCC],
            registered_symbols: BTreeMap::new(),
            patch_id: patch_id.map(str::to_owned),
            state,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 2,
            last_error: None,
        }
    }

    #[test]
    fn ownership_mapping_is_conservative() {
        assert_eq!(
            patch_entry(patch(PatchState::Applied), None).ownership,
            StateOwnership::Active
        );
        assert_eq!(
            patch_entry(patch(PatchState::Prepared), None).ownership,
            StateOwnership::Uncertain
        );
        assert_eq!(
            patch_entry(patch(PatchState::Restored), None).ownership,
            StateOwnership::Released
        );
        assert_eq!(
            script_entry(script(ScriptInstanceState::Unknown, None), None).ownership,
            StateOwnership::Uncertain
        );
        assert!(!script_entry(script(ScriptInstanceState::Prepared, None), None).recoverable);
        assert!(
            script_entry(script(ScriptInstanceState::Unknown, Some("patch-1")), None).recoverable
        );
    }

    #[test]
    fn target_status_requires_an_exact_active_identity() {
        let persisted = target(1);
        assert_eq!(target_status(&persisted, None), StateTargetStatus::Detached);
        assert_eq!(
            target_status(&persisted, Some(&persisted)),
            StateTargetStatus::Current
        );
        assert_eq!(
            target_status(&persisted, Some(&target(2))),
            StateTargetStatus::Stale
        );
    }
}
