//! Explicit, inspectable recovery plans for interrupted persistent operations.

use std::collections::BTreeSet;

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::engine::auto_assembler::{ScriptInstance, ScriptInstanceState};
use crate::engine::backend::TargetIdentity;
use crate::engine::context::Engine;
use crate::engine::patch::{PatchRecord, PatchState};
use crate::engine::state_inventory::StateTargetStatus;

pub const RECOVERY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryDomain {
    Patch,
    Script,
}

impl RecoveryDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Script => "script",
        }
    }

    fn sort_key(self) -> u8 {
        match self {
            Self::Patch => 0,
            Self::Script => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryAction {
    RestorePatch,
    RestoreLinkedPatch,
    RestoreInferredPatch,
    InspectOriginalBytes,
    ManualReview,
}

impl RecoveryAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RestorePatch => "restore_patch",
            Self::RestoreLinkedPatch => "restore_linked_patch",
            Self::RestoreInferredPatch => "restore_inferred_patch",
            Self::InspectOriginalBytes => "inspect_original_bytes",
            Self::ManualReview => "manual_review",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryPlanEntry {
    pub schema_version: u32,
    pub domain: RecoveryDomain,
    pub id: String,
    pub state: String,
    pub target_status: StateTargetStatus,
    pub target: TargetIdentity,
    pub action: RecoveryAction,
    pub applicable: bool,
    pub patch_id: Option<String>,
    pub candidate_patch_ids: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryApplyResult {
    pub schema_version: u32,
    pub domain: RecoveryDomain,
    pub id: String,
    pub previous_state: String,
    pub state: String,
    pub patch_id: Option<String>,
    pub message: String,
}

pub fn list(engine: &Engine) -> Result<Vec<RecoveryPlanEntry>> {
    let active_identity = engine.active_target()?.map(|target| target.identity());
    let patches = crate::engine::patch::load_records_read_only()?;
    let scripts = crate::engine::auto_assembler::load_instances_read_only()?;
    let linked_patch_ids = scripts
        .iter()
        .filter_map(|instance| instance.patch_id.clone())
        .collect::<BTreeSet<_>>();

    let mut plans = patches
        .iter()
        .filter(|record| matches!(record.state, PatchState::Prepared | PatchState::Unknown))
        .map(|record| patch_plan(record, active_identity.as_ref()))
        .chain(
            scripts
                .iter()
                .filter(|instance| {
                    matches!(
                        instance.state,
                        ScriptInstanceState::Prepared | ScriptInstanceState::Unknown
                    )
                })
                .map(|instance| {
                    script_plan(
                        instance,
                        &patches,
                        &linked_patch_ids,
                        active_identity.as_ref(),
                    )
                }),
        )
        .collect::<Result<Vec<_>>>()?;
    plans.sort_by(|left, right| {
        left.domain
            .sort_key()
            .cmp(&right.domain.sort_key())
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(plans)
}

pub fn show(engine: &Engine, domain: RecoveryDomain, id: &str) -> Result<RecoveryPlanEntry> {
    list(engine)?
        .into_iter()
        .find(|plan| plan.domain == domain && plan.id == id)
        .with_context(|| {
            format!(
                "No interrupted {} recovery candidate named {id}",
                domain.as_str()
            )
        })
}

pub fn apply(engine: &Engine, domain: RecoveryDomain, id: &str) -> Result<RecoveryApplyResult> {
    let plan = show(engine, domain, id)?;
    if plan.target_status != StateTargetStatus::Current {
        bail!(
            "Recovery candidate {}:{} is {}; attach its exact target identity before applying",
            domain.as_str(),
            id,
            plan.target_status.as_str()
        );
    }
    if plan.action == RecoveryAction::ManualReview {
        bail!(
            "Recovery candidate script:{id} has ambiguous patch owners: {}",
            plan.candidate_patch_ids.join(", ")
        );
    }

    match domain {
        RecoveryDomain::Patch => {
            let record = crate::engine::patch::recover(engine, id)?;
            Ok(RecoveryApplyResult {
                schema_version: RECOVERY_SCHEMA_VERSION,
                domain,
                id: id.into(),
                previous_state: plan.state,
                state: record.state.as_str().into(),
                patch_id: Some(record.id),
                message: "Interrupted patch was restored without forcing conflicting bytes".into(),
            })
        }
        RecoveryDomain::Script => {
            let instance = crate::engine::auto_assembler::recover_instance(
                engine,
                id,
                plan.patch_id.as_deref(),
            )?;
            Ok(RecoveryApplyResult {
                schema_version: RECOVERY_SCHEMA_VERSION,
                domain,
                id: id.into(),
                previous_state: plan.state,
                state: instance.state.as_str().into(),
                patch_id: instance.patch_id,
                message: "Interrupted script enable was explicitly rolled back".into(),
            })
        }
    }
}

fn patch_plan(
    record: &PatchRecord,
    active_identity: Option<&TargetIdentity>,
) -> Result<RecoveryPlanEntry> {
    let status = target_status(&record.target, active_identity);
    Ok(RecoveryPlanEntry {
        schema_version: RECOVERY_SCHEMA_VERSION,
        domain: RecoveryDomain::Patch,
        id: record.id.clone(),
        state: record.state.as_str().into(),
        target_status: status,
        target: record.target.clone(),
        action: RecoveryAction::RestorePatch,
        applicable: status == StateTargetStatus::Current,
        patch_id: Some(record.id.clone()),
        candidate_patch_ids: Vec::new(),
        summary: "Restore original bytes and release a tracked code cave when present".into(),
    })
}

fn script_plan(
    instance: &ScriptInstance,
    patches: &[PatchRecord],
    linked_patch_ids: &BTreeSet<String>,
    active_identity: Option<&TargetIdentity>,
) -> Result<RecoveryPlanEntry> {
    let status = target_status(&instance.target, active_identity);
    let (action, patch_id, candidate_patch_ids, summary) = if let Some(patch_id) =
        &instance.patch_id
    {
        (
            RecoveryAction::RestoreLinkedPatch,
            Some(patch_id.clone()),
            Vec::new(),
            format!("Restore journal-linked patch {patch_id} and release script ownership"),
        )
    } else {
        let candidates = infer_patch_candidates(instance, patches, linked_patch_ids)?;
        match candidates.as_slice() {
            [patch_id] => {
                let patch_id = patch_id.clone();
                (
                    RecoveryAction::RestoreInferredPatch,
                    Some(patch_id.clone()),
                    candidates,
                    format!(
                        "Restore uniquely inferred orphan patch {patch_id} and release script ownership"
                    ),
                )
            }
            [] => (
                RecoveryAction::InspectOriginalBytes,
                None,
                Vec::new(),
                "Confirm original bytes remain before releasing script ownership".into(),
            ),
            _ => (
                RecoveryAction::ManualReview,
                None,
                candidates,
                "Multiple unlinked patch journals match; automatic recovery is refused".into(),
            ),
        }
    };
    Ok(RecoveryPlanEntry {
        schema_version: RECOVERY_SCHEMA_VERSION,
        domain: RecoveryDomain::Script,
        id: instance.id.clone(),
        state: instance.state.as_str().into(),
        target_status: status,
        target: instance.target.clone(),
        action,
        applicable: status == StateTargetStatus::Current && action != RecoveryAction::ManualReview,
        patch_id,
        candidate_patch_ids,
        summary,
    })
}

fn infer_patch_candidates(
    instance: &ScriptInstance,
    patches: &[PatchRecord],
    linked_patch_ids: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let script_address = parse_address(&instance.resolved_address)?;
    let mut candidates = patches
        .iter()
        .filter(|record| {
            matches!(
                record.state,
                PatchState::Prepared | PatchState::Applied | PatchState::Unknown
            ) && record.target == instance.target
                && record.created_at_unix_ms >= instance.created_at_unix_ms
                && !linked_patch_ids.contains(&record.id)
        })
        .filter_map(|record| {
            let address = parse_address(&record.resolved_address);
            let original = crate::engine::patch::parse_hex(&record.original_bytes);
            match (address, original) {
                (Ok(address), Ok(original))
                    if address == script_address && original == instance.expected_bytes =>
                {
                    Some(Ok(record.id.clone()))
                }
                (Ok(_), Ok(_)) => None,
                (Err(error), _) | (_, Err(error)) => Some(Err(error)),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    candidates.sort();
    Ok(candidates)
}

fn parse_address(value: &str) -> Result<u64> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .context("Recovery journal address is not hexadecimal")?;
    u64::from_str_radix(value, 16).context("Recovery journal address is invalid")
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
