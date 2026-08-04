//! Live validation of immutable pointer paths against a new target lifetime.

use anyhow::{bail, Context, Result};

use crate::engine::backend::{BackendModule, ReadOutcome, TargetIdentity};
use crate::engine::Session;
use crate::storage::pointer_scan::{self, PointerPath, PointerScanSummary};

pub fn rescan(
    session: &Session,
    scan_id: &str,
    target_address: u64,
    max_paths: u64,
) -> Result<PointerScanSummary> {
    if max_paths == 0 {
        bail!("Pointer rescan max-paths budget must be positive");
    }
    let interrupt_generation = crate::interrupt::generation();
    let (parent, paths) = pointer_scan::load_verified(scan_id, max_paths)?;
    if crate::interrupt::requested_since(interrupt_generation) {
        bail!("Pointer rescan cancelled by Ctrl+C");
    }
    let target = session.target();
    let identity = target.identity();
    validate_target(&parent.source_target, &identity, target_address)?;
    let modules = target.backend().modules()?;
    let pointer_width = usize::from(identity.pointer_width);
    let mut survivors = Vec::new();
    for (index, mut path) in paths.into_iter().enumerate() {
        if index.is_multiple_of(1024) && crate::interrupt::requested_since(interrupt_generation) {
            bail!("Pointer rescan cancelled by Ctrl+C");
        }
        if path_resolves(
            target.backend(),
            &modules,
            pointer_width,
            &path,
            target_address,
        ) {
            path.survival_count = path
                .survival_count
                .checked_add(1)
                .context("Pointer survival count overflow")?;
            path.validation_count = path
                .validation_count
                .checked_add(1)
                .context("Pointer validation count overflow")?;
            survivors.push(path);
        }
    }
    if crate::interrupt::requested_since(interrupt_generation) {
        bail!("Pointer rescan cancelled by Ctrl+C");
    }
    pointer_scan::publish_rescan(&parent, identity, target_address, &survivors)
}

fn validate_target(
    previous: &TargetIdentity,
    current: &TargetIdentity,
    target_address: u64,
) -> Result<()> {
    if previous.pointer_width != current.pointer_width || previous.is_64bit != current.is_64bit {
        bail!("Pointer rescan target architecture differs from the source traversal");
    }
    if !previous
        .normalized_image_path
        .eq_ignore_ascii_case(&current.normalized_image_path)
    {
        bail!("Pointer rescan target image differs from the source traversal");
    }
    if current.pointer_width == 4 && target_address > u64::from(u32::MAX) {
        bail!("Pointer rescan address exceeds the 32-bit target range");
    }
    Ok(())
}

fn path_resolves(
    backend: &dyn crate::engine::backend::ProcessBackend,
    modules: &[BackendModule],
    pointer_width: usize,
    path: &PointerPath,
    expected: u64,
) -> bool {
    let Some(module) = modules
        .iter()
        .find(|module| module.path.eq_ignore_ascii_case(&path.module_path))
    else {
        return false;
    };
    let Some(module_end) = module.base.checked_add(module.size) else {
        return false;
    };
    let Some(mut address) = module.base.checked_add(path.module_offset) else {
        return false;
    };
    if address
        .checked_add(pointer_width as u64)
        .is_none_or(|end| end > module_end)
    {
        return false;
    }
    let mut bytes = [0u8; 8];
    for offset in &path.offsets {
        let outcome = match backend.read(address, &mut bytes[..pointer_width]) {
            Ok(outcome) => outcome,
            Err(_) => return false,
        };
        if outcome
            != (ReadOutcome {
                requested: pointer_width,
                actual: pointer_width,
            })
        {
            return false;
        }
        let pointer = if pointer_width == 8 {
            u64::from_le_bytes(bytes)
        } else {
            u64::from(u32::from_le_bytes(
                bytes[..4].try_into().expect("pointer width"),
            ))
        };
        address = if *offset >= 0 {
            match pointer.checked_add(offset.unsigned_abs()) {
                Some(address) => address,
                None => return false,
            }
        } else {
            match pointer.checked_sub(offset.unsigned_abs()) {
                Some(address) => address,
                None => return false,
            }
        };
    }
    address == expected
}
