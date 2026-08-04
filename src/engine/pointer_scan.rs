//! Bounded reverse traversal from an address to module-owned pointer roots.

use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::storage::pointer_map::{PointerMapModule, PointerMapReader};
use crate::storage::pointer_scan::{
    self, PointerPath, PointerScanParameters, PointerScanSummary, MAX_POINTER_DEPTH,
};

#[derive(Debug, Clone)]
struct SearchNode {
    target: u64,
    reverse_offsets: Vec<i64>,
    locations: Vec<u64>,
}

pub fn scan(
    map_id: &str,
    target_address: u64,
    parameters: PointerScanParameters,
) -> Result<PointerScanSummary> {
    validate_parameters(&parameters)?;
    let interrupt_generation = crate::interrupt::generation();
    // Traversal is meaningful only over a completely verified immutable map.
    crate::storage::pointer_map::show(map_id)?;
    if crate::interrupt::requested_since(interrupt_generation) {
        bail!("Pointer scan cancelled by Ctrl+C");
    }
    let mut map = PointerMapReader::open(map_id)?;
    let manifest = map.manifest().clone();
    if manifest.pointer_width == 4 && target_address > u64::from(u32::MAX) {
        bail!("Pointer target address exceeds the source map's 32-bit range");
    }
    let mut frontier = vec![SearchNode {
        target: target_address,
        reverse_offsets: Vec::new(),
        locations: Vec::new(),
    }];
    let mut paths = Vec::new();
    let mut visited_nodes = 0u64;

    for _depth in 1..=parameters.max_depth {
        let mut next = Vec::new();
        for node in frontier.drain(..) {
            if crate::interrupt::requested_since(interrupt_generation) {
                bail!("Pointer scan cancelled by Ctrl+C");
            }
            let (minimum, maximum) = value_range(
                node.target,
                parameters.max_offset,
                parameters.negative_offsets,
            );
            map.visit_value_range(minimum, maximum, |entry| {
                if entry.location % u64::from(parameters.alignment) != 0 {
                    return Ok(true);
                }
                visited_nodes = visited_nodes
                    .checked_add(1)
                    .context("Pointer node count overflow")?;
                if visited_nodes > parameters.max_nodes {
                    bail!(
                        "Pointer scan exceeded the max-nodes budget of {}",
                        parameters.max_nodes
                    );
                }
                if visited_nodes.is_multiple_of(4096)
                    && crate::interrupt::requested_since(interrupt_generation)
                {
                    bail!("Pointer scan cancelled by Ctrl+C");
                }
                if node.locations.contains(&entry.location) {
                    return Ok(true);
                }
                let offset = i64::try_from(i128::from(node.target) - i128::from(entry.value))
                    .context("Pointer offset exceeds the signed range")?;
                if !parameters.negative_offsets && offset < 0 {
                    return Ok(true);
                }
                if offset.unsigned_abs() > parameters.max_offset {
                    return Ok(true);
                }
                let mut reverse_offsets = node.reverse_offsets.clone();
                reverse_offsets.push(offset);
                if let Some((module_path, module_offset)) = module_root(
                    &manifest.modules,
                    entry.location,
                    &parameters.module_allow,
                    &parameters.module_deny,
                ) {
                    let mut offsets = reverse_offsets.clone();
                    offsets.reverse();
                    let offset_cost = offsets.iter().try_fold(0u64, |sum, value| {
                        sum.checked_add(value.unsigned_abs())
                            .context("Pointer offset cost overflow")
                    })?;
                    paths.push(PointerPath {
                        module_path: module_path.to_string(),
                        module_offset,
                        offsets,
                        offset_cost,
                        survival_count: 1,
                        validation_count: 1,
                    });
                    if paths.len() as u64 > parameters.max_results {
                        bail!(
                            "Pointer scan exceeded the max-results budget of {}",
                            parameters.max_results
                        );
                    }
                } else if reverse_offsets.len() < parameters.max_depth as usize {
                    let mut locations = node.locations.clone();
                    locations.push(entry.location);
                    next.push(SearchNode {
                        target: entry.location,
                        reverse_offsets,
                        locations,
                    });
                }
                Ok(true)
            })?;
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    if crate::interrupt::requested_since(interrupt_generation) {
        bail!("Pointer scan cancelled by Ctrl+C");
    }
    paths.sort_by(|left, right| {
        left.offsets
            .len()
            .cmp(&right.offsets.len())
            .then_with(|| left.offset_cost.cmp(&right.offset_cost))
            .then_with(|| {
                left.module_path
                    .to_ascii_lowercase()
                    .cmp(&right.module_path.to_ascii_lowercase())
            })
            .then_with(|| left.module_offset.cmp(&right.module_offset))
            .then_with(|| left.offsets.cmp(&right.offsets))
    });
    paths.dedup();
    pointer_scan::publish(
        map_id,
        manifest.target,
        target_address,
        parameters,
        visited_nodes,
        &paths,
    )
}

fn validate_parameters(parameters: &PointerScanParameters) -> Result<()> {
    if parameters.max_depth == 0 || parameters.max_depth as usize > MAX_POINTER_DEPTH {
        bail!("Pointer depth must be between 1 and {MAX_POINTER_DEPTH}");
    }
    if parameters.max_offset > i64::MAX as u64 {
        bail!("Pointer max offset exceeds the signed range");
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

fn value_range(target: u64, max_offset: u64, negative_offsets: bool) -> (u64, u64) {
    let minimum = target.saturating_sub(max_offset);
    let maximum = if negative_offsets {
        target.saturating_add(max_offset)
    } else {
        target
    };
    (minimum, maximum)
}

fn module_root<'a>(
    modules: &'a [PointerMapModule],
    location: u64,
    allow: &[String],
    deny: &[String],
) -> Option<(&'a str, u64)> {
    modules.iter().find_map(|module| {
        let end = module.base.checked_add(module.size)?;
        if location < module.base || location >= end || !module_allowed(&module.path, allow, deny) {
            return None;
        }
        Some((module.path.as_str(), location - module.base))
    })
}

fn module_allowed(path: &str, allow: &[String], deny: &[String]) -> bool {
    let matches = |filter: &str| {
        let path_lower = path.to_ascii_lowercase();
        let name_lower = Path::new(path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(path)
            .to_ascii_lowercase();
        let filter = filter.to_ascii_lowercase();
        path_lower == filter || name_lower == filter
    };
    !deny.iter().any(|filter| matches(filter))
        && (allow.is_empty() || allow.iter().any(|filter| matches(filter)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_and_module_filters_are_explicit() {
        assert_eq!(value_range(0x1000, 0x100, false), (0xF00, 0x1000));
        assert_eq!(value_range(0x1000, 0x100, true), (0xF00, 0x1100));
        let modules = vec![PointerMapModule {
            path: r"C:\Game\target.exe".into(),
            base: 0x400000,
            size: 0x1000,
        }];
        assert_eq!(
            module_root(&modules, 0x400123, &["TARGET.EXE".into()], &[]),
            Some((r"C:\Game\target.exe", 0x123))
        );
        assert!(module_root(
            &modules,
            0x400123,
            &["target.exe".into()],
            &["target.exe".into()]
        )
        .is_none());
    }
}
