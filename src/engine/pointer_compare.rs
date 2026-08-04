//! Offline comparison of independently verified pointer result generations.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PathKey {
    module_path: String,
    module_offset: u64,
    offsets: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComparedPointerPath {
    pub module_path: String,
    pub module_offset: u64,
    pub offsets: Vec<i64>,
    pub offset_cost: u64,
    pub presence_count: usize,
    pub sample_count: usize,
    pub stability_basis_points: u32,
    pub accumulated_survival_count: u64,
    pub accumulated_validation_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PointerComparisonPage {
    pub scan_ids: Vec<String>,
    pub minimum_presence: usize,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub returned: usize,
    pub results: Vec<ComparedPointerPath>,
}

#[derive(Debug)]
struct Aggregate {
    module_path: String,
    offset_cost: u64,
    presence_count: usize,
    survival_count: u64,
    validation_count: u64,
}

pub fn compare(
    scan_ids: &[String],
    minimum_presence: Option<usize>,
    offset: usize,
    limit: usize,
    max_paths: u64,
) -> Result<PointerComparisonPage> {
    if !(2..=64).contains(&scan_ids.len()) {
        bail!("Pointer comparison requires between 2 and 64 result sets");
    }
    if !(1..=10_000).contains(&limit) {
        bail!("Pointer comparison limit must be between 1 and 10000");
    }
    let unique_ids = scan_ids.iter().collect::<BTreeSet<_>>();
    if unique_ids.len() != scan_ids.len() {
        bail!("Pointer comparison result-set IDs must be unique");
    }
    let minimum_presence = minimum_presence.unwrap_or(scan_ids.len());
    if minimum_presence == 0 || minimum_presence > scan_ids.len() {
        bail!("Pointer comparison minimum presence exceeds the sample count");
    }
    let interrupt_generation = crate::interrupt::generation();
    let mut expected_image: Option<(String, u8)> = None;
    let mut aggregates = BTreeMap::<PathKey, Aggregate>::new();
    let mut loaded_paths = 0u64;
    for id in scan_ids {
        if crate::interrupt::requested_since(interrupt_generation) {
            bail!("Pointer comparison cancelled by Ctrl+C");
        }
        let remaining = max_paths
            .checked_sub(loaded_paths)
            .context("Pointer comparison exceeded the max-paths budget")?;
        let (manifest, paths) = crate::storage::pointer_scan::load_verified(id, remaining)?;
        loaded_paths = loaded_paths
            .checked_add(paths.len() as u64)
            .context("Pointer comparison path count overflow")?;
        let origin = manifest
            .origin_target
            .as_ref()
            .unwrap_or(&manifest.source_target);
        let identity = (
            origin.normalized_image_path.to_ascii_lowercase(),
            origin.pointer_width,
        );
        if expected_image
            .as_ref()
            .is_some_and(|expected| expected != &identity)
        {
            bail!("Pointer comparison inputs belong to different target images or architectures");
        }
        expected_image.get_or_insert(identity);
        let mut seen = BTreeSet::new();
        for path in paths {
            let key = PathKey {
                module_path: path.module_path.to_ascii_lowercase(),
                module_offset: path.module_offset,
                offsets: path.offsets.clone(),
            };
            if !seen.insert(key.clone()) {
                continue;
            }
            let entry = aggregates.entry(key).or_insert_with(|| Aggregate {
                module_path: path.module_path.clone(),
                offset_cost: path.offset_cost,
                presence_count: 0,
                survival_count: 0,
                validation_count: 0,
            });
            entry.presence_count += 1;
            entry.survival_count = entry
                .survival_count
                .checked_add(u64::from(path.survival_count))
                .context("Pointer comparison survival count overflow")?;
            entry.validation_count = entry
                .validation_count
                .checked_add(u64::from(path.validation_count))
                .context("Pointer comparison validation count overflow")?;
        }
        if aggregates.len() as u64 > max_paths {
            bail!("Pointer comparison exceeded the max-paths budget of {max_paths}");
        }
    }
    let sample_count = scan_ids.len();
    let mut results = aggregates
        .into_iter()
        .filter(|(_, aggregate)| aggregate.presence_count >= minimum_presence)
        .map(|(key, aggregate)| ComparedPointerPath {
            module_path: aggregate.module_path,
            module_offset: key.module_offset,
            offsets: key.offsets,
            offset_cost: aggregate.offset_cost,
            presence_count: aggregate.presence_count,
            sample_count,
            stability_basis_points: u32::try_from(aggregate.presence_count * 10_000 / sample_count)
                .expect("presence ratio is bounded"),
            accumulated_survival_count: aggregate.survival_count,
            accumulated_validation_count: aggregate.validation_count,
        })
        .collect::<Vec<_>>();
    results.sort_by(|left, right| {
        right
            .presence_count
            .cmp(&left.presence_count)
            .then_with(|| {
                right
                    .accumulated_survival_count
                    .cmp(&left.accumulated_survival_count)
            })
            .then_with(|| left.offsets.len().cmp(&right.offsets.len()))
            .then_with(|| left.offset_cost.cmp(&right.offset_cost))
            .then_with(|| {
                left.module_path
                    .to_ascii_lowercase()
                    .cmp(&right.module_path.to_ascii_lowercase())
            })
            .then_with(|| left.module_offset.cmp(&right.module_offset))
            .then_with(|| left.offsets.cmp(&right.offsets))
    });
    let total = results.len();
    let offset = offset.min(total);
    let results = results
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();
    Ok(PointerComparisonPage {
        scan_ids: scan_ids.to_vec(),
        minimum_presence,
        total,
        offset,
        limit,
        returned: results.len(),
        results,
    })
}
