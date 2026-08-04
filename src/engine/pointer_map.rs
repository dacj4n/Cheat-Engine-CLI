//! Streaming pointer-map capture over one exact target lifetime.

use anyhow::{bail, Context, Result};

use crate::engine::backend::MemoryRegion;
use crate::engine::Session;
use crate::storage::pointer_map::{PointerMapSummary, PointerMapWriter};

const READ_CHUNK_BYTES: u64 = 1024 * 1024;

pub fn create(session: &Session, alignment: u32) -> Result<PointerMapSummary> {
    let target = session.target();
    let identity = target.identity();
    let target_pointer_width = identity.pointer_width;
    if alignment == 0 || alignment > 4096 || !alignment.is_power_of_two() {
        bail!("Pointer map alignment must be a power of two between 1 and 4096");
    }
    let pointer_width = usize::from(target_pointer_width);
    let mut regions = target.backend().regions(None)?;
    regions.sort_by_key(|region| region.start);
    validate_regions(&regions)?;
    let modules = target.backend().modules().unwrap_or_default();
    let mut writer = PointerMapWriter::begin(identity, alignment, modules)?;
    let interrupt_generation = crate::interrupt::generation();
    let mut bytes_scanned = 0u64;

    for region in &regions {
        let mut cursor = region.start;
        while cursor < region.end {
            if crate::interrupt::requested_since(interrupt_generation) {
                bail!("Pointer map creation cancelled by Ctrl+C");
            }
            let core_end = cursor.saturating_add(READ_CHUNK_BYTES).min(region.end);
            let read_end = core_end
                .saturating_add(target_pointer_width.saturating_sub(1).into())
                .min(region.end);
            let read_size = usize::try_from(read_end - cursor)
                .context("Pointer map read chunk exceeds host range")?;
            let mut bytes = vec![0u8; read_size];
            let outcome = target.backend().read(cursor, &mut bytes).with_context(|| {
                format!("Pointer map read failed at 0x{cursor:X} before publication")
            })?;
            if !outcome.is_complete() {
                bail!(
                    "Pointer map read at 0x{cursor:X} was partial: expected {read_size} bytes, read {}",
                    outcome.actual
                );
            }
            let mut location = align_up(cursor, u64::from(alignment))?;
            while location < core_end {
                let offset = usize::try_from(location - cursor)?;
                let Some(end) = offset.checked_add(pointer_width) else {
                    bail!("Pointer map record offset overflow");
                };
                if end > bytes.len() {
                    break;
                }
                let value = if pointer_width == 8 {
                    u64::from_le_bytes(
                        bytes[offset..end]
                            .try_into()
                            .expect("pointer width checked"),
                    )
                } else {
                    u64::from(u32::from_le_bytes(
                        bytes[offset..end]
                            .try_into()
                            .expect("pointer width checked"),
                    ))
                };
                if address_in_regions(&regions, value) {
                    writer.push(value, location)?;
                }
                location = location
                    .checked_add(u64::from(alignment))
                    .context("Pointer map location overflow")?;
            }
            bytes_scanned = bytes_scanned
                .checked_add(core_end - cursor)
                .context("Pointer map byte count overflow")?;
            cursor = core_end;
        }
    }
    if crate::interrupt::requested_since(interrupt_generation) {
        bail!("Pointer map creation cancelled by Ctrl+C");
    }
    writer.commit(regions.len() as u64, bytes_scanned)
}

fn align_up(value: u64, alignment: u64) -> Result<u64> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .context("Pointer map alignment overflow")
}

fn validate_regions(regions: &[MemoryRegion]) -> Result<()> {
    let mut previous_end = 0u64;
    for region in regions {
        if region.start >= region.end || region.start < previous_end {
            bail!("Pointer map memory regions are invalid or overlapping");
        }
        previous_end = region.end;
    }
    Ok(())
}

fn address_in_regions(regions: &[MemoryRegion], address: u64) -> bool {
    let index = regions.partition_point(|region| region.end <= address);
    regions
        .get(index)
        .is_some_and(|region| address >= region.start && address < region.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_membership_and_alignment_are_bounded() {
        let regions = [
            MemoryRegion {
                start: 0x1000,
                end: 0x2000,
            },
            MemoryRegion {
                start: 0x4000,
                end: 0x5000,
            },
        ];
        assert!(address_in_regions(&regions, 0x1000));
        assert!(address_in_regions(&regions, 0x4FFF));
        assert!(!address_in_regions(&regions, 0x2000));
        assert!(!address_in_regions(&regions, 0x3000));
        assert_eq!(align_up(0x1001, 8).unwrap(), 0x1008);
        assert!(validate_regions(&regions).is_ok());
    }
}
