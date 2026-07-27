//! Parallel scan worker: reads memory chunks and matches values.
//!
//! Reference: CE's memscan.pas FirstScanmem — byte-by-byte sliding window matching.

use crate::engine::scan::types::{ScanCompareMode, ScanResult, ValueType};

/// Scan a memory buffer for matching target value
pub fn scan_buffer(
    buffer: &[u8],
    base_address: usize,
    target: &[u8],
    value_size: usize,
    vtype: &ValueType,
) -> Vec<ScanResult> {
    let mut results = Vec::new();

    if buffer.len() < value_size || value_size == 0 {
        return results;
    }

    let end = buffer.len().saturating_sub(value_size) + 1;

    for offset in 0..end {
        let slice = &buffer[offset..offset + value_size];
        if slice == target {
            results.push(ScanResult::new(
                base_address + offset,
                slice.to_vec(),
                *vtype,
            ));
        }
    }

    results
}

/// Compare old value against new value using the specified mode
pub fn compare_value(
    old_bytes: &[u8],
    new_bytes: &[u8],
    mode: ScanCompareMode,
    compare_target: Option<&[u8]>,
) -> bool {
    match mode {
        ScanCompareMode::ExactValue => {
            compare_target.map_or(false, |target| new_bytes == target)
        }
        ScanCompareMode::BiggerThan => {
            compare_target.map_or(false, |target| compare_bytes(new_bytes, target) == std::cmp::Ordering::Greater)
        }
        ScanCompareMode::SmallerThan => {
            compare_target.map_or(false, |target| compare_bytes(new_bytes, target) == std::cmp::Ordering::Less)
        }
        ScanCompareMode::ValueBetween => {
            compare_target.and_then(|target| {
                // target is "min_bytes || max_bytes" concatenated (same size)
                let half = target.len() / 2;
                if half == 0 || target.len() != half * 2 { return None; }
                let min = &target[..half];
                let max = &target[half..];
                Some(compare_bytes(new_bytes, min) != std::cmp::Ordering::Less
                  && compare_bytes(new_bytes, max) == std::cmp::Ordering::Less)
            }).unwrap_or(false)
        }
        ScanCompareMode::IncreasedValue => compare_bytes(new_bytes, old_bytes) == std::cmp::Ordering::Greater,
        ScanCompareMode::DecreasedValue => compare_bytes(new_bytes, old_bytes) == std::cmp::Ordering::Less,
        ScanCompareMode::ChangedValue => new_bytes != old_bytes,
        ScanCompareMode::UnchangedValue => new_bytes == old_bytes,
        ScanCompareMode::IncreasedValueBy => {
            // For float types, interpret bytes as f32/f64; for ints use i64
            compare_target.map_or(false, |delta| {
                match old_bytes.len() {
                    4 => {
                        let old_val = f32::from_le_bytes(old_bytes.try_into().unwrap()) as f64;
                        let new_val = f32::from_le_bytes(new_bytes.try_into().unwrap()) as f64;
                        let delta_val = f32::from_le_bytes(delta.try_into().unwrap()) as f64;
                        (old_val + delta_val - new_val).abs() < 0.001
                    }
                    8 => {
                        let old_val = f64::from_le_bytes(old_bytes.try_into().unwrap());
                        let new_val = f64::from_le_bytes(new_bytes.try_into().unwrap());
                        let delta_val = f64::from_le_bytes(delta.try_into().unwrap());
                        (old_val + delta_val - new_val).abs() < 0.001
                    }
                    _ => {
                        let old_val = bytes_to_u64(old_bytes) as i64;
                        let delta_val = bytes_to_u64(delta) as i64;
                        let new_val = bytes_to_u64(new_bytes) as i64;
                        old_val + delta_val == new_val
                    }
                }
            })
        }
        ScanCompareMode::DecreasedValueBy => {
            compare_target.map_or(false, |delta| {
                match old_bytes.len() {
                    4 => {
                        let old_val = f32::from_le_bytes(old_bytes.try_into().unwrap()) as f64;
                        let new_val = f32::from_le_bytes(new_bytes.try_into().unwrap()) as f64;
                        let delta_val = f32::from_le_bytes(delta.try_into().unwrap()) as f64;
                        (old_val - delta_val - new_val).abs() < 0.001
                    }
                    8 => {
                        let old_val = f64::from_le_bytes(old_bytes.try_into().unwrap());
                        let new_val = f64::from_le_bytes(new_bytes.try_into().unwrap());
                        let delta_val = f64::from_le_bytes(delta.try_into().unwrap());
                        (old_val - delta_val - new_val).abs() < 0.001
                    }
                    _ => {
                        let old_val = bytes_to_u64(old_bytes) as i64;
                        let delta_val = bytes_to_u64(delta) as i64;
                        let new_val = bytes_to_u64(new_bytes) as i64;
                        old_val - delta_val == new_val
                    }
                }
            })
        }
    }
}

/// Convert byte slice to u64 (little-endian, up to 8 bytes)
fn bytes_to_u64(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let len = bytes.len().min(8);
    buf[..len].copy_from_slice(&bytes[..len]);
    u64::from_le_bytes(buf)
}

// ─── AOB (Array of Bytes) Pattern Scan ────────────────────────────────────────

/// A single byte in an AOB pattern — either a fixed value or wildcard
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AobByte {
    pub value: u8,
    pub is_wildcard: bool,
}

/// Parse an AOB pattern string like "48 8B ?? ?? 8B 45 ?? C3"
pub fn parse_aob_pattern(pattern: &str) -> Result<Vec<AobByte>, String> {
    let mut result = Vec::new();
    for token in pattern.split_whitespace() {
        if token == "?" || token == "??" || token == "*" {
            result.push(AobByte { value: 0, is_wildcard: true });
        } else if token.len() == 2 {
            let value = u8::from_str_radix(token, 16)
                .map_err(|_| format!("Invalid hex byte: '{}'", token))?;
            result.push(AobByte { value, is_wildcard: false });
        } else {
            return Err(format!("Invalid AOB token: '{}' — use 2-char hex or ??", token));
        }
    }
    Ok(result)
}

/// Scan a buffer for AOB patterns with wildcards
pub fn scan_aob(
    buffer: &[u8],
    base_address: usize,
    pattern: &[AobByte],
) -> Vec<ScanResult> {
    let mut results = Vec::new();
    if pattern.is_empty() || buffer.len() < pattern.len() {
        return results;
    }
    let end = buffer.len() - pattern.len() + 1;
    'outer: for offset in 0..end {
        for (i, aob_byte) in pattern.iter().enumerate() {
            if !aob_byte.is_wildcard && buffer[offset + i] != aob_byte.value {
                continue 'outer;
            }
        }
        results.push(ScanResult::new(
            base_address + offset,
            buffer[offset..offset + pattern.len()].to_vec(),
            ValueType::Bytes,
        ));
    }
    results
}

/// Compare two byte slices as little-endian integers of the same length
fn compare_bytes(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    // Compare as little-endian unsigned integers
    for i in (0..a.len().min(b.len())).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    a.len().cmp(&b.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_buffer_exact_match() {
        let buffer = vec![0x42, 0x00, 0x00, 0x00, 0x2A, 0x00, 0x00, 0x00];
        let target = vec![0x2A, 0x00, 0x00, 0x00];
        let results = scan_buffer(&buffer, 0x1000, &target, 4, &ValueType::I32);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].address, 0x1004);
    }

    #[test]
    fn test_scan_buffer_multiple_matches() {
        let buffer = vec![0x01, 0x00, 0x01, 0x00, 0x01, 0x00];
        let target = vec![0x01, 0x00];
        let results = scan_buffer(&buffer, 0, &target, 2, &ValueType::I16);
        assert_eq!(results.len(), 3);
    }

    #[test]
    fn test_scan_buffer_no_match() {
        let buffer = vec![0x00, 0x00, 0x00, 0x00];
        let target = vec![0xFF, 0xFF, 0xFF, 0xFF];
        let results = scan_buffer(&buffer, 0, &target, 4, &ValueType::I32);
        assert!(results.is_empty());
    }

    #[test]
    fn test_scan_buffer_empty_buffer() {
        let results = scan_buffer(&[], 0, &[1], 1, &ValueType::U8);
        assert!(results.is_empty());
    }

    #[test]
    fn test_scan_buffer_target_larger_than_buffer() {
        let results = scan_buffer(&[1, 2], 0, &[1, 2, 3], 3, &ValueType::Bytes);
        assert!(results.is_empty());
    }

    #[test]
    fn test_scan_buffer_overlapping_matches() {
        // "AAAA" in "AAAAA" should find 2 matches (offset 0 and offset 1)
        let buffer = vec![b'A', b'A', b'A', b'A', b'A'];
        let target = vec![b'A', b'A', b'A', b'A'];
        let results = scan_buffer(&buffer, 0x100, &target, 4, &ValueType::Bytes);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].address, 0x100);
        assert_eq!(results[1].address, 0x101);
    }

    #[test]
    fn test_compare_value_exact() {
        let old = &[42, 0, 0, 0];
        let new = &[42, 0, 0, 0];
        assert!(compare_value(old, new, ScanCompareMode::ExactValue, Some(&[42, 0, 0, 0])));
    }

    #[test]
    fn test_compare_value_exact_mismatch() {
        let old = &[41, 0, 0, 0];
        let new = &[42, 0, 0, 0];
        assert!(!compare_value(old, new, ScanCompareMode::ExactValue, Some(&[41, 0, 0, 0])));
    }

    #[test]
    fn test_compare_value_increased() {
        let old = &[1, 0, 0, 0];
        let new = &[2, 0, 0, 0];
        assert!(compare_value(old, new, ScanCompareMode::IncreasedValue, None));
    }

    #[test]
    fn test_compare_value_not_increased() {
        let old = &[2, 0, 0, 0];
        let new = &[1, 0, 0, 0];
        assert!(!compare_value(old, new, ScanCompareMode::IncreasedValue, None));
    }

    #[test]
    fn test_compare_value_decreased() {
        let old = &[5, 0, 0, 0];
        let new = &[3, 0, 0, 0];
        assert!(compare_value(old, new, ScanCompareMode::DecreasedValue, None));
    }

    #[test]
    fn test_compare_value_changed() {
        let old = &[1, 0, 0, 0];
        let new = &[2, 0, 0, 0];
        assert!(compare_value(old, new, ScanCompareMode::ChangedValue, None));
    }

    #[test]
    fn test_compare_value_unchanged() {
        let val = &[42, 0, 0, 0];
        assert!(compare_value(val, val, ScanCompareMode::UnchangedValue, None));
    }

    #[test]
    fn test_compare_value_unchanged_different() {
        let old = &[1, 0, 0, 0];
        let new = &[2, 0, 0, 0];
        assert!(!compare_value(old, new, ScanCompareMode::UnchangedValue, None));
    }

    #[test]
    fn test_compare_bytes_equal() {
        assert_eq!(
            compare_bytes(&[1, 0, 0, 0], &[1, 0, 0, 0]),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn test_compare_bytes_greater() {
        assert_eq!(
            compare_bytes(&[2, 0, 0, 0], &[1, 0, 0, 0]),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn test_compare_bytes_less() {
        assert_eq!(
            compare_bytes(&[1, 0, 0, 0], &[2, 0, 0, 0]),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn test_compare_bytes_different_lengths() {
        assert_eq!(
            compare_bytes(&[1, 0], &[1]),
            std::cmp::Ordering::Greater
        );
    }

    // ─── AOB Tests ─────────────────────────────────────────────────────────

    #[test]
    fn test_parse_aob_simple() {
        let pattern = parse_aob_pattern("48 8B 05 ?? ?? ?? 00").unwrap();
        assert_eq!(pattern.len(), 7);
        assert_eq!(pattern[0], AobByte { value: 0x48, is_wildcard: false });
        assert_eq!(pattern[3], AobByte { value: 0, is_wildcard: true });
    }

    #[test]
    fn test_parse_aob_wildcard_variants() {
        // ?, ??, * should all be wildcards
        assert!(parse_aob_pattern("??").unwrap()[0].is_wildcard);
        assert!(parse_aob_pattern("?").unwrap()[0].is_wildcard);
        assert!(parse_aob_pattern("*").unwrap()[0].is_wildcard);
    }

    #[test]
    fn test_parse_aob_invalid() {
        assert!(parse_aob_pattern("XYZ").is_err());
        assert!(parse_aob_pattern("48 8B G5").is_err());
    }

    #[test]
    fn test_scan_aob_exact_match() {
        let buffer = vec![0x90, 0x90, 0x48, 0x8B, 0x05, 0xAA, 0xBB, 0xCC, 0x00];
        let pattern = parse_aob_pattern("48 8B 05 ?? ?? ?? 00").unwrap();
        let results = scan_aob(&buffer, 0x401000, &pattern);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].address, 0x401002);
    }

    #[test]
    fn test_scan_aob_multiple_matches() {
        let buffer = vec![0xEB, 0x03, 0xEB, 0x03];
        let pattern = parse_aob_pattern("EB ??").unwrap();
        let results = scan_aob(&buffer, 0x100, &pattern);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].address, 0x100);
        assert_eq!(results[1].address, 0x102);
    }

    #[test]
    fn test_scan_aob_no_match() {
        let buffer = vec![0x90, 0x90, 0x90];
        let pattern = parse_aob_pattern("48 8B").unwrap();
        let results = scan_aob(&buffer, 0, &pattern);
        assert!(results.is_empty());
    }

    #[test]
    fn test_scan_aob_wildcard_only() {
        // All wildcards should match everywhere
        let buffer = vec![0x01, 0x02, 0x03, 0x04];
        let pattern = parse_aob_pattern("?? ??").unwrap();
        let results = scan_aob(&buffer, 0, &pattern);
        assert_eq!(results.len(), 3); // offset 0, 1, 2
    }

    #[test]
    fn test_scan_aob_pattern_larger_than_buffer() {
        let buffer = vec![0x01, 0x02];
        let pattern = parse_aob_pattern("?? ?? ??").unwrap();
        let results = scan_aob(&buffer, 0, &pattern);
        assert!(results.is_empty());
    }
}
