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
    scan_buffer_window(
        buffer,
        base_address,
        target,
        value_size,
        vtype,
        buffer.len(),
    )
}

/// Scan an overlapped buffer while accepting starts only in its primary window.
pub fn scan_buffer_window(
    buffer: &[u8],
    base_address: usize,
    target: &[u8],
    value_size: usize,
    vtype: &ValueType,
    valid_start_len: usize,
) -> Vec<ScanResult> {
    let mut results = Vec::new();

    if buffer.len() < value_size || value_size == 0 {
        return results;
    }

    let end = (buffer.len() - value_size + 1).min(valid_start_len);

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
    value_type: ValueType,
    compare_target: Option<&[u8]>,
    is_64bit: bool,
) -> bool {
    if old_bytes.len() != new_bytes.len() {
        return false;
    }

    match mode {
        ScanCompareMode::ChangedValue => new_bytes != old_bytes,
        ScanCompareMode::UnchangedValue => new_bytes == old_bytes,
        _ => compare_numeric(
            old_bytes,
            new_bytes,
            mode,
            value_type,
            compare_target,
            is_64bit,
        ),
    }
}

#[derive(Clone, Copy)]
enum NumericValue {
    Signed(i128, i128, i128),
    Unsigned(u128, u128),
    Float(f64, f64),
}

fn compare_numeric(
    old_bytes: &[u8],
    new_bytes: &[u8],
    mode: ScanCompareMode,
    value_type: ValueType,
    operand: Option<&[u8]>,
    is_64bit: bool,
) -> bool {
    let Some(old) = decode_numeric(old_bytes, value_type, is_64bit) else {
        return matches!(mode, ScanCompareMode::ExactValue)
            && operand.is_some_and(|target| new_bytes == target);
    };
    let Some(new) = decode_numeric(new_bytes, value_type, is_64bit) else {
        return false;
    };

    match (old, new) {
        (NumericValue::Signed(old, min, max), NumericValue::Signed(new, _, _)) => {
            compare_signed(old, new, (min, max), mode, value_type, operand, is_64bit)
        }
        (NumericValue::Unsigned(old, max), NumericValue::Unsigned(new, _)) => {
            compare_unsigned(old, new, max, mode, value_type, operand, is_64bit)
        }
        (NumericValue::Float(old, epsilon), NumericValue::Float(new, _)) => {
            compare_float(old, new, epsilon, mode, value_type, operand, is_64bit)
        }
        _ => false,
    }
}

fn compare_signed(
    old: i128,
    new: i128,
    bounds: (i128, i128),
    mode: ScanCompareMode,
    value_type: ValueType,
    operand: Option<&[u8]>,
    is_64bit: bool,
) -> bool {
    let (min, max) = bounds;
    let target = || decode_signed_operand(operand?, value_type, is_64bit);
    match mode {
        ScanCompareMode::ExactValue => target() == Some(new),
        ScanCompareMode::BiggerThan => target().is_some_and(|value| new > value),
        ScanCompareMode::SmallerThan => target().is_some_and(|value| new < value),
        ScanCompareMode::ValueBetween => signed_range(operand, value_type, is_64bit)
            .is_some_and(|(lower, upper)| new >= lower && new < upper),
        ScanCompareMode::IncreasedValue => new > old,
        ScanCompareMode::DecreasedValue => new < old,
        ScanCompareMode::IncreasedValueBy => {
            target()
                .and_then(|delta| old.checked_add(delta))
                .filter(|value| (min..=max).contains(value))
                == Some(new)
        }
        ScanCompareMode::DecreasedValueBy => {
            target()
                .and_then(|delta| old.checked_sub(delta))
                .filter(|value| (min..=max).contains(value))
                == Some(new)
        }
        ScanCompareMode::ChangedValue | ScanCompareMode::UnchangedValue => unreachable!(),
    }
}

fn compare_unsigned(
    old: u128,
    new: u128,
    max: u128,
    mode: ScanCompareMode,
    value_type: ValueType,
    operand: Option<&[u8]>,
    is_64bit: bool,
) -> bool {
    let target = || decode_unsigned_operand(operand?, value_type, is_64bit);
    match mode {
        ScanCompareMode::ExactValue => target() == Some(new),
        ScanCompareMode::BiggerThan => target().is_some_and(|value| new > value),
        ScanCompareMode::SmallerThan => target().is_some_and(|value| new < value),
        ScanCompareMode::ValueBetween => unsigned_range(operand, value_type, is_64bit)
            .is_some_and(|(lower, upper)| new >= lower && new < upper),
        ScanCompareMode::IncreasedValue => new > old,
        ScanCompareMode::DecreasedValue => new < old,
        ScanCompareMode::IncreasedValueBy => {
            target()
                .and_then(|delta| old.checked_add(delta))
                .filter(|value| *value <= max)
                == Some(new)
        }
        ScanCompareMode::DecreasedValueBy => {
            target().and_then(|delta| old.checked_sub(delta)) == Some(new)
        }
        ScanCompareMode::ChangedValue | ScanCompareMode::UnchangedValue => unreachable!(),
    }
}

fn compare_float(
    old: f64,
    new: f64,
    epsilon: f64,
    mode: ScanCompareMode,
    value_type: ValueType,
    operand: Option<&[u8]>,
    is_64bit: bool,
) -> bool {
    if old.is_nan() || new.is_nan() {
        return false;
    }
    let target = || decode_float_operand(operand?, value_type, is_64bit);
    match mode {
        ScanCompareMode::ExactValue => target().is_some_and(|value| float_eq(new, value, epsilon)),
        ScanCompareMode::BiggerThan => target().is_some_and(|value| new > value),
        ScanCompareMode::SmallerThan => target().is_some_and(|value| new < value),
        ScanCompareMode::ValueBetween => float_range(operand, value_type, is_64bit)
            .is_some_and(|(lower, upper)| new >= lower && new < upper),
        ScanCompareMode::IncreasedValue => new > old,
        ScanCompareMode::DecreasedValue => new < old,
        ScanCompareMode::IncreasedValueBy => {
            target().is_some_and(|delta| float_eq(old + delta, new, epsilon))
        }
        ScanCompareMode::DecreasedValueBy => {
            target().is_some_and(|delta| float_eq(old - delta, new, epsilon))
        }
        ScanCompareMode::ChangedValue | ScanCompareMode::UnchangedValue => unreachable!(),
    }
}

fn float_eq(left: f64, right: f64, epsilon: f64) -> bool {
    let scale = left.abs().max(right.abs()).max(1.0);
    (left - right).abs() <= epsilon * scale
}

fn decode_numeric(bytes: &[u8], value_type: ValueType, is_64bit: bool) -> Option<NumericValue> {
    macro_rules! signed {
        ($type:ty) => {{
            let value = <$type>::from_le_bytes(bytes.try_into().ok()?);
            NumericValue::Signed(value as i128, <$type>::MIN as i128, <$type>::MAX as i128)
        }};
    }
    macro_rules! unsigned {
        ($type:ty) => {{
            let value = <$type>::from_le_bytes(bytes.try_into().ok()?);
            NumericValue::Unsigned(value as u128, <$type>::MAX as u128)
        }};
    }

    Some(match value_type {
        ValueType::I8 => signed!(i8),
        ValueType::U8 => unsigned!(u8),
        ValueType::I16 => signed!(i16),
        ValueType::U16 => unsigned!(u16),
        ValueType::I32 => signed!(i32),
        ValueType::U32 => unsigned!(u32),
        ValueType::I64 => signed!(i64),
        ValueType::U64 => unsigned!(u64),
        ValueType::F32 => {
            NumericValue::Float(f32::from_le_bytes(bytes.try_into().ok()?) as f64, 1.0e-5)
        }
        ValueType::F64 => NumericValue::Float(f64::from_le_bytes(bytes.try_into().ok()?), 1.0e-12),
        ValueType::Ptr if is_64bit => unsigned!(u64),
        ValueType::Ptr => unsigned!(u32),
        ValueType::Bytes | ValueType::String | ValueType::UnicodeString => return None,
    })
}

fn decode_signed_operand(bytes: &[u8], value_type: ValueType, is_64bit: bool) -> Option<i128> {
    match decode_numeric(bytes, value_type, is_64bit)? {
        NumericValue::Signed(value, _, _) => Some(value),
        _ => None,
    }
}

fn decode_unsigned_operand(bytes: &[u8], value_type: ValueType, is_64bit: bool) -> Option<u128> {
    match decode_numeric(bytes, value_type, is_64bit)? {
        NumericValue::Unsigned(value, _) => Some(value),
        _ => None,
    }
}

fn decode_float_operand(bytes: &[u8], value_type: ValueType, is_64bit: bool) -> Option<f64> {
    match decode_numeric(bytes, value_type, is_64bit)? {
        NumericValue::Float(value, _) if !value.is_nan() => Some(value),
        _ => None,
    }
}

fn split_range(operand: Option<&[u8]>, size: usize) -> Option<(&[u8], &[u8])> {
    let operand = operand?;
    if size == 0 || operand.len() != size.checked_mul(2)? {
        return None;
    }
    Some(operand.split_at(size))
}

fn signed_range(
    operand: Option<&[u8]>,
    value_type: ValueType,
    is_64bit: bool,
) -> Option<(i128, i128)> {
    let (lower, upper) = split_range(operand, value_type.size(is_64bit))?;
    Some((
        decode_signed_operand(lower, value_type, is_64bit)?,
        decode_signed_operand(upper, value_type, is_64bit)?,
    ))
}

fn unsigned_range(
    operand: Option<&[u8]>,
    value_type: ValueType,
    is_64bit: bool,
) -> Option<(u128, u128)> {
    let (lower, upper) = split_range(operand, value_type.size(is_64bit))?;
    Some((
        decode_unsigned_operand(lower, value_type, is_64bit)?,
        decode_unsigned_operand(upper, value_type, is_64bit)?,
    ))
}

fn float_range(
    operand: Option<&[u8]>,
    value_type: ValueType,
    is_64bit: bool,
) -> Option<(f64, f64)> {
    let (lower, upper) = split_range(operand, value_type.size(is_64bit))?;
    Some((
        decode_float_operand(lower, value_type, is_64bit)?,
        decode_float_operand(upper, value_type, is_64bit)?,
    ))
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
            result.push(AobByte {
                value: 0,
                is_wildcard: true,
            });
        } else if token.len() == 2 {
            let value = u8::from_str_radix(token, 16)
                .map_err(|_| format!("Invalid hex byte: '{}'", token))?;
            result.push(AobByte {
                value,
                is_wildcard: false,
            });
        } else {
            return Err(format!(
                "Invalid AOB token: '{}' — use 2-char hex or ??",
                token
            ));
        }
    }
    Ok(result)
}

/// Scan a buffer for AOB patterns with wildcards
pub fn scan_aob(buffer: &[u8], base_address: usize, pattern: &[AobByte]) -> Vec<ScanResult> {
    scan_aob_window(buffer, base_address, pattern, buffer.len())
}

/// Scan an overlapped AOB buffer while accepting starts only in its primary window.
pub fn scan_aob_window(
    buffer: &[u8],
    base_address: usize,
    pattern: &[AobByte],
    valid_start_len: usize,
) -> Vec<ScanResult> {
    let mut results = Vec::new();
    if pattern.is_empty() || buffer.len() < pattern.len() {
        return results;
    }
    let end = (buffer.len() - pattern.len() + 1).min(valid_start_len);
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
#[cfg(test)]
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
    fn test_scan_buffer_window_finds_cross_chunk_match_once() {
        let buffer = b"xxxABCDyyy";
        let target = b"ABCD";
        let first = scan_buffer_window(&buffer[..7], 0x1000, target, 4, &ValueType::Bytes, 4);
        let second = scan_buffer_window(&buffer[4..], 0x1004, target, 4, &ValueType::Bytes, 6);

        let addresses: Vec<_> = first.into_iter().chain(second).map(|r| r.address).collect();
        assert_eq!(addresses, vec![0x1003]);
    }

    #[test]
    fn test_compare_value_exact() {
        let old = &[42, 0, 0, 0];
        let new = &[42, 0, 0, 0];
        assert!(compare_value(
            old,
            new,
            ScanCompareMode::ExactValue,
            ValueType::I32,
            Some(&[42, 0, 0, 0]),
            true,
        ));
    }

    #[test]
    fn test_compare_value_exact_mismatch() {
        let old = &[41, 0, 0, 0];
        let new = &[42, 0, 0, 0];
        assert!(!compare_value(
            old,
            new,
            ScanCompareMode::ExactValue,
            ValueType::I32,
            Some(&[41, 0, 0, 0]),
            true,
        ));
    }

    #[test]
    fn test_compare_value_increased() {
        let old = &[1, 0, 0, 0];
        let new = &[2, 0, 0, 0];
        assert!(compare_value(
            old,
            new,
            ScanCompareMode::IncreasedValue,
            ValueType::I32,
            None,
            true,
        ));
    }

    #[test]
    fn test_compare_value_not_increased() {
        let old = &[2, 0, 0, 0];
        let new = &[1, 0, 0, 0];
        assert!(!compare_value(
            old,
            new,
            ScanCompareMode::IncreasedValue,
            ValueType::I32,
            None,
            true,
        ));
    }

    #[test]
    fn test_compare_value_decreased() {
        let old = &[5, 0, 0, 0];
        let new = &[3, 0, 0, 0];
        assert!(compare_value(
            old,
            new,
            ScanCompareMode::DecreasedValue,
            ValueType::I32,
            None,
            true,
        ));
    }

    #[test]
    fn test_compare_value_changed() {
        let old = &[1, 0, 0, 0];
        let new = &[2, 0, 0, 0];
        assert!(compare_value(
            old,
            new,
            ScanCompareMode::ChangedValue,
            ValueType::I32,
            None,
            true,
        ));
    }

    #[test]
    fn test_compare_value_unchanged() {
        let val = &[42, 0, 0, 0];
        assert!(compare_value(
            val,
            val,
            ScanCompareMode::UnchangedValue,
            ValueType::I32,
            None,
            true,
        ));
    }

    #[test]
    fn test_compare_value_unchanged_different() {
        let old = &[1, 0, 0, 0];
        let new = &[2, 0, 0, 0];
        assert!(!compare_value(
            old,
            new,
            ScanCompareMode::UnchangedValue,
            ValueType::I32,
            None,
            true,
        ));
    }

    #[test]
    fn test_compare_signed_negative_values() {
        assert!(compare_value(
            &(-1i32).to_le_bytes(),
            &(-2i32).to_le_bytes(),
            ScanCompareMode::DecreasedValue,
            ValueType::I32,
            None,
            true,
        ));
    }

    #[test]
    fn test_compare_integer_delta() {
        assert!(compare_value(
            &100i32.to_le_bytes(),
            &90i32.to_le_bytes(),
            ScanCompareMode::DecreasedValueBy,
            ValueType::I32,
            Some(&10i32.to_le_bytes()),
            true,
        ));
        assert!(!compare_value(
            &100i32.to_le_bytes(),
            &100i32.to_le_bytes(),
            ScanCompareMode::DecreasedValueBy,
            ValueType::I32,
            Some(&10i32.to_le_bytes()),
            true,
        ));
    }

    #[test]
    fn test_compare_integer_delta_rejects_overflow() {
        assert!(!compare_value(
            &i8::MAX.to_le_bytes(),
            &i8::MIN.to_le_bytes(),
            ScanCompareMode::IncreasedValueBy,
            ValueType::I8,
            Some(&1i8.to_le_bytes()),
            true,
        ));
    }

    #[test]
    fn test_compare_float_delta() {
        assert!(compare_value(
            &1000.25f64.to_le_bytes(),
            &1050.75f64.to_le_bytes(),
            ScanCompareMode::IncreasedValueBy,
            ValueType::F64,
            Some(&50.5f64.to_le_bytes()),
            true,
        ));
    }

    #[test]
    fn test_compare_between_is_lower_inclusive_upper_exclusive() {
        let mut range = 80i32.to_le_bytes().to_vec();
        range.extend_from_slice(&100i32.to_le_bytes());
        assert!(compare_value(
            &0i32.to_le_bytes(),
            &80i32.to_le_bytes(),
            ScanCompareMode::ValueBetween,
            ValueType::I32,
            Some(&range),
            true,
        ));
        assert!(!compare_value(
            &0i32.to_le_bytes(),
            &100i32.to_le_bytes(),
            ScanCompareMode::ValueBetween,
            ValueType::I32,
            Some(&range),
            true,
        ));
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
        assert_eq!(compare_bytes(&[1, 0], &[1]), std::cmp::Ordering::Greater);
    }

    // ─── AOB Tests ─────────────────────────────────────────────────────────

    #[test]
    fn test_parse_aob_simple() {
        let pattern = parse_aob_pattern("48 8B 05 ?? ?? ?? 00").unwrap();
        assert_eq!(pattern.len(), 7);
        assert_eq!(
            pattern[0],
            AobByte {
                value: 0x48,
                is_wildcard: false
            }
        );
        assert_eq!(
            pattern[3],
            AobByte {
                value: 0,
                is_wildcard: true
            }
        );
    }

    #[test]
    fn test_parse_aob_wildcard_variants() {
        // ?, ??, * should all be wildcards
        assert!(parse_aob_pattern("??").unwrap()[0].is_wildcard);
        assert!(parse_aob_pattern("?").unwrap()[0].is_wildcard);
        assert!(parse_aob_pattern("*").unwrap()[0].is_wildcard);
    }

    #[test]
    fn generated_aob_scans_match_reference_implementation() {
        let mut state = 0xD1B5_4A32_D192_ED03u64;
        for case in 0..2_000usize {
            let mut next = || {
                state = state
                    .wrapping_mul(2_862_933_555_777_941_757)
                    .wrapping_add(3_037_000_493);
                state
            };
            let buffer = (0..256).map(|_| (next() >> 32) as u8).collect::<Vec<_>>();
            let pattern_len = 1 + next() as usize % 24;
            let start = next() as usize % (buffer.len() - pattern_len + 1);
            let pattern = (0..pattern_len)
                .map(|offset| {
                    if next().is_multiple_of(5) {
                        AobByte {
                            value: 0,
                            is_wildcard: true,
                        }
                    } else {
                        AobByte {
                            value: buffer[start + offset],
                            is_wildcard: false,
                        }
                    }
                })
                .collect::<Vec<_>>();

            let expected = (0..=buffer.len() - pattern.len())
                .filter(|offset| {
                    pattern.iter().enumerate().all(|(index, byte)| {
                        byte.is_wildcard || buffer[*offset + index] == byte.value
                    })
                })
                .map(|offset| 0x4000 + offset)
                .collect::<Vec<_>>();
            let actual = scan_aob(&buffer, 0x4000, &pattern)
                .into_iter()
                .map(|result| result.address)
                .collect::<Vec<_>>();
            assert_eq!(actual, expected, "generated AOB case {case}");
        }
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

    #[test]
    fn test_scan_aob_window_finds_cross_chunk_match_once() {
        let buffer = [0x90, 0x90, 0x90, 0x48, 0x8B, 0x05, 0x90, 0x90];
        let pattern = parse_aob_pattern("48 8B 05").unwrap();
        let first = scan_aob_window(&buffer[..6], 0x2000, &pattern, 4);
        let second = scan_aob_window(&buffer[4..], 0x2004, &pattern, 4);

        let addresses: Vec<_> = first.into_iter().chain(second).map(|r| r.address).collect();
        assert_eq!(addresses, vec![0x2003]);
    }
}
