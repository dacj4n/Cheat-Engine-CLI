//! Typed and raw process-memory read/write operations.

use crate::engine::process;
use crate::engine::scan::types::ValueType;
use crate::engine::value::{format_hex, ValueCodec};
use crate::engine::Engine;
use anyhow::{bail, Result};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryReadResult {
    pub pid: u32,
    pub process_creation_time: u64,
    pub address: String,
    pub value_type: String,
    pub value: String,
    pub bytes: String,
    pub bytes_read: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryWriteResult {
    pub pid: u32,
    pub process_creation_time: u64,
    pub address: String,
    pub value_type: String,
    pub value: String,
    pub bytes: String,
    pub bytes_written: usize,
}

pub fn read_memory(
    engine: &Engine,
    address: usize,
    value_type: &ValueType,
    count: usize,
) -> Result<MemoryReadResult> {
    let lease = process::operation_lease(engine)?;
    let codec = ValueCodec::new(lease.info().is_64bit);
    let read_size = codec.read_size(*value_type, count)?;
    let bytes = read_raw_with_target(lease.target(), address, read_size)?;
    ensure_complete_read(address, read_size, bytes.len())?;

    Ok(MemoryReadResult {
        pid: lease.info().pid,
        process_creation_time: lease.identity().creation_time,
        address: format!("0x{address:X}"),
        value_type: value_type.name().to_string(),
        value: codec.decode(&bytes, *value_type)?,
        bytes: format_hex(&bytes),
        bytes_read: bytes.len(),
    })
}

pub fn read_raw(engine: &Engine, address: usize, size: usize) -> Result<Vec<u8>> {
    let lease = process::operation_lease(engine)?;
    read_raw_with_target(lease.target(), address, size)
}

pub(crate) fn read_raw_with_target(
    target: &process::TargetProcess,
    address: usize,
    size: usize,
) -> Result<Vec<u8>> {
    let mut buffer = vec![0u8; size];
    let outcome = target.backend().read(address as u64, &mut buffer)?;
    buffer.truncate(outcome.actual);
    Ok(buffer)
}

pub fn write_memory(
    engine: &Engine,
    address: usize,
    value: &str,
    value_type: &ValueType,
) -> Result<MemoryWriteResult> {
    let lease = process::operation_lease(engine)?;
    let codec = ValueCodec::new(lease.info().is_64bit);
    let bytes = codec.encode(value, *value_type)?;
    write_raw_with_target(lease.target(), address, &bytes)?;

    Ok(MemoryWriteResult {
        pid: lease.info().pid,
        process_creation_time: lease.identity().creation_time,
        address: format!("0x{address:X}"),
        value_type: value_type.name().to_string(),
        value: codec.decode(&bytes, *value_type)?,
        bytes: format_hex(&bytes),
        bytes_written: bytes.len(),
    })
}

pub(crate) fn write_raw_with_target(
    target: &process::TargetProcess,
    address: usize,
    bytes: &[u8],
) -> Result<()> {
    let outcome = target.backend().write(address as u64, bytes)?;
    if !outcome.is_complete() {
        bail!(
            "Partial memory write at 0x{address:X}: expected {} bytes, wrote {bytes_written}",
            bytes.len(),
            bytes_written = outcome.actual,
        );
    }
    Ok(())
}

pub fn parse_scan_value(value: &str, value_type: &ValueType, is_64bit: bool) -> Result<Vec<u8>> {
    ValueCodec::new(is_64bit).encode(value, *value_type)
}

pub fn format_value(bytes: &[u8], value_type: &ValueType, is_64bit: bool) -> String {
    ValueCodec::new(is_64bit)
        .decode(bytes, *value_type)
        .unwrap_or_else(|_| "?".to_string())
}

fn ensure_complete_read(address: usize, expected: usize, actual: usize) -> Result<()> {
    if expected != actual {
        bail!("Partial memory read at 0x{address:X}: expected {expected} bytes, read {actual}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_read_sizes_use_units_and_check_overflow() {
        let codec = ValueCodec::new(true);
        assert_eq!(codec.read_size(ValueType::Bytes, 7).unwrap(), 7);
        assert_eq!(codec.read_size(ValueType::UnicodeString, 7).unwrap(), 14);
        assert!(codec.read_size(ValueType::Bytes, 0).is_err());
        assert!(codec
            .read_size(ValueType::UnicodeString, usize::MAX)
            .is_err());
    }

    #[test]
    fn scan_encoding_uses_target_pointer_width() {
        assert_eq!(
            parse_scan_value("0x12345678", &ValueType::Ptr, false).unwrap(),
            [0x78, 0x56, 0x34, 0x12]
        );
        assert!(parse_scan_value("0x100000000", &ValueType::Ptr, false).is_err());
    }

    #[test]
    fn formatted_values_are_stable() {
        assert_eq!(
            format_value(&42i32.to_le_bytes(), &ValueType::I32, true),
            "42"
        );
        assert_eq!(
            format_value(b"hello\0world", &ValueType::String, true),
            "hello"
        );
        assert_eq!(
            format_value(&[0xDE, 0xAD, 0xBE, 0xEF], &ValueType::Bytes, true),
            "DE AD BE EF"
        );
    }
}
