//! Memory read/write/freeze operations.
//!
//! Uses ReadProcessMemory / WriteProcessMemory from Windows API.
//! Reference: CE's CEFuncProc.pas (ReadProcessMemory section).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use comfy_table::Table;

use crate::engine::process;
use crate::engine::scan::types::ValueType;

// ─── Read ─────────────────────────────────────────────────────────────────────

/// Read a value from a process memory address
pub fn read_memory(address: usize, vtype: &ValueType, count: usize) -> Result<()> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let is_64bit = process::get_attached()
        .map(|a| a.is_64bit)
        .unwrap_or(true);

    let _size = vtype.size(is_64bit);
    let read_size = if _size > 0 {
        _size
    } else {
        match vtype {
            ValueType::String | ValueType::UnicodeString => count * 2,
            _ => count,
        }
    };

    let mut buffer = vec![0u8; read_size.max(1)];
    let mut bytes_read: usize = 0;

    unsafe {
        ReadProcessMemory(
            h,
            address as *const _,
            buffer.as_mut_ptr() as *mut _,
            buffer.len(),
            Some(&mut bytes_read),
        )
        .context(format!("ReadProcessMemory failed at 0x{:X}", address))?;
    }

    let actual = &buffer[..bytes_read];

    let value_str = format_value(actual, vtype, is_64bit);

    let mut table = Table::new();
    table.set_header(vec!["Address", "Type", "Value", "Bytes"]);
    table.add_row(vec![
        format!("0x{:X}", address),
        vtype.to_string(),
        value_str,
        format_hex(actual),
    ]);

    println!("{}", table);
    Ok(())
}

/// Read raw bytes from a process memory address
pub fn read_raw(address: usize, size: usize) -> Result<Vec<u8>> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let mut buffer = vec![0u8; size];
    let mut bytes_read: usize = 0;

    unsafe {
        ReadProcessMemory(
            h,
            address as *const _,
            buffer.as_mut_ptr() as *mut _,
            buffer.len(),
            Some(&mut bytes_read),
        )
        .context(format!("ReadProcessMemory failed at 0x{:X}", address))?;
    }

    Ok(buffer[..bytes_read].to_vec())
}

// ─── Write ────────────────────────────────────────────────────────────────────

/// Write a value to a process memory address
pub fn write_memory(address: usize, value: &str, vtype: &ValueType) -> Result<()> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let is_64bit = process::get_attached()
        .map(|a| a.is_64bit)
        .unwrap_or(true);

    let bytes = parse_value_to_bytes(value, vtype, is_64bit)?;

    let mut bytes_written: usize = 0;

    unsafe {
        WriteProcessMemory(
            h,
            address as *const _,
            bytes.as_ptr() as *const _,
            bytes.len(),
            Some(&mut bytes_written),
        )
        .context(format!("WriteProcessMemory failed at 0x{:X}", address))?;
    }

    println!(
        "Wrote {} bytes to 0x{:X}: {}",
        bytes_written, address, format_hex(&bytes[..bytes_written])
    );

    Ok(())
}

// ─── Freeze ───────────────────────────────────────────────────────────────────

/// Freeze a value at an address (periodic write)
pub fn freeze_memory(
    address: usize,
    value: &str,
    vtype: &ValueType,
    interval_ms: u64,
    bg_mode: bool,
) -> Result<()> {
    // Verify we're attached
    let _h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let is_64bit = process::get_attached()
        .map(|a| a.is_64bit)
        .unwrap_or(true);

    let bytes = parse_value_to_bytes(value, vtype, is_64bit)?;

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    let addr = address;
    let val = bytes.clone();
    let interval = Duration::from_millis(interval_ms);

    thread::spawn(move || {
        while r.load(Ordering::Relaxed) {
            if let Some(h) = process::get_handle() {
                let mut written: usize = 0;
                let _ = unsafe {
                    WriteProcessMemory(
                        h,
                        addr as *const _,
                        val.as_ptr() as *const _,
                        val.len(),
                        Some(&mut written),
                    )
                };
            }
            thread::sleep(interval);
        }
    });

    println!(
        "Freezing address 0x{:X} with value {} ({}) every {}ms",
        address,
        format_hex(&bytes),
        vtype,
        interval_ms
    );
    println!("Freeze thread spawned. Value re-written every {}ms.", interval_ms);

    if bg_mode {
        // Background daemon: return immediately, thread keeps running
        std::mem::forget(running);
        println!("Background freeze daemon started.");
        Ok(())
    } else {
        // Foreground mode: block until Ctrl+C
        println!("Keep this window open — freeze stops if process exits.");
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Public wrapper for scan engine: parse value string to bytes
pub fn parse_scan_value(value: &str, vtype: &ValueType, is_64bit: bool) -> Result<Vec<u8>> {
    parse_value_to_bytes(value, vtype, is_64bit)
}

/// Parse a string value into bytes based on type
fn parse_value_to_bytes(value: &str, vtype: &ValueType, is_64bit: bool) -> Result<Vec<u8>> {
    match vtype {
        ValueType::I8 => {
            let v: i8 = value.parse().context("Invalid i8 value")?;
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::U8 => {
            let v: u8 = value.parse().context("Invalid u8 value")?;
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::I16 => {
            let v: i16 = value.parse().context("Invalid i16 value")?;
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::U16 => {
            let v: u16 = if value.starts_with("0x") || value.starts_with("0X") {
                u16::from_str_radix(value.trim_start_matches("0x").trim_start_matches("0X"), 16)?
            } else {
                value.parse()?
            };
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::I32 => {
            let v: i32 = value.parse().context("Invalid i32 value")?;
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::U32 => {
            let v: u32 = if value.starts_with("0x") || value.starts_with("0X") {
                u32::from_str_radix(value.trim_start_matches("0x").trim_start_matches("0X"), 16)?
            } else {
                value.parse()?
            };
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::I64 => {
            let v: i64 = value.parse().context("Invalid i64 value")?;
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::U64 => {
            let v: u64 = if value.starts_with("0x") || value.starts_with("0X") {
                u64::from_str_radix(value.trim_start_matches("0x").trim_start_matches("0X"), 16)?
            } else {
                value.parse()?
            };
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::F32 => {
            let v: f32 = value.parse().context("Invalid f32 value")?;
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::F64 => {
            let v: f64 = value.parse().context("Invalid f64 value")?;
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::Ptr => {
            let v: usize = if value.starts_with("0x") || value.starts_with("0X") {
                usize::from_str_radix(value.trim_start_matches("0x").trim_start_matches("0X"), 16)?
            } else {
                value.parse()?
            };
            if is_64bit {
                Ok((v as u64).to_le_bytes().to_vec())
            } else {
                Ok((v as u32).to_le_bytes().to_vec())
            }
        }
        ValueType::Bytes => {
            // Hex string: e.g. "A0 B1 C2" or "A0B1C2"
            let hex = value.replace(" ", "").replace(",", "");
            if hex.len() % 2 != 0 {
                bail!("Hex string must have even number of hex digits");
            }
            let mut bytes = Vec::with_capacity(hex.len() / 2);
            for i in 0..hex.len() / 2 {
                bytes.push(
                    u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                        .context(format!("Invalid hex byte at position {}", i * 2))?,
                );
            }
            Ok(bytes)
        }
        ValueType::String => {
            let mut bytes = value.as_bytes().to_vec();
            bytes.push(0); // null terminator
            Ok(bytes)
        }
        ValueType::UnicodeString => {
            let mut bytes = Vec::new();
            for ch in value.encode_utf16() {
                bytes.extend_from_slice(&ch.to_le_bytes());
            }
            bytes.extend_from_slice(&[0u8, 0]); // null terminator
            Ok(bytes)
        }
    }
}

/// Format raw bytes into a typed value string
pub fn format_value(bytes: &[u8], vtype: &ValueType, is_64bit: bool) -> String {
    match vtype {
        ValueType::I8 => {
            if bytes.len() >= 1 {
                format!("{}", bytes[0] as i8)
            } else {
                "?".into()
            }
        }
        ValueType::U8 => {
            if bytes.len() >= 1 {
                format!("{}", bytes[0])
            } else {
                "?".into()
            }
        }
        ValueType::I16 => {
            if bytes.len() >= 2 {
                format!("{}", i16::from_le_bytes([bytes[0], bytes[1]]))
            } else {
                "?".into()
            }
        }
        ValueType::U16 => {
            if bytes.len() >= 2 {
                format!("{}", u16::from_le_bytes([bytes[0], bytes[1]]))
            } else {
                "?".into()
            }
        }
        ValueType::I32 => {
            if bytes.len() >= 4 {
                format!(
                    "{}",
                    i32::from_le_bytes(bytes[..4].try_into().unwrap_or_default())
                )
            } else {
                "?".into()
            }
        }
        ValueType::U32 => {
            if bytes.len() >= 4 {
                format!(
                    "{1} (0x{0:X})",
                    u32::from_le_bytes(bytes[..4].try_into().unwrap_or_default()),
                    u32::from_le_bytes(bytes[..4].try_into().unwrap_or_default()),
                )
            } else {
                "?".into()
            }
        }
        ValueType::I64 => {
            if bytes.len() >= 8 {
                format!(
                    "{}",
                    i64::from_le_bytes(bytes[..8].try_into().unwrap_or_default())
                )
            } else {
                "?".into()
            }
        }
        ValueType::U64 => {
            if bytes.len() >= 8 {
                format!(
                    "{1} (0x{0:X})",
                    u64::from_le_bytes(bytes[..8].try_into().unwrap_or_default()),
                    u64::from_le_bytes(bytes[..8].try_into().unwrap_or_default()),
                )
            } else {
                "?".into()
            }
        }
        ValueType::F32 => {
            if bytes.len() >= 4 {
                format!(
                    "{:.6}",
                    f32::from_le_bytes(bytes[..4].try_into().unwrap_or_default())
                )
            } else {
                "?".into()
            }
        }
        ValueType::F64 => {
            if bytes.len() >= 8 {
                format!(
                    "{:.6}",
                    f64::from_le_bytes(bytes[..8].try_into().unwrap_or_default())
                )
            } else {
                "?".into()
            }
        }
        ValueType::Ptr => {
            if is_64bit && bytes.len() >= 8 {
                format!(
                    "0x{:X}",
                    u64::from_le_bytes(bytes[..8].try_into().unwrap_or_default())
                )
            } else if !is_64bit && bytes.len() >= 4 {
                format!(
                    "0x{:X}",
                    u32::from_le_bytes(bytes[..4].try_into().unwrap_or_default())
                )
            } else {
                "?".into()
            }
        }
        ValueType::Bytes => format_hex(bytes),
        ValueType::String => {
            // Find null terminator
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).to_string()
        }
        ValueType::UnicodeString => {
            let end = bytes
                .chunks_exact(2)
                .position(|chunk| chunk == &[0, 0])
                .unwrap_or(bytes.len() / 2);
            let wide: Vec<u16> = bytes[..end * 2]
                .chunks_exact(2)
                .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                .collect();
            String::from_utf16_lossy(&wide)
        }
    }
}

/// Format bytes as hex string
fn format_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

// ─── Windows API imports ──────────────────────────────────────────────────────

use windows::Win32::System::Diagnostics::Debug::{
    ReadProcessMemory, WriteProcessMemory,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_value_i32() {
        let bytes = parse_value_to_bytes("42", &ValueType::I32, true).unwrap();
        assert_eq!(bytes, vec![42, 0, 0, 0]);
    }

    #[test]
    fn test_parse_value_i32_negative() {
        let bytes = parse_value_to_bytes("-1", &ValueType::I32, true).unwrap();
        assert_eq!(bytes, vec![0xFF, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn test_parse_value_u32_hex() {
        let bytes = parse_value_to_bytes("0xFF", &ValueType::U32, true).unwrap();
        assert_eq!(bytes, vec![0xFF, 0, 0, 0]);
    }

    #[test]
    fn test_parse_value_f32() {
        let bytes = parse_value_to_bytes("3.14", &ValueType::F32, true).unwrap();
        assert_eq!(bytes.len(), 4);
        let val = f32::from_le_bytes(bytes.try_into().unwrap());
        assert!((val - 3.14).abs() < 0.001);
    }

    #[test]
    fn test_parse_value_f64() {
        let bytes = parse_value_to_bytes("3.14159", &ValueType::F64, true).unwrap();
        assert_eq!(bytes.len(), 8);
        let val = f64::from_le_bytes(bytes.try_into().unwrap());
        assert!((val - 3.14159).abs() < 0.0001);
    }

    #[test]
    fn test_parse_value_bytes() {
        let bytes = parse_value_to_bytes("A0 B1 C2", &ValueType::Bytes, true).unwrap();
        assert_eq!(bytes, vec![0xA0, 0xB1, 0xC2]);
    }

    #[test]
    fn test_parse_value_bytes_no_spaces() {
        let bytes = parse_value_to_bytes("DEADBEEF", &ValueType::Bytes, true).unwrap();
        assert_eq!(bytes, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn test_parse_value_string() {
        let bytes = parse_value_to_bytes("hello", &ValueType::String, true).unwrap();
        assert_eq!(bytes, vec![b'h', b'e', b'l', b'l', b'o', 0]);
    }

    #[test]
    fn test_parse_value_ptr_32() {
        let bytes = parse_value_to_bytes("0x12345678", &ValueType::Ptr, false).unwrap();
        assert_eq!(bytes, vec![0x78, 0x56, 0x34, 0x12]);
    }

    #[test]
    fn test_parse_value_ptr_64() {
        let bytes =
            parse_value_to_bytes("0xDEADBEEF01020304", &ValueType::Ptr, true).unwrap();
        assert_eq!(
            bytes,
            vec![0x04, 0x03, 0x02, 0x01, 0xEF, 0xBE, 0xAD, 0xDE]
        );
    }

    #[test]
    fn test_format_value_i32() {
        let val = format_value(&[42, 0, 0, 0], &ValueType::I32, true);
        assert_eq!(val, "42");
    }

    #[test]
    fn test_format_value_i32_negative() {
        let val = format_value(&[0xFF, 0xFF, 0xFF, 0xFF], &ValueType::I32, true);
        assert_eq!(val, "-1");
    }

    #[test]
    fn test_format_value_u32() {
        let val = format_value(&[0xFF, 0, 0, 0], &ValueType::U32, true);
        assert!(val.contains("255"));
    }

    #[test]
    fn test_format_value_f32() {
        let bytes = 3.14f32.to_le_bytes();
        let val = format_value(&bytes, &ValueType::F32, true);
        assert!(val.starts_with("3.14"));
    }

    #[test]
    fn test_format_value_string() {
        let val = format_value(b"hello\0world", &ValueType::String, true);
        assert_eq!(val, "hello");
    }

    #[test]
    fn test_format_value_bytes() {
        let val = format_value(&[0xDE, 0xAD, 0xBE, 0xEF], &ValueType::Bytes, true);
        assert_eq!(val, "DE AD BE EF");
    }

    #[test]
    fn test_format_hex() {
        assert_eq!(format_hex(&[0x0, 0xFF, 0xAB]), "00 FF AB");
        assert_eq!(format_hex(&[]), "");
    }
}
