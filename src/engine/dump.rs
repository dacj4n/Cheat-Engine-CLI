//! Structured Memory Viewer — hex dump + ASCII + optional disassembly.

use anyhow::{Context, Result};
use comfy_table::Table;

use crate::engine::process;

/// Display a hex dump of memory starting at `address` for `size` bytes.
/// With iced feature, also shows disassembly side-by-side.
pub fn hex_dump(address: usize, size: usize) -> Result<()> {
    let h = process::get_handle()
        .context("No process attached")?;

    let is_64bit = process::get_attached().map(|a| a.is_64bit).unwrap_or(true);

    let mut buffer = vec![0u8; size];
    let mut bytes_read: usize = 0;
    unsafe {
        use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        ReadProcessMemory(h, address as *const _, buffer.as_mut_ptr() as *mut _, buffer.len(), Some(&mut bytes_read))
            .context(format!("ReadProcessMemory failed at 0x{:X}", address))?;
    }
    if bytes_read == 0 { println!("No bytes read at 0x{:X}", address); return Ok(()); }
    buffer.truncate(bytes_read);

    let mut table = Table::new();

    #[cfg(feature = "iced")]
    {
        table.set_header(vec!["Address", "Hex", "ASCII", "Disassembly"]);
    }
    #[cfg(not(feature = "iced"))]
    {
        table.set_header(vec!["Address", "Hex", "ASCII"]);
    }

    let rows_per_line = 16;
    let total_rows = (buffer.len() + rows_per_line - 1) / rows_per_line;

    // Pre-decode instructions for disassembly column
    #[cfg(feature = "iced")]
    let disasm_lines = predecode_disasm(&buffer, address, is_64bit);

    for row in 0..total_rows {
        let offset = row * rows_per_line;
        let line_end = (offset + rows_per_line).min(buffer.len());
        let line_bytes = &buffer[offset..line_end];

        let hex: String = line_bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
        let ascii: String = line_bytes.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }).collect();

        let addr_str = format!("0x{:X}", address + offset);

        #[cfg(feature = "iced")]
        {
            let disasm = disasm_lines.get(row).cloned().unwrap_or_default();
            table.add_row(vec![addr_str, hex, ascii, disasm]);
        }
        #[cfg(not(feature = "iced"))]
        {
            table.add_row(vec![addr_str, hex, ascii]);
        }
    }

    println!("{}", table);
    println!("Dumped {} bytes at 0x{:X}", bytes_read, address);
    Ok(())
}

#[cfg(feature = "iced")]
fn predecode_disasm(buf: &[u8], base: usize, is_64bit: bool) -> Vec<String> {
    use iced_x86::Formatter;
    let bitness = if is_64bit { 64 } else { 32 };
    let mut decoder = iced_x86::Decoder::with_ip(bitness, buf, base as u64, iced_x86::DecoderOptions::NONE);
    let mut formatter = iced_x86::IntelFormatter::new();
    let mut lines: Vec<(usize, String)> = Vec::new();
    let mut inst_count = 0usize;

    while decoder.can_decode() && inst_count < 200 {
        let inst = decoder.decode();
        let mut output = String::new();
        formatter.format(&inst, &mut output);
        let row = (inst.ip() as usize - base) / 16;
        let label = format!("0x{:X}: {}", inst.ip(), output);
        lines.push((row, label));
        inst_count += 1;
        if inst.is_invalid() { break; }
    }

    // Map instructions to rows
    let total_rows = (buf.len() + 15) / 16;
    let mut result = vec![String::new(); total_rows];
    for (row, text) in lines {
        if row < total_rows && result[row].is_empty() {
            result[row] = text;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_dump_no_attach() {
        assert!(hex_dump(0x401000, 64).is_err());
    }
}
