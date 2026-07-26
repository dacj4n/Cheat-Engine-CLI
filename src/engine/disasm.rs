//! x86/x64 disassembler using iced-x86 (feature: `iced`).
//!
//! Build: `cargo build --features iced`

use anyhow::{Context, Result};

use crate::engine::process;

/// Disassemble `count` instructions starting at `address` in attached process
pub fn disassemble(address: usize, count: usize) -> Result<()> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let is_64bit = process::get_attached()
        .map(|a| a.is_64bit)
        .unwrap_or(true);

    // Read a reasonable chunk of memory
    let read_size = count * 16; // max 16 bytes per instruction
    let mut buffer = vec![0u8; read_size];
    let mut bytes_read: usize = 0;

    unsafe {
        use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        ReadProcessMemory(
            h,
            address as *const _,
            buffer.as_mut_ptr() as *mut _,
            buffer.len(),
            Some(&mut bytes_read),
        )
        .context(format!("ReadProcessMemory failed at 0x{:X}", address))?;
    }

    if bytes_read == 0 {
        println!("No bytes read at 0x{:X}", address);
        return Ok(());
    }
    buffer.truncate(bytes_read);

    // Use iced-x86 to decode
    use iced_x86::Formatter;
    let bitness = if is_64bit { 64 } else { 32 };
    let mut decoder = iced_x86::Decoder::with_ip(bitness, &buffer, address as u64, iced_x86::DecoderOptions::NONE);
    let mut formatter = iced_x86::IntelFormatter::new();

    let mut table = comfy_table::Table::new();
    table.set_header(vec!["Address", "Bytes", "Instruction"]);

    let mut displayed = 0usize;
    while displayed < count && decoder.can_decode() {
        let inst = decoder.decode();

        let mut output = String::new();
        formatter.format(&inst, &mut output);

        let hex_bytes: Vec<String> = buffer[inst.ip() as usize - address..inst.ip() as usize - address + inst.len()]
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect();

        table.add_row(vec![
            format!("0x{:X}", inst.ip()),
            hex_bytes.join(" "),
            output,
        ]);

        displayed += 1;
        if inst.is_invalid() {
            break;
        }
    }

    println!("{}", table);
    println!("Disassembled {} instructions at 0x{:X}", displayed, address);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_disasm_needs_attach() {
        // Without an attached process, disassembler must error gracefully
        let result = disassemble(0x401000, 10);
        assert!(result.is_err(), "Should fail without process attach");
    }
}
