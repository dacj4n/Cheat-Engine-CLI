//! Structured memory dump data.

use anyhow::Result;
use serde::Serialize;

use crate::engine::memory;
use crate::engine::Engine;

#[derive(Debug, Clone, Serialize)]
pub struct DumpResult {
    pub address: String,
    #[serde(skip)]
    pub start_address: u64,
    pub bytes: Vec<u8>,
}

/// Read up to `size` bytes starting at `address`.
///
/// A successful partial read is represented by a shorter `bytes` vector. An
/// empty read is an error in the platform memory layer, not a printable engine
/// result.
pub fn hex_dump(engine: &Engine, address: usize, size: usize) -> Result<DumpResult> {
    let bytes = memory::read_raw(engine, address, size)?;
    Ok(DumpResult {
        address: format!("0x{address:X}"),
        start_address: address as u64,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_dump_no_attach() {
        assert!(hex_dump(&Engine::new(), 0x401000, 64).is_err());
    }
}
