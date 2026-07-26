//! CT Table file (.ct json) — save/load address lists with scripts.

use std::fs;
use anyhow::{Context, Result};
use comfy_table::Table;
use serde::{Deserialize, Serialize};

use crate::engine::memory;

/// One entry in a CT table
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtEntry {
    /// User description
    pub description: String,
    /// Memory address (hex string or decimal)
    pub address: String,
    /// Value type
    pub value_type: String,
    /// Current value (serialized as hex)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Is frozen
    #[serde(default)]
    pub frozen: bool,
    /// Freeze interval ms
    #[serde(default)]
    pub freeze_interval: u64,
}

/// Full CT table
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtTable {
    pub version: u32,
    pub process_name: Option<String>,
    pub entries: Vec<CtEntry>,
    pub scripts: Vec<String>,
}

/// Global CT table (in-memory)
static CT_TABLE: std::sync::LazyLock<std::sync::Mutex<CtTable>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(CtTable::default()));

impl Default for CtTable {
    fn default() -> Self {
        CtTable { version: 1, process_name: None, entries: vec![], scripts: vec![] }
    }
}

/// Save a CT table to file
pub fn save_table(path: &str, table: &CtTable) -> Result<()> {
    let content = serde_json::to_string_pretty(table)?;
    fs::write(path, &content).context("Failed to write CT file")?;
    println!("CT table saved: {} ({} entries)", path, table.entries.len());
    Ok(())
}

/// Load a CT table from file
pub fn load_table(path: &str) -> Result<CtTable> {
    let content = fs::read_to_string(path).context("Failed to read CT file")?;
    let table: CtTable = serde_json::from_str(&content).context("Invalid CT file format")?;
    Ok(table)
}

/// Display CT table contents
pub fn display_table(table: &CtTable) {
    if let Some(ref name) = table.process_name {
        println!("Process: {}", name);
    }
    if table.entries.is_empty() {
        println!("No entries.");
        return;
    }

    let mut t = Table::new();
    t.set_header(vec!["#", "Description", "Address", "Type", "Value", "Frozen"]);
    for (i, e) in table.entries.iter().enumerate() {
        let val_display = e.value.as_deref().unwrap_or("—");
        let frozen_display = if e.frozen { "❄ YES" } else { "—" };
        t.add_row(vec![
            (i + 1).to_string(), e.description.clone(), e.address.clone(),
            e.value_type.clone(), val_display.to_string(), frozen_display.to_string(),
        ]);
    }
    println!("{}", t);

    if !table.scripts.is_empty() {
        println!("Scripts: {}", table.scripts.len());
    }
}

/// Get a clone of the global table
pub fn get_table() -> CtTable {
    CT_TABLE.lock().map(|g| g.clone()).unwrap_or_default()
}

/// Add to global table
pub fn add(address: usize, description: &str, vtype: &str) -> Result<()> {
    let mut table = CT_TABLE.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
    add_entry_inner(&mut table, description, address, vtype);
    Ok(())
}

/// Remove from global table
pub fn remove(index: usize) -> Result<()> {
    let mut table = CT_TABLE.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
    remove_entry(&mut table, index)
}

/// Freeze entry in global table
pub fn freeze(index: usize) -> Result<()> {
    let mut table = CT_TABLE.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
    freeze_entry(&mut table, index)
}

/// Save global table to path
pub fn save(path: &str) -> Result<()> {
    let table = CT_TABLE.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?.clone();
    save_table(path, &table)
}

/// Load into global table from path
pub fn load(path: &str) -> Result<()> {
    let table = load_table(path)?;
    let mut global = CT_TABLE.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
    *global = table.clone();
    println!("CT table loaded: {} entries", table.entries.len());
    display_table(&table);
    Ok(())
}

/// Display global table
pub fn list() -> Result<()> {
    let table = CT_TABLE.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?.clone();
    display_table(&table);
    Ok(())
}

/// Internal add
fn add_entry_inner(table: &mut CtTable, description: &str, address: usize, vtype: &str) {
    let val = memory::read_raw(address, 4).unwrap_or_default();
    let val_str = val.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join("");

    let entry = CtEntry {
        description: description.to_string(),
        address: format!("0x{:X}", address),
        value_type: vtype.to_string(),
        value: Some(val_str),
        frozen: false,
        freeze_interval: 100,
    };

    println!("Added entry #{}: {} = 0x{:X} ({})", table.entries.len(), description, address, vtype);
    table.entries.push(entry);
}

/// Remove entry by index
pub fn remove_entry(table: &mut CtTable, index: usize) -> Result<()> {
    if index >= table.entries.len() {
        anyhow::bail!("Index {} out of range ({} entries)", index, table.entries.len());
    }
    let removed = table.entries.remove(index);
    println!("Removed entry #{}: {}", index, removed.description);
    Ok(())
}

/// Freeze an entry by index
pub fn freeze_entry(table: &mut CtTable, index: usize) -> Result<()> {
    if index >= table.entries.len() {
        anyhow::bail!("Index {} out of range", index);
    }
    table.entries[index].frozen = true;
    println!("Entry #{} ({}) marked as frozen", index, table.entries[index].description);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_save_load_roundtrip() {
        let tmp = "test_ct.json";
        let table = CtTable {
            version: 1,
            process_name: Some("test.exe".into()),
            entries: vec![CtEntry {
                description: "Health".into(), address: "0x123ABC".into(),
                value_type: "i32".into(), value: Some("64000000".into()),
                frozen: false, freeze_interval: 100,
            }],
            scripts: vec![],
        };
        save_table(tmp, &table).unwrap();
        let loaded = load_table(tmp).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].description, "Health");
        let _ = fs::remove_file(tmp);
    }

    #[test]
    fn test_add_remove_entry() {
        let mut table = CtTable::default();
        table.entries.push(CtEntry {
            description: "Gold".into(), address: "0x1000".into(),
            value_type: "i32".into(), value: None, frozen: false, freeze_interval: 100,
        });
        assert_eq!(table.entries.len(), 1);
        assert!(remove_entry(&mut table, 0).is_ok());
        assert!(table.entries.is_empty());
    }
}
