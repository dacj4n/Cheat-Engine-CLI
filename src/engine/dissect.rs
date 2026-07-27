//! Structure Dissect — define offsets + types from a base address.
//!
//! Equivalent to CE's "Dissect Data/Structures" feature.

use std::sync::Mutex;
use anyhow::{Context, Result};
use comfy_table::Table;
use crate::engine::memory::{read_raw, format_value};
use crate::engine::process;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StructField {
    pub name: String,
    pub offset: usize,
    pub vtype: String,
    pub description: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StructDef {
    pub name: String,
    pub base_address: usize,
    pub fields: Vec<StructField>,
}

/// Thread-safe via Mutex — no data races in REPL + watch concurrent usage
static STRUCT_DEF: Mutex<Option<StructDef>> = Mutex::new(None);

fn with_def<T>(f: impl FnOnce(&StructDef) -> T) -> Result<T> {
    let guard = STRUCT_DEF.lock().unwrap();
    guard.as_ref().map(|d| f(d)).context("No structure defined. Use 'dissect add <name> <base> <offset> <type>' first.")
}

fn with_def_mut<T>(f: impl FnOnce(&mut StructDef) -> T) -> Result<T> {
    let mut guard = STRUCT_DEF.lock().unwrap();
    guard.as_mut().map(|d| f(d)).context("No structure defined.")
}

fn set_def_maybe(f: impl FnOnce(&mut StructDef)) {
    let mut guard = STRUCT_DEF.lock().unwrap();
    if guard.is_none() {
        // Caller should have set it
    }
    if let Some(ref mut d) = *guard { f(d); }
}

pub fn add_field(name: &str, base: usize, offset: usize, vtype: &str) -> Result<()> {
    let mut guard = STRUCT_DEF.lock().unwrap();
    if guard.is_none() {
        *guard = Some(StructDef { name: format!("Struct_0x{:X}", base), base_address: base, fields: vec![] });
    }
    if let Some(ref mut s) = *guard {
        s.fields.push(StructField { name: name.to_string(), offset, vtype: vtype.to_string(), description: String::new() });
        println!("Added field '{}' at offset +0x{:X} [{}]", name, offset, vtype);
    }
    Ok(())
}

pub fn show_structure() -> Result<()> {
    let guard = STRUCT_DEF.lock().unwrap();
    let def = guard.as_ref().context("No structure defined.")?;
    display_struct(def)
}

pub fn watch_structure(interval_ms: u64, count: Option<usize>) -> Result<()> {
    let max = count.unwrap_or(usize::MAX);
    let mut first = true;
    for i in 0..max {
        if !first { std::thread::sleep(std::time::Duration::from_millis(interval_ms)); print!("\x1B[J"); }
        first = false;
        let guard = STRUCT_DEF.lock().unwrap();
        if let Some(ref def) = *guard {
            if let Err(e) = display_struct(def) { eprintln!("watch error: {e}"); }
        }
        if i == 0 { println!("(refresh every {}ms, Ctrl+C to stop)", interval_ms); }
    }
    Ok(())
}

pub fn clear_structure() {
    *STRUCT_DEF.lock().unwrap() = None;
    println!("Structure cleared.");
}

pub fn load_structure(path: &str) -> Result<()> {
    let data = std::fs::read_to_string(path)?;
    let def: StructDef = serde_json::from_str(&data)?;
    println!("Loaded structure '{}': {} fields", def.name, def.fields.len());
    *STRUCT_DEF.lock().unwrap() = Some(def);
    Ok(())
}

pub fn save_structure(path: &str) -> Result<()> {
    let guard = STRUCT_DEF.lock().unwrap();
    let def = guard.as_ref().context("No structure defined.")?;
    let json = serde_json::to_string_pretty(def)?;
    std::fs::write(path, &json)?;
    println!("Saved structure '{}' to {}", def.name, path);
    Ok(())
}

fn display_struct(def: &StructDef) -> Result<()> {
    let is_64bit = process::get_attached().map(|a| a.is_64bit).unwrap_or(true);
    println!("{} @ 0x{:X} ({} fields)", def.name, def.base_address, def.fields.len());
    let mut table = Table::new();
    table.set_header(vec!["Offset", "Name", "Type", "Value", "Hex"]);
    for field in &def.fields {
        let addr = def.base_address + field.offset;
        let vt = crate::engine::scan::types::ValueType::from_str(&field.vtype)
            .unwrap_or(crate::engine::scan::types::ValueType::I32);
        let vs = vt.size(is_64bit).max(1);
        let (val_str, hex_str) = match read_raw(addr, vs) {
            Ok(bytes) => {
                (format_value(&bytes, &vt, is_64bit),
                 bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" "))
            }
            Err(_) => ("???".to_string(), "???".to_string()),
        };
        table.add_row(vec![
            format!("+0x{:X}", field.offset), field.name.clone(), field.vtype.clone(), val_str, hex_str,
        ]);
    }
    println!("{}", table);
    Ok(())
}
