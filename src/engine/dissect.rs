//! Structure Dissect — define offsets + types from a base address.
//!
//! Equivalent to CE's "Dissect Data/Structures" feature.
//! Given a base address, you can define named fields with offsets and types,
//! then display them in a live-updating table.

use anyhow::{Context, Result};
use comfy_table::Table;

use crate::engine::memory::{read_raw, format_value};
use crate::engine::process;

/// A single field definition in a structure
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StructField {
    pub name: String,
    pub offset: usize,
    pub vtype: String,       // "i32", "f32", "ptr", etc.
    pub description: String,
}

/// A structure definition
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StructDef {
    pub name: String,
    pub base_address: usize,
    pub fields: Vec<StructField>,
}

/// Active structure definitions (single per session for simplicity)
static mut STRUCT_DEF: Option<StructDef> = None;

/// Add a field to the active structure, or create one at the base address
pub fn add_field(name: &str, base: usize, offset: usize, vtype: &str) -> Result<()> {
    unsafe {
        if STRUCT_DEF.is_none() {
            STRUCT_DEF = Some(StructDef {
                name: format!("Struct_0x{:X}", base),
                base_address: base,
                fields: vec![],
            });
        }
        if let Some(s) = &mut STRUCT_DEF {
            s.fields.push(StructField {
                name: name.to_string(),
                offset,
                vtype: vtype.to_string(),
                description: String::new(),
            });
            println!("Added field '{}' at offset +0x{:X} [{}]", name, offset, vtype);
        }
    }
    Ok(())
}

/// Show the current structure with live values
pub fn show_structure() -> Result<()> {
    let def = unsafe { STRUCT_DEF.as_ref() };
    let def = def.context("No structure defined. Use 'dissect add <name> <base> <offset> <type>' first.")?;
    display_struct(def)?;
    Ok(())
}

/// Watch the structure in a loop (every N ms)
pub fn watch_structure(interval_ms: u64, count: Option<usize>) -> Result<()> {
    let def = unsafe { STRUCT_DEF.as_ref() };
    let def = def.context("No structure defined.")?;

    let max = count.unwrap_or(usize::MAX);
    let mut first = true;
    for i in 0..max {
        if !first {
            std::thread::sleep(std::time::Duration::from_millis(interval_ms));
            // Clear previous output from bottom — safer than cursor math on resize
            print!("\x1B[J");
        }
        first = false;

        // Re-read structure definition each iteration (it may be swapped)
        let current = unsafe { STRUCT_DEF.as_ref() };
        let current = current.unwrap_or(def);

        if let Err(e) = display_struct(current) {
            eprintln!("watch error: {e}");
        }
        if i == 0 { println!("(refresh every {}ms, Ctrl+C to stop)", interval_ms); }
    }
    Ok(())
}

/// Clear the active structure
pub fn clear_structure() {
    unsafe { STRUCT_DEF = None; }
    println!("Structure cleared.");
}

/// Load a structure definition from JSON
pub fn load_structure(path: &str) -> Result<()> {
    let data = std::fs::read_to_string(path)?;
    let def: StructDef = serde_json::from_str(&data)?;
    println!("Loaded structure '{}': {} fields", def.name, def.fields.len());
    unsafe { STRUCT_DEF = Some(def); }
    Ok(())
}

/// Save the active structure to JSON
pub fn save_structure(path: &str) -> Result<()> {
    let def = unsafe { STRUCT_DEF.as_ref() };
    let def = def.context("No structure defined.")?;
    let json = serde_json::to_string_pretty(def)?;
    std::fs::write(path, &json)?;
    println!("Saved structure '{}' to {}", def.name, path);
    Ok(())
}

/// Display a structure in a table with live values
fn display_struct(def: &StructDef) -> Result<()> {
    let is_64bit = process::get_attached().map(|a| a.is_64bit).unwrap_or(true);

    println!("{} @ 0x{:X} ({} fields)", def.name, def.base_address, def.fields.len());

    let mut table = Table::new();
    table.set_header(vec!["Offset", "Name", "Type", "Value", "Hex"]);

    for field in &def.fields {
        let addr = def.base_address + field.offset;
        let vt = crate::engine::scan::types::ValueType::from_str(&field.vtype).unwrap_or(crate::engine::scan::types::ValueType::I32);
        let vs = vt.size(is_64bit).max(1);

        let (val_str, hex_str) = match read_raw(addr, vs) {
            Ok(bytes) => {
                let formatted = format_value(&bytes, &vt, is_64bit);
                let hex = bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
                (formatted, hex)
            }
            Err(_) => ("???".to_string(), "???".to_string()),
        };

        table.add_row(vec![
            format!("+0x{:X}", field.offset),
            field.name.clone(),
            field.vtype.clone(),
            val_str,
            hex_str,
        ]);
    }

    println!("{}", table);
    Ok(())
}
