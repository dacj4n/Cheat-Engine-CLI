//! CT Table file (.ct json) — save/load address lists with scripts.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::engine::address::AddressExpression;
use crate::engine::context::Engine;
use crate::engine::memory;
use crate::engine::scan::types::ValueType;

/// One entry in a CT table
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtEntry {
    /// Stable entry identifier. Legacy files with zero IDs are migrated on load.
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub parent_id: Option<u64>,
    #[serde(default)]
    pub group: bool,
    /// User description
    pub description: String,
    /// Memory address (hex string or decimal)
    pub address: String,
    /// Value type
    pub value_type: String,
    /// Element count for variable-width bytes and string values.
    #[serde(default = "default_entry_count")]
    pub count: usize,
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
    #[serde(default)]
    pub symbols: BTreeMap<String, String>,
    pub entries: Vec<CtEntry>,
    pub scripts: Vec<String>,
    #[serde(default)]
    pub metadata: CtMetadata,
    #[serde(default = "default_next_entry_id")]
    pub next_entry_id: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CtMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque_ct: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_supported_fingerprint: Option<String>,
}

impl Default for CtTable {
    fn default() -> Self {
        CtTable {
            version: 1,
            process_name: None,
            symbols: BTreeMap::new(),
            entries: vec![],
            scripts: vec![],
            metadata: CtMetadata::default(),
            next_entry_id: default_next_entry_id(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SymbolEntry {
    pub name: String,
    pub expression: String,
    pub resolved_address: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TableEntryMutation {
    pub id: u64,
    pub entry: CtEntry,
}

#[derive(Debug, Clone, Serialize)]
pub struct TableFileResult {
    pub path: String,
    pub entry_count: usize,
    pub symbol_count: usize,
}

/// Save a CT table to file
pub fn save_table(path: &str, table: &CtTable) -> Result<()> {
    let path = validate_table_path(path)?;
    validate_entry_ids(table)?;
    let content = serde_json::to_string_pretty(table)?;
    let temporary = temporary_path(path);
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .context("Failed to create temporary address table")?;
        file.write_all(content.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        crate::platform::windows::atomic_replace(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(())
}

/// Load a CT table from file
pub fn load_table(path: &str) -> Result<CtTable> {
    let path = validate_table_path(path)?;
    let content = fs::read_to_string(path).context("Failed to read CT file")?;
    let mut table: CtTable = serde_json::from_str(&content).context("Invalid CT file format")?;
    migrate_entry_ids(&mut table)?;
    validate_entry_ids(&table)?;
    Ok(table)
}

/// Get a snapshot of the active session's table.
pub fn get_table(engine: &Engine) -> Result<CtTable> {
    engine
        .active_session()?
        .context("No process attached. Use 'attach PID' first.")?
        .ct_table_snapshot()
}

/// Add an entry to the active session's table.
pub fn add(
    engine: &Engine,
    address_expression: &str,
    description: &str,
    vtype: &str,
) -> Result<TableEntryMutation> {
    let session = engine
        .active_session()?
        .context("No process attached. Use 'attach PID' first.")?;
    let target = session.target();
    let expression = address_expression
        .parse::<AddressExpression>()
        .context("Invalid address expression")?;
    let address =
        usize::try_from(expression.resolve(engine)?).context("Address exceeds host range")?;
    let value_type = ValueType::from_str(vtype)?;
    let value_size = value_type.size(target.info().is_64bit);
    if value_size == 0 {
        anyhow::bail!("CT entries require a fixed-width value type, got {value_type}");
    }
    let bytes = memory::read_raw_with_target(&target, address, value_size)?;
    if bytes.len() != value_size {
        anyhow::bail!(
            "Partial CT value read at 0x{address:X}: expected {value_size} bytes, got {}",
            bytes.len()
        );
    }
    let mut entry = make_entry(description, address_expression, vtype, &bytes);
    let (id, stored_entry) = session.update_ct_table(|table| {
        let id = allocate_entry_id(table)?;
        entry.id = id;
        let stored_entry = entry.clone();
        table.entries.push(entry);
        Ok((id, stored_entry))
    })?;
    Ok(TableEntryMutation {
        id,
        entry: stored_entry,
    })
}

/// Remove an entry from the active session's table.
pub fn remove(engine: &Engine, id: u64) -> Result<TableEntryMutation> {
    let session = engine
        .active_session()?
        .context("No process attached. Use 'attach PID' first.")?;
    let snapshot = session.ct_table_snapshot()?;
    let ids = subtree_ids(&snapshot, id)?;
    for entry_id in &ids {
        session.stop_table_freeze_if_present(*entry_id)?;
    }
    let removed = session.update_ct_table(|table| {
        let root = table
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .cloned()
            .with_context(|| format!("Address table entry ID {id} was not found"))?;
        table.entries.retain(|entry| !ids.contains(&entry.id));
        Ok(root)
    })?;
    Ok(TableEntryMutation { id, entry: removed })
}

pub fn freeze_config(
    engine: &Engine,
    id: u64,
    value: Option<&str>,
    interval_ms: u64,
    verify: bool,
    max_ticks: Option<u64>,
) -> Result<crate::engine::task::FreezeConfig> {
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let entry = session
        .ct_table_snapshot()?
        .entries
        .into_iter()
        .find(|entry| entry.id == id)
        .with_context(|| format!("Address table entry ID {id} was not found"))?;
    if entry.group {
        anyhow::bail!("Address table entry {id} is a group and cannot be frozen");
    }
    let value_type = ValueType::from_str(&entry.value_type)?;
    let value = match value {
        Some(value) => value.to_string(),
        None => {
            let stored = entry
                .value
                .context("Table entry has no stored value; pass VALUE or run table set first")?;
            let bytes = parse_stored_hex(&stored)?;
            crate::engine::value::ValueCodec::new(session.target().info().is_64bit)
                .decode(&bytes, value_type)?
        }
    };
    Ok(crate::engine::task::FreezeConfig {
        address: entry.address,
        value,
        value_type,
        interval_ms,
        verify,
        max_ticks,
    })
}

fn parse_stored_hex(value: &str) -> Result<Vec<u8>> {
    let compact: String = value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    if compact.is_empty() || !compact.len().is_multiple_of(2) {
        anyhow::bail!("Stored table value is not valid hexadecimal bytes");
    }
    compact
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hexadecimal pairs are UTF-8");
            u8::from_str_radix(pair, 16)
                .context("Stored table value is not valid hexadecimal bytes")
        })
        .collect()
}

/// Save the active session's table to a path.
pub fn save(engine: &Engine, path: &str) -> Result<TableFileResult> {
    let table = get_table(engine)?;
    save_table(path, &table)?;
    Ok(TableFileResult {
        path: path.to_string(),
        entry_count: table.entries.len(),
        symbol_count: table.symbols.len(),
    })
}

/// Load a table into the active session.
pub fn load(engine: &Engine, path: &str) -> Result<CtTable> {
    let table = load_table(path)?;
    let session = engine
        .active_session()?
        .context("No process attached. Use 'attach PID' first.")?;
    validate_table(&table, session.target().info().is_64bit)?;
    session.stop_all_table_freezes()?;
    session.replace_ct_table(table.clone())?;
    Ok(table)
}

fn validate_table(table: &CtTable, is_64bit: bool) -> Result<()> {
    if table.version != 1 {
        anyhow::bail!("Unsupported CT table version {}", table.version);
    }
    validate_entry_ids(table)?;
    for entry in &table.entries {
        if entry.group {
            continue;
        }
        parse_entry_address(&entry.address)
            .with_context(|| format!("CT entry '{}' has an invalid address", entry.description))?;
        let value_type = ValueType::from_str(&entry.value_type).with_context(|| {
            format!(
                "CT entry '{}' has invalid type '{}'",
                entry.description, entry.value_type
            )
        })?;
        crate::engine::value::ValueCodec::new(is_64bit)
            .read_size(value_type, entry.count)
            .with_context(|| format!("CT entry '{}' has an invalid count", entry.description))?;
    }
    for (name, expression) in &table.symbols {
        validate_symbol_name(name)
            .with_context(|| format!("Address table contains invalid symbol '{name}'"))?;
        expression
            .parse::<AddressExpression>()
            .with_context(|| format!("Symbol '{name}' has an invalid address expression"))?;
    }
    Ok(())
}

fn parse_entry_address(address: &str) -> Result<AddressExpression> {
    address.parse().context("Invalid address expression")
}

/// Get the active session's table, optionally replacing stored bytes with live decoded values.
pub fn list(engine: &Engine, live: bool) -> Result<CtTable> {
    let mut table = get_table(engine)?;
    if !live {
        return Ok(table);
    }
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let target = session.target();
    for entry in &mut table.entries {
        if entry.group {
            entry.value = None;
            continue;
        }
        let value_type = ValueType::from_str(&entry.value_type)?;
        let size = crate::engine::value::ValueCodec::new(target.info().is_64bit)
            .read_size(value_type, entry.count)?;
        let expression = parse_entry_address(&entry.address)?;
        let address = usize::try_from(expression.resolve_for_session(&session)?)
            .context("Address exceeds host range")?;
        let bytes = memory::read_raw_with_target(&target, address, size)?;
        if bytes.len() != size {
            anyhow::bail!(
                "Partial table value read at 0x{address:X}: expected {size} bytes, got {}",
                bytes.len()
            );
        }
        entry.value = Some(memory::format_value(
            &bytes,
            &value_type,
            target.info().is_64bit,
        ));
    }
    Ok(table)
}

/// Write a value through one table entry and update its stored byte representation.
pub fn set(engine: &Engine, id: u64, value: &str) -> Result<TableEntryMutation> {
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let entry = session
        .ct_table_snapshot()?
        .entries
        .into_iter()
        .find(|entry| entry.id == id)
        .with_context(|| format!("Address table entry ID {id} was not found"))?;
    if entry.group {
        anyhow::bail!("Address table entry {id} is a group and cannot be written");
    }
    let value_type = ValueType::from_str(&entry.value_type)?;
    let expression = parse_entry_address(&entry.address)?;
    let address = usize::try_from(expression.resolve_for_session(&session)?)
        .context("Address exceeds host range")?;
    let target = session.target();
    let bytes =
        crate::engine::value::ValueCodec::new(target.info().is_64bit).encode(value, value_type)?;
    memory::write_raw_with_target(&target, address, &bytes)?;
    let verified = memory::read_raw_with_target(&target, address, bytes.len())?;
    if verified != bytes {
        anyhow::bail!("Table write verification failed at 0x{address:X}");
    }
    let stored = crate::engine::value::format_hex(&bytes).replace(' ', "");
    let updated = session.update_ct_table(|table| {
        let entry = table
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .with_context(|| format!("Address table entry ID {id} was not found"))?;
        entry.value = Some(stored);
        Ok(entry.clone())
    })?;
    Ok(TableEntryMutation { id, entry: updated })
}

pub fn set_symbol(engine: &Engine, name: &str, expression: &str) -> Result<SymbolEntry> {
    validate_symbol_name(name)?;
    expression
        .parse::<AddressExpression>()
        .context("Invalid symbol address expression")?;
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let previous = session.ct_table_snapshot()?;
    let mut updated = previous.clone();
    updated
        .symbols
        .insert(name.to_string(), expression.to_string());
    session.replace_ct_table(updated)?;

    let resolution = name.parse::<AddressExpression>()?.resolve(engine);
    let address = match resolution {
        Ok(address) => address,
        Err(error) => {
            session.replace_ct_table(previous)?;
            return Err(error);
        }
    };
    Ok(SymbolEntry {
        name: name.to_string(),
        expression: expression.to_string(),
        resolved_address: format!("0x{address:X}"),
    })
}

pub fn list_symbols(engine: &Engine) -> Result<Vec<SymbolEntry>> {
    let table = get_table(engine)?;
    table
        .symbols
        .iter()
        .map(|(name, expression)| {
            let address = name.parse::<AddressExpression>()?.resolve(engine)?;
            Ok(SymbolEntry {
                name: name.clone(),
                expression: expression.clone(),
                resolved_address: format!("0x{address:X}"),
            })
        })
        .collect()
}

pub fn remove_symbol(engine: &Engine, name: &str) -> Result<SymbolEntry> {
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let address = name.parse::<AddressExpression>()?.resolve(engine)?;
    let expression = session.update_ct_table(|table| {
        table
            .symbols
            .remove(name)
            .with_context(|| format!("Unknown symbol '{name}'"))
    })?;
    Ok(SymbolEntry {
        name: name.to_string(),
        expression,
        resolved_address: format!("0x{address:X}"),
    })
}

fn validate_symbol_name(name: &str) -> Result<()> {
    let mut characters = name.chars();
    let Some(first) = characters.next() else {
        anyhow::bail!("Symbol name cannot be empty");
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        anyhow::bail!("Invalid symbol name '{name}'; use ASCII letters, digits, and underscores");
    }
    Ok(())
}

fn make_entry(description: &str, address: &str, vtype: &str, value: &[u8]) -> CtEntry {
    let value = value
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join("");

    CtEntry {
        id: 0,
        parent_id: None,
        group: false,
        description: description.to_string(),
        address: address.to_string(),
        value_type: vtype.to_string(),
        count: 1,
        value: Some(value),
        frozen: false,
        freeze_interval: 100,
    }
}

/// Remove entry by index
pub fn remove_entry(table: &mut CtTable, id: u64) -> Result<CtEntry> {
    let index = table
        .entries
        .iter()
        .position(|entry| entry.id == id)
        .with_context(|| format!("Address table entry ID {id} was not found"))?;
    Ok(table.entries.remove(index))
}

fn default_next_entry_id() -> u64 {
    1
}

fn default_entry_count() -> usize {
    1
}

fn allocate_entry_id(table: &mut CtTable) -> Result<u64> {
    let mut id = table.next_entry_id.max(1);
    while table.entries.iter().any(|entry| entry.id == id) {
        id = id
            .checked_add(1)
            .context("Address table entry ID space exhausted")?;
    }
    table.next_entry_id = id
        .checked_add(1)
        .context("Address table entry ID space exhausted")?;
    Ok(id)
}

fn migrate_entry_ids(table: &mut CtTable) -> Result<()> {
    let mut next = table
        .entries
        .iter()
        .map(|entry| entry.id)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .context("Address table entry ID space exhausted")?
        .max(1);
    let mut seen = std::collections::BTreeSet::new();
    for entry in &mut table.entries {
        if entry.id == 0 {
            entry.id = next;
            next = next
                .checked_add(1)
                .context("Address table entry ID space exhausted")?;
        }
        if !seen.insert(entry.id) {
            anyhow::bail!("Duplicate address table entry ID {}", entry.id);
        }
    }
    table.next_entry_id = table.next_entry_id.max(next).max(1);
    Ok(())
}

fn validate_entry_ids(table: &CtTable) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for entry in &table.entries {
        if entry.id == 0 {
            anyhow::bail!("Address table contains an unassigned entry ID");
        }
        if !seen.insert(entry.id) {
            anyhow::bail!("Duplicate address table entry ID {}", entry.id);
        }
    }
    for entry in &table.entries {
        if let Some(parent_id) = entry.parent_id {
            if parent_id == entry.id {
                anyhow::bail!("Address table entry {} cannot be its own parent", entry.id);
            }
            if !seen.contains(&parent_id) {
                anyhow::bail!(
                    "Address table entry {} references missing parent {}",
                    entry.id,
                    parent_id
                );
            }
            let mut current = Some(parent_id);
            let mut visited = std::collections::BTreeSet::new();
            while let Some(id) = current {
                if !visited.insert(id) {
                    anyhow::bail!("Address table parent cycle detected at entry {id}");
                }
                current = table
                    .entries
                    .iter()
                    .find(|candidate| candidate.id == id)
                    .and_then(|candidate| candidate.parent_id);
            }
        }
    }
    Ok(())
}

fn subtree_ids(table: &CtTable, root_id: u64) -> Result<std::collections::BTreeSet<u64>> {
    if !table.entries.iter().any(|entry| entry.id == root_id) {
        anyhow::bail!("Address table entry ID {root_id} was not found");
    }
    let mut ids = std::collections::BTreeSet::from([root_id]);
    loop {
        let before = ids.len();
        for entry in &table.entries {
            if entry.parent_id.is_some_and(|parent| ids.contains(&parent)) {
                ids.insert(entry.id);
            }
        }
        if ids.len() == before {
            return Ok(ids);
        }
    }
}

fn validate_table_path(path: &str) -> Result<&Path> {
    let path = Path::new(path);
    if !path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".cecli.json"))
    {
        anyhow::bail!("Address table path must end with .cecli.json");
    }
    Ok(path)
}

fn temporary_path(path: &Path) -> PathBuf {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);
    let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{}.{}.tmp", std::process::id(), sequence));
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_MODE, OPEN_EXISTING,
    };

    #[test]
    fn test_save_load_roundtrip() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("roundtrip.cecli.json");
        let mut symbols = BTreeMap::new();
        symbols.insert(
            "health_address".into(),
            "\"game-client.exe\"+0x123ABC".into(),
        );
        let table = CtTable {
            version: 1,
            process_name: Some("test.exe".into()),
            symbols,
            entries: vec![CtEntry {
                id: 1,
                parent_id: None,
                group: false,
                description: "Health".into(),
                address: "[health_address+0x18]".into(),
                value_type: "i32".into(),
                count: 1,
                value: Some("64000000".into()),
                frozen: false,
                freeze_interval: 100,
            }],
            scripts: vec![],
            metadata: CtMetadata::default(),
            next_entry_id: 2,
        };
        save_table(path.to_str().unwrap(), &table).unwrap();
        let loaded = load_table(path.to_str().unwrap()).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].description, "Health");
        assert_eq!(loaded.entries[0].address, "[health_address+0x18]");
        assert_eq!(
            loaded.symbols.get("health_address").map(String::as_str),
            Some("\"game-client.exe\"+0x123ABC")
        );
    }

    #[test]
    fn locked_destination_preserves_previous_table_and_cleans_temporary_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("locked.cecli.json");
        let original = CtTable {
            metadata: CtMetadata {
                title: Some("original".into()),
                ..CtMetadata::default()
            },
            ..CtTable::default()
        };
        save_table(path.to_str().unwrap(), &original).unwrap();
        let before = fs::read(&path).unwrap();

        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let handle = unsafe {
            // SAFETY: path is NUL-terminated and the returned handle is closed below.
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .unwrap();

        let modified = CtTable {
            metadata: CtMetadata {
                title: Some("modified".into()),
                ..CtMetadata::default()
            },
            ..CtTable::default()
        };
        assert!(save_table(path.to_str().unwrap(), &modified).is_err());
        unsafe {
            // SAFETY: handle is uniquely owned by this test and closed exactly once.
            CloseHandle(handle).unwrap();
        }

        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(
            load_table(path.to_str().unwrap())
                .unwrap()
                .metadata
                .title
                .as_deref(),
            Some("original")
        );
        let temporary_count = fs::read_dir(directory.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp"))
            .count();
        assert_eq!(temporary_count, 0);
    }

    #[test]
    fn test_add_remove_entry() {
        let mut table = CtTable::default();
        table.entries.push(CtEntry {
            id: 1,
            parent_id: None,
            group: false,
            description: "Gold".into(),
            address: "0x1000".into(),
            value_type: "i32".into(),
            count: 1,
            value: None,
            frozen: false,
            freeze_interval: 100,
        });
        assert_eq!(table.entries.len(), 1);
        assert!(remove_entry(&mut table, 1).is_ok());
        assert!(table.entries.is_empty());
    }

    #[test]
    fn test_make_entry_preserves_exact_value_width() {
        let entry = make_entry("Counter", "0x1000", "i64", &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(entry.value.as_deref(), Some("0102030405060708"));
    }

    #[test]
    fn test_validate_table_rejects_unknown_version_and_variable_width_entries() {
        let mut table = CtTable {
            version: 2,
            ..CtTable::default()
        };
        assert!(validate_table(&table, true).is_err());

        table.version = 1;
        table.entries.push(CtEntry {
            id: 1,
            parent_id: None,
            group: false,
            description: "Name".into(),
            address: "0x1000".into(),
            value_type: "string".into(),
            count: 0,
            value: None,
            frozen: false,
            freeze_interval: 100,
        });
        assert!(validate_table(&table, true).is_err());
    }

    #[test]
    fn test_validate_table_rejects_invalid_symbols() {
        let mut table = CtTable::default();
        table.symbols.insert("invalid-name".into(), "0x1000".into());
        assert!(validate_table(&table, true).is_err());

        table.symbols.clear();
        table.symbols.insert("valid_name".into(), "[0x1000".into());
        assert!(validate_table(&table, true).is_err());
    }

    #[test]
    fn legacy_ids_are_migrated_and_extension_is_enforced() {
        let directory = tempfile::tempdir().unwrap();
        let invalid = directory.path().join("table.json");
        assert!(save_table(invalid.to_str().unwrap(), &CtTable::default()).is_err());

        let path = directory.path().join("legacy.cecli.json");
        std::fs::write(
            &path,
            r#"{
                "version": 1,
                "process_name": null,
                "symbols": {},
                "entries": [
                    {"description":"A","address":"0x1000","value_type":"i32","value":null,"frozen":false,"freeze_interval":100},
                    {"description":"B","address":"0x1004","value_type":"i32","value":null,"frozen":false,"freeze_interval":100}
                ],
                "scripts": []
            }"#,
        )
        .unwrap();
        let migrated = load_table(path.to_str().unwrap()).unwrap();
        assert_eq!(migrated.entries[0].id, 1);
        assert_eq!(migrated.entries[1].id, 2);
        assert_eq!(migrated.next_entry_id, 3);
    }
}
