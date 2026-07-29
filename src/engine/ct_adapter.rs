//! Safe Cheat Engine `.CT` XML import/export adapter.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use windows::core::BSTR;
use windows::Win32::Data::Xml::MsXml::{
    DOMDocument60, IXMLDOMDocument3, IXMLDOMNode, NODE_ELEMENT,
};
use windows::Win32::Foundation::VARIANT_FALSE;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};

use crate::engine::context::Engine;
use crate::engine::ctfile::{CtEntry, CtMetadata, CtTable};

const MAX_CT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct CtUnsupported {
    pub description: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CtImportReport {
    pub path: String,
    pub total_entries: usize,
    pub imported_entries: usize,
    pub unsupported_entries: Vec<CtUnsupported>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CtExportReport {
    pub path: String,
    pub exported_entries: usize,
    pub lossless: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct XmlNode {
    name: String,
    text: String,
    children: Vec<XmlNode>,
}

pub fn import(engine: &Engine, path: &str, strict: bool) -> Result<CtImportReport> {
    let path = validate_ct_path(path)?;
    let metadata = fs::metadata(path).context("Failed to inspect CT file")?;
    if metadata.len() > MAX_CT_BYTES {
        bail!("CT file exceeds the 64 MiB safety limit");
    }
    let xml = fs::read_to_string(path).context("Failed to read CT file as UTF-8")?;
    let root = parse_xml(&xml)?;
    if root.name != "CheatTable" {
        bail!("CT root element must be CheatTable");
    }

    let mut table = CtTable {
        metadata: CtMetadata {
            title: child_text(&root, "TableName"),
            description: child_text(&root, "Comments"),
            opaque_ct: Some(xml),
            imported_supported_fingerprint: None,
        },
        ..CtTable::default()
    };
    let mut unsupported = Vec::new();
    let mut warnings = Vec::new();
    let mut total_entries = 0usize;
    if let Some(entries) = child(&root, "CheatEntries") {
        for entry in children(entries, "CheatEntry") {
            import_entry(
                entry,
                None,
                &mut table,
                &mut total_entries,
                &mut unsupported,
                &mut warnings,
            )?;
        }
    }
    import_symbols(&root, &mut table.symbols, &mut warnings);
    if strict && !unsupported.is_empty() {
        bail!(
            "Strict CT import rejected {} unsupported entries",
            unsupported.len()
        );
    }
    table.next_entry_id = table
        .entries
        .iter()
        .map(|entry| entry.id)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .context("Address table entry ID space exhausted")?;
    table.metadata.imported_supported_fingerprint = Some(fingerprint(&table)?);

    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    session.stop_all_table_freezes()?;
    session.replace_ct_table(table.clone())?;
    Ok(CtImportReport {
        path: path.to_string_lossy().into_owned(),
        total_entries,
        imported_entries: table.entries.len(),
        unsupported_entries: unsupported,
        warnings,
    })
}

pub fn export(engine: &Engine, path: &str, allow_lossy: bool) -> Result<CtExportReport> {
    let path = validate_ct_path(path)?;
    let table = crate::engine::ctfile::get_table(engine)?;
    let current_fingerprint = fingerprint(&table)?;
    let unchanged_import = table
        .metadata
        .imported_supported_fingerprint
        .as_deref()
        .is_some_and(|fingerprint| fingerprint == current_fingerprint);
    let (xml, lossless, warnings) = if unchanged_import {
        if let Some(xml) = &table.metadata.opaque_ct {
            (xml.clone(), true, Vec::new())
        } else {
            (render_supported_ct(&table), true, Vec::new())
        }
    } else if table.metadata.opaque_ct.is_some() {
        if !allow_lossy {
            bail!("Imported CT opaque content would be lost; retry with --allow-lossy");
        }
        (
            render_supported_ct(&table),
            false,
            vec!["Unsupported or opaque CT content was omitted from the modified export".into()],
        )
    } else {
        (render_supported_ct(&table), true, Vec::new())
    };
    atomic_write(path, xml.as_bytes())?;
    Ok(CtExportReport {
        path: path.to_string_lossy().into_owned(),
        exported_entries: table.entries.len(),
        lossless,
        warnings,
    })
}

fn import_entry(
    node: &XmlNode,
    parent_id: Option<u64>,
    table: &mut CtTable,
    total_entries: &mut usize,
    unsupported: &mut Vec<CtUnsupported>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    *total_entries = total_entries.saturating_add(1);
    let description = child_text(node, "Description")
        .unwrap_or_else(|| "Address".into())
        .trim_matches('"')
        .to_string();
    let variable_type = child_text(node, "VariableType").unwrap_or_default();
    let address = child_text(node, "Address").unwrap_or_default();
    let group_header = child_text(node, "GroupHeader").as_deref() == Some("1");
    let scripted = child(node, "AssemblerScript").is_some()
        || child(node, "LuaScript").is_some()
        || matches!(
            variable_type.trim(),
            "Auto Assembler" | "Lua Script" | "LuaScript"
        );
    let mapped = map_variable_type(&variable_type, node);
    let mut imported_parent = parent_id;
    if group_header {
        let id = table.next_entry_id.max(1);
        table.next_entry_id = id
            .checked_add(1)
            .context("Address table entry ID space exhausted")?;
        table.entries.push(CtEntry {
            id,
            parent_id,
            group: true,
            description: description.clone(),
            address: String::new(),
            value_type: String::new(),
            count: 0,
            value: None,
            frozen: false,
            freeze_interval: 0,
        });
        imported_parent = Some(id);
    } else if scripted {
        unsupported.push(CtUnsupported {
            description: description.clone(),
            reason: "Executable Lua or Auto Assembler content is not imported".into(),
        });
    } else if !address.is_empty() {
        match mapped {
            Ok((value_type, count)) => {
                let id = table.next_entry_id.max(1);
                table.next_entry_id = id
                    .checked_add(1)
                    .context("Address table entry ID space exhausted")?;
                let expression = apply_offsets(&address, node)?;
                expression.parse::<crate::engine::address::AddressExpression>()?;
                table.entries.push(CtEntry {
                    id,
                    parent_id,
                    group: false,
                    description: description.clone(),
                    address: expression,
                    value_type,
                    count,
                    value: None,
                    frozen: child_text(node, "Active").as_deref() == Some("1"),
                    freeze_interval: 100,
                });
                imported_parent = Some(id);
            }
            Err(reason) => unsupported.push(CtUnsupported {
                description: description.clone(),
                reason,
            }),
        }
    } else {
        unsupported.push(CtUnsupported {
            description: description.clone(),
            reason: "Entry has no address".into(),
        });
    }
    if scripted {
        warnings.push(format!(
            "Entry '{description}' contains executable script content; it was preserved but never executed"
        ));
    }
    if let Some(nested) = child(node, "CheatEntries") {
        for entry in children(nested, "CheatEntry") {
            import_entry(
                entry,
                imported_parent,
                table,
                total_entries,
                unsupported,
                warnings,
            )?;
        }
    }
    Ok(())
}

fn map_variable_type(
    variable_type: &str,
    node: &XmlNode,
) -> std::result::Result<(String, usize), String> {
    let mapped = match variable_type.trim() {
        "Byte" => ("u8", 1),
        "2 Bytes" => ("i16", 1),
        "4 Bytes" => ("i32", 1),
        "8 Bytes" => ("i64", 1),
        "Float" => ("f32", 1),
        "Double" => ("f64", 1),
        "Pointer" => ("ptr", 1),
        "String" => (
            if child_text(node, "Unicode").as_deref() == Some("1") {
                "unicode"
            } else {
                "string"
            },
            parse_count(node),
        ),
        "Array of byte" | "Binary" => ("bytes", parse_count(node)),
        "Auto Assembler" => {
            return Err("Auto Assembler entries are not executable or importable".into())
        }
        "Lua Script" | "LuaScript" => {
            return Err("Lua entries are not executable or importable".into())
        }
        "" => return Err("Entry has no VariableType".into()),
        other => return Err(format!("Unsupported Cheat Engine VariableType '{other}'")),
    };
    Ok((mapped.0.into(), mapped.1.max(1)))
}

fn parse_count(node: &XmlNode) -> usize {
    child_text(node, "Length")
        .or_else(|| child_text(node, "ByteLength"))
        .and_then(|value| value.parse().ok())
        .unwrap_or(1)
}

fn apply_offsets(address: &str, node: &XmlNode) -> Result<String> {
    let Some(offsets) = child(node, "Offsets") else {
        return Ok(address.trim().to_string());
    };
    let values = children(offsets, "Offset")
        .into_iter()
        .map(|offset| offset.text.trim().trim_start_matches("0x").to_string())
        .filter(|offset| !offset.is_empty())
        .collect::<Vec<_>>();
    let mut expression = normalize_ce_address(address)?;
    for offset in values.iter().rev() {
        let value = u64::from_str_radix(offset, 16)
            .with_context(|| format!("Invalid CT pointer offset '{offset}'"))?;
        let signed = if offset.len() == 16 && value > i64::MAX as u64 {
            format!("-0x{:X}", (!value).wrapping_add(1))
        } else if offset.len() == 8 && value > i32::MAX as u64 {
            format!("-0x{:X}", ((!value as u32).wrapping_add(1)))
        } else {
            format!("+0x{value:X}")
        };
        expression = format!("[{expression}]{signed}");
    }
    Ok(expression)
}

fn normalize_ce_address(address: &str) -> Result<String> {
    let source = address.trim();
    if source.is_empty() {
        bail!("CT address is empty");
    }
    let mut output = String::with_capacity(source.len() + 2);
    let characters: Vec<char> = source.chars().collect();
    let mut index = 0usize;
    while index < characters.len() {
        let character = characters[index];
        let follows_numeric_delimiter =
            index > 0 && matches!(characters[index.saturating_sub(1)], '+' | '-' | '[' | '(');
        let numeric_start = character.is_ascii_digit()
            || (follows_numeric_delimiter && matches!(character, 'a'..='f' | 'A'..='F'));
        if (index == 0 || follows_numeric_delimiter) && numeric_start {
            let start = index;
            if character == '0'
                && characters
                    .get(index + 1)
                    .is_some_and(|next| matches!(next, 'x' | 'X'))
            {
                index += 2;
                while index < characters.len() && characters[index].is_ascii_hexdigit() {
                    index += 1;
                }
                output.extend(characters[start..index].iter());
                continue;
            }
            while index < characters.len() && characters[index].is_ascii_hexdigit() {
                index += 1;
            }
            let token: String = characters[start..index].iter().collect();
            output.push_str("0x");
            output.push_str(&token);
            continue;
        }
        output.push(character);
        index += 1;
    }
    output
        .parse::<crate::engine::address::AddressExpression>()
        .context("Invalid CT address expression")?;
    Ok(output)
}

fn import_symbols(
    root: &XmlNode,
    symbols: &mut BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) {
    let Some(container) = child(root, "UserdefinedSymbols") else {
        return;
    };
    for entry in children(container, "SymbolEntry") {
        let Some(name) = child_text(entry, "Name") else {
            warnings.push("Skipped a user-defined symbol without Name".into());
            continue;
        };
        let Some(address) = child_text(entry, "Address") else {
            warnings.push(format!("Skipped symbol '{name}' without Address"));
            continue;
        };
        if !valid_symbol_name(&name) {
            warnings.push(format!("Skipped invalid symbol name '{name}'"));
            continue;
        }
        match normalize_ce_address(&address) {
            Ok(address) => {
                symbols.insert(name, address);
            }
            Err(error) => warnings.push(format!("Skipped symbol '{name}': {error:#}")),
        }
    }
}

fn valid_symbol_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn parse_xml(xml: &str) -> Result<XmlNode> {
    let lower = xml.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        bail!("CT XML containing DOCTYPE or ENTITY declarations is not allowed");
    }
    let _com = ComApartment::initialize()?;
    // SAFETY: COM is initialized for this thread; MSXML 6 is instantiated in-process and all
    // returned interfaces remain scoped to the initialized apartment.
    unsafe {
        let document: IXMLDOMDocument3 =
            CoCreateInstance(&DOMDocument60, None, CLSCTX_INPROC_SERVER)?;
        document.Setasync(VARIANT_FALSE)?;
        document.SetvalidateOnParse(VARIANT_FALSE)?;
        document.SetresolveExternals(VARIANT_FALSE)?;
        let loaded = document.loadXML(&BSTR::from(xml))?;
        if loaded == VARIANT_FALSE {
            let error = document.parseError()?;
            bail!("Invalid CT XML: {}", error.reason()?);
        }
        let root: IXMLDOMNode = document.documentElement()?.into();
        build_node(&root)
    }
}

unsafe fn build_node(node: &IXMLDOMNode) -> Result<XmlNode> {
    let name = node.nodeName()?.to_string();
    let text = node.text()?.to_string();
    let list = node.childNodes()?;
    let mut children_nodes = Vec::new();
    for index in 0..list.length()? {
        let child = list.get_item(index)?;
        if child.nodeType()? == NODE_ELEMENT {
            children_nodes.push(build_node(&child)?);
        }
    }
    Ok(XmlNode {
        name,
        text,
        children: children_nodes,
    })
}

struct ComApartment;

impl ComApartment {
    fn initialize() -> Result<Self> {
        // SAFETY: called once for this operation on the current thread and paired with
        // CoUninitialize by Drop.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.ok()?;
        Ok(Self)
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        // SAFETY: balances the successful CoInitializeEx call for this thread.
        unsafe { CoUninitialize() };
    }
}

fn child<'a>(node: &'a XmlNode, name: &str) -> Option<&'a XmlNode> {
    node.children.iter().find(|child| child.name == name)
}

fn children<'a>(node: &'a XmlNode, name: &str) -> Vec<&'a XmlNode> {
    node.children
        .iter()
        .filter(|child| child.name == name)
        .collect()
}

fn child_text(node: &XmlNode, name: &str) -> Option<String> {
    child(node, name)
        .map(|child| child.text.trim().to_string())
        .filter(|text| !text.is_empty())
}

fn fingerprint(table: &CtTable) -> Result<String> {
    let stable = serde_json::to_vec(&(
        table.version,
        &table.process_name,
        &table.symbols,
        &table.entries,
        &table.scripts,
    ))?;
    let mut hash = 0xcbf29ce484222325u64;
    for byte in stable {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Ok(format!("{hash:016x}"))
}

fn render_supported_ct(table: &CtTable) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<CheatTable>\n  <CheatEntries>\n",
    );
    let roots = table
        .entries
        .iter()
        .filter(|entry| entry.parent_id.is_none())
        .collect::<Vec<_>>();
    for entry in roots {
        render_entry(&mut xml, table, entry, 4);
    }
    xml.push_str("  </CheatEntries>\n");
    if !table.symbols.is_empty() {
        xml.push_str("  <UserdefinedSymbols>\n");
        for (name, address) in &table.symbols {
            xml.push_str("    <SymbolEntry><Name>");
            xml.push_str(&escape_xml(name));
            xml.push_str("</Name><Address>");
            xml.push_str(&escape_xml(address));
            xml.push_str("</Address></SymbolEntry>\n");
        }
        xml.push_str("  </UserdefinedSymbols>\n");
    }
    xml.push_str("</CheatTable>\n");
    xml
}

fn render_entry(xml: &mut String, table: &CtTable, entry: &CtEntry, indent: usize) {
    let pad = " ".repeat(indent);
    xml.push_str(&format!("{pad}<CheatEntry>\n"));
    xml.push_str(&format!("{pad}  <ID>{}</ID>\n", entry.id));
    xml.push_str(&format!(
        "{pad}  <Description>\"{}\"</Description>\n",
        escape_xml(&entry.description)
    ));
    if entry.group {
        xml.push_str(&format!("{pad}  <GroupHeader>1</GroupHeader>\n"));
    } else {
        xml.push_str(&format!(
            "{pad}  <VariableType>{}</VariableType>\n",
            export_variable_type(entry)
        ));
        xml.push_str(&format!(
            "{pad}  <Address>{}</Address>\n",
            escape_xml(&entry.address)
        ));
        if matches!(entry.value_type.as_str(), "string" | "unicode" | "bytes") {
            xml.push_str(&format!("{pad}  <Length>{}</Length>\n", entry.count));
        }
        if entry.value_type == "unicode" {
            xml.push_str(&format!("{pad}  <Unicode>1</Unicode>\n"));
        }
    }
    let nested = table
        .entries
        .iter()
        .filter(|candidate| candidate.parent_id == Some(entry.id))
        .collect::<Vec<_>>();
    if !nested.is_empty() {
        xml.push_str(&format!("{pad}  <CheatEntries>\n"));
        for child in nested {
            render_entry(xml, table, child, indent + 4);
        }
        xml.push_str(&format!("{pad}  </CheatEntries>\n"));
    }
    xml.push_str(&format!("{pad}</CheatEntry>\n"));
}

fn export_variable_type(entry: &CtEntry) -> &'static str {
    match entry.value_type.as_str() {
        "i8" | "u8" => "Byte",
        "i16" | "u16" => "2 Bytes",
        "i32" | "u32" => "4 Bytes",
        "i64" | "u64" => "8 Bytes",
        "f32" => "Float",
        "f64" => "Double",
        "ptr" => "Pointer",
        "string" | "unicode" => "String",
        "bytes" => "Array of byte",
        _ => "4 Bytes",
    }
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn validate_ct_path(path: &str) -> Result<&Path> {
    let path = Path::new(path);
    if !path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("ct"))
    {
        bail!("Cheat Engine table path must end with .CT");
    }
    Ok(path)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);
    let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{}.{}.tmp", std::process::id(), sequence));
    let temporary = PathBuf::from(name);
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        crate::platform::windows::atomic_replace(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dtd_and_entity_declarations_are_rejected() {
        assert!(parse_xml(
            "<!DOCTYPE x [<!ENTITY y SYSTEM 'file:///x'>]><CheatTable>&y;</CheatTable>"
        )
        .is_err());
    }

    #[test]
    fn cheat_engine_hex_addresses_and_signed_offsets_are_normalized() {
        assert_eq!(
            normalize_ce_address("game.exe+123ABC").unwrap(),
            "game.exe+0x123ABC"
        );
        assert_eq!(normalize_ce_address("0x1000").unwrap(), "0x1000");
        let node = XmlNode {
            name: "CheatEntry".into(),
            text: String::new(),
            children: vec![XmlNode {
                name: "Offsets".into(),
                text: "FFFFFFFFFFFFFFF8".into(),
                children: vec![XmlNode {
                    name: "Offset".into(),
                    text: "FFFFFFFFFFFFFFF8".into(),
                    children: Vec::new(),
                }],
            }],
        };
        assert_eq!(apply_offsets("1000", &node).unwrap(), "[0x1000]-0x8");
    }

    #[test]
    fn generated_ce_module_offsets_normalize_without_decimal_ambiguity() {
        let mut state = 0x243F_6A88_85A3_08D3u64;
        for _ in 0..10_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let offset = state & 0x000F_FFFF_FFFF;
            let source = format!("game.exe+{offset:X}");
            assert_eq!(
                normalize_ce_address(&source).unwrap(),
                format!("game.exe+0x{offset:X}")
            );
        }
    }

    #[test]
    fn mutated_ct_xml_corpus_never_panics_or_enables_declarations() {
        let mut state = 0x1319_8A2E_0370_7344u64;
        for case in 0..2_000usize {
            let length = 1 + state as usize % 384;
            let input = (0..length)
                .map(|_| {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    char::from(0x20 + (state % 95) as u8)
                })
                .collect::<String>();
            if let Ok(root) = parse_xml(&input) {
                assert!(!root.name.is_empty(), "mutation case {case}");
            }
        }

        for declaration in [
            "<!DOCTYPE x><CheatTable/>",
            "<!doctype x><CheatTable/>",
            "<!ENTITY x 'value'><CheatTable/>",
            "<!entity x 'value'><CheatTable/>",
        ] {
            assert!(parse_xml(declaration).is_err());
        }
    }
}
