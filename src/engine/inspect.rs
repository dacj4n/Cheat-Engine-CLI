//! Unified read-only inspection views for target regions, owned allocations,
//! and address symbols.

use anyhow::{Context, Result};
use serde::Serialize;

use crate::engine::context::Engine;

#[derive(Debug, Clone, Serialize)]
pub struct RegionInfo {
    pub base: String,
    pub size: u64,
    pub end: String,
    pub module: Option<String>,
    pub protection: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AllocationInfo {
    pub patch_id: String,
    pub target_pid: u32,
    pub state: String,
    pub address: String,
    pub reserved_size: usize,
    pub code_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SymbolInfo {
    pub name: String,
    pub kind: String,
    pub expression: String,
    pub resolved_address: String,
    pub target_pid: Option<u32>,
}

pub fn regions(engine: &Engine) -> Result<Vec<RegionInfo>> {
    let target = crate::engine::process::operation_lease(engine)?;
    let modules = target.target().backend().modules()?;
    let mut result = target
        .target()
        .backend()
        .regions(None)?
        .into_iter()
        .map(|region| {
            let module = modules.iter().find(|module| {
                region.start >= module.base
                    && region.start < module.base.saturating_add(module.size)
            });
            let protection = usize::try_from(region.end.saturating_sub(region.start))
                .ok()
                .and_then(|size| {
                    target
                        .target()
                        .backend()
                        .protection_regions(region.start, size)
                        .ok()
                })
                .and_then(|entries| entries.first().map(|entry| entry.protection.0));
            RegionInfo {
                base: format!("0x{:X}", region.start),
                size: region.end.saturating_sub(region.start),
                end: format!("0x{:X}", region.end),
                module: module.map(|module| module.path.clone()),
                protection,
            }
        })
        .collect::<Vec<_>>();
    result.sort_by(|left, right| left.base.cmp(&right.base));
    Ok(result)
}

pub fn allocations(engine: &Engine) -> Result<Vec<AllocationInfo>> {
    let target = engine.active_target()?.map(|target| target.identity());
    Ok(crate::engine::patch::load_records_read_only()?
        .into_iter()
        .filter(|record| {
            target
                .as_ref()
                .is_none_or(|identity| identity == &record.target)
        })
        .filter_map(|record| {
            record.allocation.map(|allocation| AllocationInfo {
                patch_id: record.id,
                target_pid: record.target.pid,
                state: record.state.as_str().into(),
                address: allocation.address,
                reserved_size: allocation.reserved_size,
                code_size: allocation.code_size,
            })
        })
        .collect())
}

pub fn symbols(engine: &Engine) -> Result<Vec<SymbolInfo>> {
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let target_pid = session.target().info().pid;
    let mut result = Vec::new();
    for module in session.target().backend().modules()? {
        let name = std::path::Path::new(&module.path)
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or(&module.path)
            .to_string();
        result.push(SymbolInfo {
            name: name.clone(),
            kind: "module".into(),
            expression: name,
            resolved_address: format!("0x{:X}", module.base),
            target_pid: Some(target_pid),
        });
    }
    let table = session.ct_table_snapshot()?;
    for (name, expression) in table.symbols {
        let address = expression
            .parse::<crate::engine::address::AddressExpression>()?
            .resolve(engine)?;
        result.push(SymbolInfo {
            name,
            kind: "address_table".into(),
            expression,
            resolved_address: format!("0x{address:X}"),
            target_pid: Some(target_pid),
        });
    }
    for (name, address) in
        crate::engine::auto_assembler::registered_symbols(&session.target().identity())?
    {
        result.push(SymbolInfo {
            name,
            kind: "auto_assembler".into(),
            expression: address.clone(),
            resolved_address: address,
            target_pid: Some(target_pid),
        });
    }
    result.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
    });
    Ok(result)
}
