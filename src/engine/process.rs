//! Process discovery and attachment orchestration.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use serde::Serialize;

pub use crate::engine::backend::{AttachedProcess, ProcessInfo, TargetIdentity};
use crate::engine::backend::{ProcessBackend, ReadOutcome, WriteOutcome};
use crate::engine::context::Engine;

#[derive(Debug)]
pub struct TargetProcess {
    backend: Arc<dyn ProcessBackend>,
}

impl TargetProcess {
    pub fn new(backend: Arc<dyn ProcessBackend>) -> Self {
        Self { backend }
    }

    pub fn info(&self) -> &AttachedProcess {
        self.backend.info()
    }

    pub fn backend(&self) -> &dyn ProcessBackend {
        self.backend.as_ref()
    }

    pub fn identity(&self) -> TargetIdentity {
        self.backend.identity()
    }
}

/// Pins one exact target lifetime for the duration of an operation.
#[derive(Debug, Clone)]
pub struct OperationLease {
    target: Arc<TargetProcess>,
}

impl OperationLease {
    pub fn target(&self) -> &TargetProcess {
        &self.target
    }

    pub fn info(&self) -> &AttachedProcess {
        self.target.info()
    }

    pub fn identity(&self) -> TargetIdentity {
        self.target.identity()
    }

    pub fn same_target(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.target, &other.target)
    }

    pub fn read(&self, address: u64, buffer: &mut [u8]) -> Result<ReadOutcome> {
        self.target.backend().read(address, buffer)
    }

    pub fn write(&self, address: u64, bytes: &[u8]) -> Result<WriteOutcome> {
        self.target.backend().write(address, bytes)
    }
}

pub fn operation_lease(engine: &Engine) -> Result<OperationLease> {
    let target = engine
        .active_target()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    Ok(OperationLease { target })
}

pub fn get_target_process(engine: &Engine) -> Option<Arc<TargetProcess>> {
    engine.active_target().ok().flatten()
}

pub fn get_attached(engine: &Engine) -> Option<AttachedProcess> {
    get_target_process(engine).map(|target| target.info().clone())
}

pub fn list_processes(engine: &Engine, name_filter: Option<&str>) -> Result<Vec<ProcessInfo>> {
    let processes = engine.provider().processes()?;
    let filter = name_filter.map(str::to_ascii_lowercase);
    Ok(processes
        .into_iter()
        .filter(|process| {
            filter
                .as_ref()
                .is_none_or(|filter| process.name.to_ascii_lowercase().contains(filter))
        })
        .collect())
}

pub fn attach_process(engine: &Engine, target: &str) -> Result<AttachedProcess> {
    match target.parse::<u32>() {
        Ok(pid) => attach_by_pid(engine, pid),
        Err(_) => attach_by_name(engine, target),
    }
}

pub fn attach_by_pid(engine: &Engine, pid: u32) -> Result<AttachedProcess> {
    let session = engine.attach_pid(pid)?;
    Ok(session.target().info().clone())
}

fn attach_by_name(engine: &Engine, name: &str) -> Result<AttachedProcess> {
    let matches: Vec<_> = engine
        .provider()
        .processes()?
        .into_iter()
        .filter(|process| process.name.eq_ignore_ascii_case(name))
        .collect();
    match matches.as_slice() {
        [] => bail!("No process matching '{name}' found"),
        [process] => attach_by_pid(engine, process.pid),
        _ => {
            let candidates = matches
                .iter()
                .map(|process| process.pid.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            bail!("Multiple processes are named '{name}' (PIDs: {candidates}); use a PID")
        }
    }
}

pub fn detach_process(engine: &Engine) -> Result<Option<AttachedProcess>> {
    Ok(engine
        .detach()?
        .map(|session| session.target().info().clone()))
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub base_address: String,
    pub size: u64,
}

pub fn list_modules(engine: &Engine, name_filter: Option<&str>) -> Result<Vec<ModuleInfo>> {
    let filter = name_filter.map(str::to_ascii_lowercase);
    Ok(operation_lease(engine)?
        .target()
        .backend()
        .modules()?
        .into_iter()
        .filter_map(|module| {
            let name = std::path::Path::new(&module.path)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(&module.path)
                .to_string();
            if filter
                .as_ref()
                .is_some_and(|filter| !name.to_ascii_lowercase().contains(filter))
            {
                return None;
            }
            Some(ModuleInfo {
                name,
                path: module.path,
                base_address: format!("0x{:X}", module.base),
                size: module.size,
            })
        })
        .collect())
}

pub fn list_modules_raw(engine: &Engine) -> Result<Vec<(String, usize, usize)>> {
    operation_lease(engine)?
        .target()
        .backend()
        .modules()?
        .into_iter()
        .map(|module| {
            Ok((
                module.path,
                usize::try_from(module.base).context("Module base exceeds host range")?,
                usize::try_from(module.size).context("Module size exceeds host range")?,
            ))
        })
        .collect()
}

pub fn show_info(engine: &Engine) -> Result<AttachedProcess> {
    get_attached(engine).context("No process attached. Use --process TARGET or attach in the REPL")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_list_contains_current_process() {
        let processes = list_processes(&Engine::new(), None).unwrap();
        assert!(processes
            .iter()
            .any(|process| process.pid == std::process::id()));
    }

    #[test]
    fn invalid_pid_cannot_be_attached() {
        assert!(attach_by_pid(&Engine::new(), u32::MAX).is_err());
    }
}
