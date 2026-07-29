//! Backend contract tests that require no real process or Win32 memory access.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use ce::engine::backend::{
    AddressRange, AttachedProcess, BackendModule, MemoryRegion, ProcessBackend, ProcessInfo,
    ProcessProvider, ReadOutcome, TargetIdentity, WriteOutcome,
};
use ce::engine::process;
use ce::engine::scan::controller;
use ce::engine::scan::types::{ScanCompareMode, ValueType};
use ce::engine::task::{FreezeConfig, TaskState, WatchConfig};
use ce::engine::Engine;

const BASE: u64 = 0x1000;

#[derive(Debug)]
struct FakeBackend {
    info: AttachedProcess,
    identity: TargetIdentity,
    memory: Mutex<Vec<u8>>,
    partial_read_limit: Option<usize>,
    fail_reads_above: Option<usize>,
    available: AtomicBool,
}

impl FakeBackend {
    fn new(pid: u32, creation_time: u64, memory: Vec<u8>) -> Self {
        Self {
            info: AttachedProcess {
                pid,
                name: format!("fake-{pid}.exe"),
                path: format!("C:\\fake\\fake-{pid}.exe"),
                is_64bit: true,
            },
            identity: TargetIdentity {
                pid,
                creation_time,
                normalized_image_path: format!("c:\\fake\\fake-{pid}.exe"),
                is_64bit: true,
                pointer_width: 8,
            },
            memory: Mutex::new(memory),
            partial_read_limit: None,
            fail_reads_above: None,
            available: AtomicBool::new(true),
        }
    }

    fn with_partial_reads(mut self, limit: usize) -> Self {
        self.partial_read_limit = Some(limit);
        self
    }

    fn failing_large_reads(mut self, maximum: usize) -> Self {
        self.fail_reads_above = Some(maximum);
        self
    }

    fn bytes(&self) -> Vec<u8> {
        self.memory.lock().unwrap().clone()
    }

    fn exit(&self) {
        self.available.store(false, Ordering::Release);
    }
}

impl ProcessBackend for FakeBackend {
    fn info(&self) -> &AttachedProcess {
        &self.info
    }

    fn identity(&self) -> TargetIdentity {
        self.identity.clone()
    }

    fn modules(&self) -> Result<Vec<BackendModule>> {
        Ok(vec![BackendModule {
            path: self.info.path.clone(),
            base: BASE,
            size: self.memory.lock().unwrap().len() as u64,
        }])
    }

    fn regions(&self, range: Option<AddressRange>) -> Result<Vec<MemoryRegion>> {
        let available = MemoryRegion {
            start: BASE,
            end: BASE + self.memory.lock().unwrap().len() as u64,
        };
        let Some(range) = range else {
            return Ok(vec![available]);
        };
        let start = available.start.max(range.start);
        let end = available.end.min(range.end);
        Ok((start < end)
            .then_some(MemoryRegion { start, end })
            .into_iter()
            .collect())
    }

    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<ReadOutcome> {
        if !self.available.load(Ordering::Acquire) {
            anyhow::bail!("target process has exited");
        }
        if self
            .fail_reads_above
            .is_some_and(|maximum| buffer.len() > maximum)
        {
            anyhow::bail!("simulated large read failure");
        }
        let offset = usize::try_from(
            address
                .checked_sub(BASE)
                .context("address before fake base")?,
        )?;
        let memory = self.memory.lock().unwrap();
        let available = memory.len().saturating_sub(offset);
        let actual = buffer
            .len()
            .min(available)
            .min(self.partial_read_limit.unwrap_or(usize::MAX));
        let source = memory
            .get(offset..offset + actual)
            .context("fake read outside memory")?;
        buffer[..actual].copy_from_slice(source);
        Ok(ReadOutcome {
            requested: buffer.len(),
            actual,
        })
    }

    fn write(&self, address: u64, bytes: &[u8]) -> Result<WriteOutcome> {
        if !self.available.load(Ordering::Acquire) {
            anyhow::bail!("target process has exited");
        }
        let offset = usize::try_from(
            address
                .checked_sub(BASE)
                .context("address before fake base")?,
        )?;
        let mut memory = self.memory.lock().unwrap();
        let actual = bytes.len().min(memory.len().saturating_sub(offset));
        let destination = memory
            .get_mut(offset..offset + actual)
            .context("fake write outside memory")?;
        destination.copy_from_slice(&bytes[..actual]);
        Ok(WriteOutcome {
            requested: bytes.len(),
            actual,
        })
    }
}

#[test]
fn scan_recovers_readable_pages_after_a_large_read_fails() {
    let state = tempfile::tempdir().unwrap();
    ce::state::configure(state.path());
    let mut memory = vec![0u8; 8192];
    memory[100..104].copy_from_slice(&42i32.to_le_bytes());
    memory[5000..5004].copy_from_slice(&42i32.to_le_bytes());
    let backend = Arc::new(FakeBackend::new(43, 1003, memory).failing_large_reads(4100));
    let engine = engine_with(vec![backend]);
    process::attach_by_pid(&engine, 43).unwrap();

    let summary = controller::first_scan_exact(
        &engine,
        "42",
        &ValueType::I32,
        Some((BASE as usize, BASE as usize + 8192)),
    )
    .unwrap();
    assert_eq!(summary.matches, 2);
    assert!(summary.metadata.complete);
    assert_eq!(summary.metadata.scanned_bytes, 8192);
    assert_eq!(summary.metadata.skipped_bytes, 0);
}

#[derive(Debug)]
struct FakeProvider {
    backends: BTreeMap<u32, Arc<dyn ProcessBackend>>,
}

impl FakeProvider {
    fn new(backends: impl IntoIterator<Item = Arc<dyn ProcessBackend>>) -> Self {
        Self {
            backends: backends
                .into_iter()
                .map(|backend| (backend.info().pid, backend))
                .collect(),
        }
    }
}

impl ProcessProvider for FakeProvider {
    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        Ok(self
            .backends
            .values()
            .map(|backend| ProcessInfo {
                pid: backend.info().pid,
                name: backend.info().name.clone(),
                path: backend.info().path.clone(),
                is_64bit: backend.info().is_64bit,
            })
            .collect())
    }

    fn open(&self, pid: u32) -> Result<Arc<dyn ProcessBackend>> {
        self.backends
            .get(&pid)
            .cloned()
            .with_context(|| format!("Process with PID {pid} not found"))
    }
}

fn engine_with(backends: Vec<Arc<dyn ProcessBackend>>) -> Engine {
    Engine::with_provider(Arc::new(FakeProvider::new(backends)))
}

#[test]
fn fake_backend_drives_process_memory_modules_and_scan() {
    let state = tempfile::tempdir().unwrap();
    ce::state::configure(state.path());
    let backend = Arc::new(FakeBackend::new(
        41,
        1001,
        [10i32.to_le_bytes(), 20i32.to_le_bytes()].concat(),
    ));
    let engine = engine_with(vec![backend.clone()]);

    let processes = process::list_processes(&engine, Some("fake-41")).unwrap();
    assert_eq!(processes.len(), 1);
    process::attach_by_pid(&engine, 41).unwrap();

    let read = ce::engine::memory::read_memory(&engine, BASE as usize, &ValueType::I32, 1).unwrap();
    assert_eq!(read.value, "10");
    ce::engine::memory::write_memory(&engine, BASE as usize, "30", &ValueType::I32).unwrap();
    assert_eq!(&backend.bytes()[..4], &30i32.to_le_bytes());

    let modules = process::list_modules(&engine, None).unwrap();
    assert_eq!(modules[0].base_address, "0x1000");
    let summary = controller::first_scan_exact(
        &engine,
        "20",
        &ValueType::I32,
        Some((BASE as usize, BASE as usize + 8)),
    )
    .unwrap();
    assert_eq!(summary.matches, 1);
    backend.write(BASE + 4, &21i32.to_le_bytes()).unwrap();
    let next = controller::next_scan(&engine, ScanCompareMode::ChangedValue, None, None).unwrap();
    assert_eq!(next.generation, 2);
    assert_eq!(next.matches, 1);
    let undone = controller::undo_scan(&engine).unwrap();
    assert_eq!(undone.generation, 1);
    assert_eq!(undone.matches, 1);
    assert_eq!(
        controller::get_scan_results(&engine)[0].raw_bytes,
        20i32.to_le_bytes()
    );
}

#[test]
fn partial_reads_are_reported_without_platform_specific_behavior() {
    let state = tempfile::tempdir().unwrap();
    ce::state::configure(state.path());
    let backend =
        Arc::new(FakeBackend::new(42, 1002, 99i32.to_le_bytes().to_vec()).with_partial_reads(2));
    let engine = engine_with(vec![backend]);
    process::attach_by_pid(&engine, 42).unwrap();

    assert_eq!(
        ce::engine::memory::read_raw(&engine, BASE as usize, 4)
            .unwrap()
            .len(),
        2
    );
    let error =
        ce::engine::memory::read_memory(&engine, BASE as usize, &ValueType::I32, 1).unwrap_err();
    assert!(error.to_string().contains("Partial memory read"));

    let summary = controller::first_scan_exact(
        &engine,
        "99",
        &ValueType::U8,
        Some((BASE as usize, BASE as usize + 4)),
    )
    .unwrap();
    assert_eq!(summary.matches, 1);
    assert!(!summary.metadata.complete);
    assert_eq!(summary.metadata.scanned_bytes, 2);
    assert_eq!(summary.metadata.skipped_bytes, 2);
    let error =
        controller::next_scan(&engine, ScanCompareMode::ChangedValue, None, None).unwrap_err();
    assert!(error.to_string().contains("previous scan is incomplete"));
}

#[test]
fn operation_lease_remains_bound_after_reattach() {
    let first = Arc::new(FakeBackend::new(51, 2001, 111i32.to_le_bytes().to_vec()));
    let second = Arc::new(FakeBackend::new(52, 2002, 222i32.to_le_bytes().to_vec()));
    let engine = engine_with(vec![first, second]);

    process::attach_by_pid(&engine, 51).unwrap();
    let lease = process::operation_lease(&engine).unwrap();
    process::attach_by_pid(&engine, 52).unwrap();

    let mut bytes = [0u8; 4];
    assert!(lease.read(BASE, &mut bytes).unwrap().is_complete());
    assert_eq!(i32::from_le_bytes(bytes), 111);
    assert_eq!(lease.identity().pid, 51);
    assert_eq!(
        process::operation_lease(&engine).unwrap().identity().pid,
        52
    );
}

#[test]
fn session_owned_freeze_stops_and_joins_cleanly() {
    let backend = Arc::new(FakeBackend::new(61, 3001, 10i32.to_le_bytes().to_vec()));
    let engine = engine_with(vec![backend.clone()]);
    process::attach_by_pid(&engine, 61).unwrap();
    let session = engine.active_session().unwrap().unwrap();
    let task = session
        .start_freeze(FreezeConfig {
            address: format!("0x{BASE:X}"),
            value: "42".into(),
            value_type: ValueType::I32,
            interval_ms: 10,
            verify: true,
            max_ticks: None,
        })
        .unwrap();

    thread::sleep(Duration::from_millis(30));
    backend.write(BASE, &20i32.to_le_bytes()).unwrap();
    thread::sleep(Duration::from_millis(40));
    assert_eq!(&backend.bytes()[..4], &42i32.to_le_bytes());

    let stopped = session.stop_task(task.id).unwrap();
    assert_eq!(stopped.state, TaskState::Stopped);
    assert!(stopped.writes >= 1);
    backend.write(BASE, &30i32.to_le_bytes()).unwrap();
    thread::sleep(Duration::from_millis(30));
    assert_eq!(&backend.bytes()[..4], &30i32.to_le_bytes());
}

#[test]
fn finite_freeze_completes_and_reattach_stops_running_tasks() {
    let first = Arc::new(FakeBackend::new(62, 3002, 1i32.to_le_bytes().to_vec()));
    let second = Arc::new(FakeBackend::new(63, 3003, 2i32.to_le_bytes().to_vec()));
    let engine = engine_with(vec![first.clone(), second]);
    process::attach_by_pid(&engine, 62).unwrap();
    let session = engine.active_session().unwrap().unwrap();
    let finite = session
        .start_freeze(FreezeConfig {
            address: format!("0x{BASE:X}"),
            value: "7".into(),
            value_type: ValueType::I32,
            interval_ms: 10,
            verify: true,
            max_ticks: Some(3),
        })
        .unwrap();
    let completed = session.wait_task(finite.id).unwrap();
    assert_eq!(completed.state, TaskState::Completed);
    assert_eq!(completed.successful_ticks, 3);

    let running = session
        .start_freeze(FreezeConfig {
            address: format!("0x{BASE:X}"),
            value: "9".into(),
            value_type: ValueType::I32,
            interval_ms: 10,
            verify: true,
            max_ticks: None,
        })
        .unwrap();
    process::attach_by_pid(&engine, 63).unwrap();
    assert_eq!(session.list_tasks().unwrap()[1].id, running.id);
    assert_eq!(session.list_tasks().unwrap()[1].state, TaskState::Stopped);
}

#[test]
fn watch_emits_exactly_the_requested_successful_snapshots() {
    let backend = Arc::new(FakeBackend::new(64, 3004, 123i32.to_le_bytes().to_vec()));
    let engine = engine_with(vec![backend]);
    process::attach_by_pid(&engine, 64).unwrap();
    let session = engine.active_session().unwrap().unwrap();
    let watch = session
        .start_watch(WatchConfig {
            addresses: vec![format!("0x{BASE:X}")],
            value_type: ValueType::I32,
            count: 1,
            interval_ms: 10,
            max_snapshots: 3,
        })
        .unwrap();
    let task_id = watch.task.id;
    let snapshots: Vec<_> = watch.snapshots.into_iter().collect();
    let completed = session.wait_task(task_id).unwrap();

    assert_eq!(completed.state, TaskState::Completed);
    assert_eq!(completed.successful_ticks, 3);
    assert_eq!(snapshots.len(), 3);
    assert_eq!(snapshots[0].sequence, 1);
    assert_eq!(snapshots[2].sequence, 3);
    assert!(snapshots.iter().all(|snapshot| snapshot.ok));
    assert!(snapshots
        .iter()
        .all(|snapshot| snapshot.values[0].value == "123"));
}

#[test]
fn target_exit_fails_freeze_and_watch_after_three_errors() {
    let backend = Arc::new(FakeBackend::new(65, 3005, 123i32.to_le_bytes().to_vec()));
    let engine = engine_with(vec![backend.clone()]);
    process::attach_by_pid(&engine, 65).unwrap();
    let session = engine.active_session().unwrap().unwrap();

    let freeze = session
        .start_freeze(FreezeConfig {
            address: format!("0x{BASE:X}"),
            value: "456".into(),
            value_type: ValueType::I32,
            interval_ms: 10,
            verify: true,
            max_ticks: None,
        })
        .unwrap();
    let watch = session
        .start_watch(WatchConfig {
            addresses: vec![format!("0x{BASE:X}")],
            value_type: ValueType::I32,
            count: 1,
            interval_ms: 10,
            max_snapshots: 100,
        })
        .unwrap();
    let watch_id = watch.task.id;

    backend.exit();
    let records: Vec<_> = watch.snapshots.into_iter().collect();
    let freeze = session.wait_task(freeze.id).unwrap();
    let watch = session.wait_task(watch_id).unwrap();

    assert_eq!(freeze.state, TaskState::Failed);
    assert_eq!(freeze.consecutive_errors, 3);
    assert!(freeze
        .last_error
        .as_deref()
        .is_some_and(|error| error.contains("target process has exited")));
    assert_eq!(watch.state, TaskState::Failed);
    assert_eq!(watch.consecutive_errors, 3);
    assert_eq!(records.len(), 3);
    assert!(records.iter().all(|record| !record.ok));
    assert_eq!(records[0].sequence, 1);
    assert_eq!(records[2].sequence, 3);
}

#[test]
fn address_table_uses_stable_ids_and_set_writes_live_memory() {
    let backend = Arc::new(FakeBackend::new(
        66,
        3006,
        [10i32.to_le_bytes(), 20i32.to_le_bytes()].concat(),
    ));
    let engine = engine_with(vec![backend.clone()]);
    process::attach_by_pid(&engine, 66).unwrap();

    let first = ce::engine::ctfile::add(&engine, "0x1000", "Health", "i32").unwrap();
    let second = ce::engine::ctfile::add(&engine, "0x1004", "Ammo", "i32").unwrap();
    assert_eq!(first.id, 1);
    assert_eq!(second.id, 2);

    ce::engine::ctfile::remove(&engine, first.id).unwrap();
    let third = ce::engine::ctfile::add(&engine, "0x1000", "Gold", "i32").unwrap();
    assert_eq!(third.id, 3);
    assert_eq!(
        ce::engine::ctfile::list(&engine, false).unwrap().entries[0].id,
        second.id
    );

    ce::engine::ctfile::set(&engine, second.id, "99").unwrap();
    assert_eq!(&backend.bytes()[4..8], &99i32.to_le_bytes());
    let live = ce::engine::ctfile::list(&engine, true).unwrap();
    let ammo = live
        .entries
        .iter()
        .find(|entry| entry.id == second.id)
        .unwrap();
    assert_eq!(ammo.value.as_deref(), Some("99"));
}

#[test]
fn table_freeze_maps_entry_to_real_task_and_remove_joins_it() {
    let backend = Arc::new(FakeBackend::new(67, 3007, 10i32.to_le_bytes().to_vec()));
    let engine = engine_with(vec![backend.clone()]);
    process::attach_by_pid(&engine, 67).unwrap();
    let session = engine.active_session().unwrap().unwrap();
    let entry = ce::engine::ctfile::add(&engine, "0x1000", "Health", "i32").unwrap();
    let config =
        ce::engine::ctfile::freeze_config(&engine, entry.id, None, 10, true, None).unwrap();
    let task = session.start_table_freeze(entry.id, config).unwrap();
    assert_eq!(task.state, TaskState::Running);
    assert!(session
        .start_table_freeze(
            entry.id,
            ce::engine::ctfile::freeze_config(&engine, entry.id, Some("20"), 10, true, None)
                .unwrap(),
        )
        .is_err());

    backend.write(BASE, &99i32.to_le_bytes()).unwrap();
    thread::sleep(Duration::from_millis(30));
    assert_eq!(&backend.bytes()[..4], &10i32.to_le_bytes());

    ce::engine::ctfile::remove(&engine, entry.id).unwrap();
    backend.write(BASE, &77i32.to_le_bytes()).unwrap();
    thread::sleep(Duration::from_millis(30));
    assert_eq!(&backend.bytes()[..4], &77i32.to_le_bytes());
}

#[test]
fn ct_adapter_is_safe_transactional_and_requires_explicit_lossy_export() {
    let backend = Arc::new(FakeBackend::new(68, 3008, 10i32.to_le_bytes().to_vec()));
    let engine = engine_with(vec![backend.clone()]);
    process::attach_by_pid(&engine, 68).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("fixture.CT");
    let lossless = directory.path().join("lossless.CT");
    let lossy = directory.path().join("lossy.CT");
    let xml = include_str!("../src/engine/fixtures/supported_and_unsafe.CT");
    std::fs::write(&source, xml).unwrap();

    assert!(ce::engine::ct_adapter::import(&engine, source.to_str().unwrap(), true).is_err());
    assert!(ce::engine::ctfile::list(&engine, false)
        .unwrap()
        .entries
        .is_empty());

    let report = ce::engine::ct_adapter::import(&engine, source.to_str().unwrap(), false).unwrap();
    assert_eq!(report.total_entries, 3);
    assert_eq!(report.imported_entries, 2);
    assert_eq!(report.unsupported_entries.len(), 1);
    assert_eq!(&backend.bytes()[..4], &10i32.to_le_bytes());
    let table = ce::engine::ctfile::list(&engine, false).unwrap();
    assert!(table.entries[0].group);
    assert_eq!(table.entries[1].parent_id, Some(table.entries[0].id));
    assert_eq!(
        table.symbols.get("health").map(String::as_str),
        Some("0x1000")
    );

    let report =
        ce::engine::ct_adapter::export(&engine, lossless.to_str().unwrap(), false).unwrap();
    assert!(report.lossless);
    assert_eq!(std::fs::read_to_string(&lossless).unwrap(), xml);

    let health_id = table.entries[1].id;
    ce::engine::ctfile::set(&engine, health_id, "42").unwrap();
    assert!(ce::engine::ct_adapter::export(&engine, lossy.to_str().unwrap(), false).is_err());
    let report = ce::engine::ct_adapter::export(&engine, lossy.to_str().unwrap(), true).unwrap();
    assert!(!report.lossless);
    assert!(!report.warnings.is_empty());
    let exported = std::fs::read_to_string(&lossy).unwrap();
    assert!(exported.contains("<GroupHeader>1</GroupHeader>"));
    assert!(exported.contains("<Description>\"Health\"</Description>"));
    assert!(!exported.contains("AssemblerScript"));
}
