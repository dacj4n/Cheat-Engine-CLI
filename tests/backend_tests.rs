//! Backend contract tests that require no real process or Win32 memory access.

use std::collections::BTreeMap;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use ce::engine::backend::{
    AddressRange, AttachedProcess, BackendModule, MemoryProtection, MemoryRegion, ProcessBackend,
    ProcessInfo, ProcessProvider, ProtectionRegion, ReadOutcome, TargetIdentity, WriteOutcome,
};
use ce::engine::process;
use ce::engine::scan::controller;
use ce::engine::scan::types::{ScanCompareMode, ValueType};
use ce::engine::task::{FreezeConfig, TaskState, WatchConfig};
use ce::engine::Engine;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_MODE, OPEN_EXISTING,
};

const BASE: u64 = 0x1000;

#[derive(Debug)]
struct FakeBackend {
    info: AttachedProcess,
    identity: TargetIdentity,
    memory: Mutex<Vec<u8>>,
    partial_read_limit: Option<usize>,
    fail_reads_above: Option<usize>,
    available: AtomicBool,
    write_failures_remaining: AtomicUsize,
    protect_calls: AtomicUsize,
    fail_protect_call: AtomicUsize,
    protection_split: Option<usize>,
    arm_corrupt_read_after_write: AtomicBool,
    corrupt_reads_remaining: AtomicUsize,
    flush_failures_remaining: AtomicUsize,
    lock_patch_journal_on_write: AtomicBool,
    patch_journal_lock: Mutex<Option<isize>>,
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
            write_failures_remaining: AtomicUsize::new(0),
            protect_calls: AtomicUsize::new(0),
            fail_protect_call: AtomicUsize::new(0),
            protection_split: None,
            arm_corrupt_read_after_write: AtomicBool::new(false),
            corrupt_reads_remaining: AtomicUsize::new(0),
            flush_failures_remaining: AtomicUsize::new(0),
            lock_patch_journal_on_write: AtomicBool::new(false),
            patch_journal_lock: Mutex::new(None),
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

    fn with_protection_split(mut self, offset: usize) -> Self {
        self.protection_split = Some(offset);
        self
    }

    fn bytes(&self) -> Vec<u8> {
        self.memory.lock().unwrap().clone()
    }

    fn exit(&self) {
        self.available.store(false, Ordering::Release);
    }

    fn fail_next_writes(&self, count: usize) {
        self.write_failures_remaining
            .store(count, Ordering::Release);
    }

    fn fail_protect_in(&self, calls_from_now: usize) {
        let current = self.protect_calls.load(Ordering::Acquire);
        self.fail_protect_call
            .store(current.saturating_add(calls_from_now), Ordering::Release);
    }

    fn corrupt_read_after_next_write(&self) {
        self.arm_corrupt_read_after_write
            .store(true, Ordering::Release);
    }

    fn fail_next_flushes(&self, count: usize) {
        self.flush_failures_remaining
            .store(count, Ordering::Release);
    }

    fn lock_patch_journal_on_next_write(&self) {
        self.lock_patch_journal_on_write
            .store(true, Ordering::Release);
    }

    fn release_patch_journal_lock(&self) {
        if let Some(handle) = self.patch_journal_lock.lock().unwrap().take() {
            unsafe {
                // SAFETY: handle is uniquely owned by this backend and closed exactly once.
                CloseHandle(HANDLE(handle as *mut std::ffi::c_void)).unwrap();
            }
        }
    }

    fn maybe_lock_patch_journal(&self) -> Result<()> {
        if !self
            .lock_patch_journal_on_write
            .swap(false, Ordering::AcqRel)
        {
            return Ok(());
        }
        let journal = std::fs::read_dir(ce::state::root().join("patches"))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.extension().and_then(|value| value.to_str()) == Some("json"))
            .context("prepared patch journal was not found")?;
        let wide = journal
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let handle = unsafe {
            // SAFETY: journal path is NUL-terminated and the handle is stored for later release.
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }?;
        *self.patch_journal_lock.lock().unwrap() = Some(handle.0 as isize);
        Ok(())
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
        if actual > 0
            && self
                .corrupt_reads_remaining
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
        {
            buffer[0] ^= 0xFF;
        }
        Ok(ReadOutcome {
            requested: buffer.len(),
            actual,
        })
    }

    fn write(&self, address: u64, bytes: &[u8]) -> Result<WriteOutcome> {
        if !self.available.load(Ordering::Acquire) {
            anyhow::bail!("target process has exited");
        }
        if self
            .write_failures_remaining
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            anyhow::bail!("simulated patch write failure");
        }
        self.maybe_lock_patch_journal()?;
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
        if self
            .arm_corrupt_read_after_write
            .swap(false, Ordering::AcqRel)
        {
            self.corrupt_reads_remaining.store(1, Ordering::Release);
        }
        Ok(WriteOutcome {
            requested: bytes.len(),
            actual,
        })
    }

    fn protection_regions(&self, address: u64, size: usize) -> Result<Vec<ProtectionRegion>> {
        let offset = usize::try_from(
            address
                .checked_sub(BASE)
                .context("address before fake base")?,
        )?;
        if let Some(split) = self.protection_split {
            if offset < split && offset.saturating_add(size) > split {
                let first = split - offset;
                return Ok(vec![
                    ProtectionRegion {
                        start: address,
                        size: u64::try_from(first)?,
                        protection: MemoryProtection(0x02),
                    },
                    ProtectionRegion {
                        start: address + u64::try_from(first)?,
                        size: u64::try_from(size - first)?,
                        protection: MemoryProtection(0x20),
                    },
                ]);
            }
        }
        Ok(vec![ProtectionRegion {
            start: address,
            size: u64::try_from(size)?,
            protection: MemoryProtection(0x04),
        }])
    }

    fn protect(
        &self,
        address: u64,
        _size: usize,
        _protection: MemoryProtection,
    ) -> Result<MemoryProtection> {
        let call = self.protect_calls.fetch_add(1, Ordering::AcqRel) + 1;
        if self.fail_protect_call.load(Ordering::Acquire) == call {
            anyhow::bail!("simulated protection failure");
        }
        if self
            .protection_split
            .is_some_and(|split| address < BASE + split as u64)
        {
            Ok(MemoryProtection(0x02))
        } else if self.protection_split.is_some() {
            Ok(MemoryProtection(0x20))
        } else {
            Ok(MemoryProtection(0x04))
        }
    }

    fn flush_instruction_cache(&self, _address: u64, _size: usize) -> Result<()> {
        if self
            .flush_failures_remaining
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            anyhow::bail!("simulated instruction cache flush failure");
        }
        Ok(())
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
fn repeated_finite_freeze_and_watch_tasks_all_join_cleanly() {
    let backend = Arc::new(FakeBackend::new(641, 3041, 123i32.to_le_bytes().to_vec()));
    let engine = engine_with(vec![backend]);
    process::attach_by_pid(&engine, 641).unwrap();
    let session = engine.active_session().unwrap().unwrap();

    for iteration in 0..100 {
        let freeze = session
            .start_freeze(FreezeConfig {
                address: format!("0x{BASE:X}"),
                value: iteration.to_string(),
                value_type: ValueType::I32,
                interval_ms: 10,
                verify: true,
                max_ticks: Some(1),
            })
            .unwrap();
        let completed = session.wait_task(freeze.id).unwrap();
        assert_eq!(completed.state, TaskState::Completed);

        let watch = session
            .start_watch(WatchConfig {
                addresses: vec![format!("0x{BASE:X}")],
                value_type: ValueType::I32,
                count: 1,
                interval_ms: 10,
                max_snapshots: 1,
            })
            .unwrap();
        let watch_id = watch.task.id;
        assert_eq!(watch.snapshots.into_iter().count(), 1);
        let completed = session.wait_task(watch_id).unwrap();
        assert_eq!(completed.state, TaskState::Completed);
    }

    let tasks = session.list_tasks().unwrap();
    assert_eq!(tasks.len(), 200);
    assert!(tasks.iter().all(|task| task.state == TaskState::Completed));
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
    let freeze_tasks = session.table_freeze_tasks().unwrap();
    assert_eq!(
        freeze_tasks.get(&entry.id).map(|task| task.id),
        Some(task.id)
    );
    assert_eq!(
        freeze_tasks.get(&entry.id).map(|task| task.state),
        Some(TaskState::Running)
    );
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
    assert!(session.table_freeze_tasks().unwrap().is_empty());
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

#[test]
fn patch_apply_restore_conflict_and_rollback_are_transactional() {
    let state = tempfile::tempdir().unwrap();
    ce::state::configure(state.path());
    let backend = Arc::new(FakeBackend::new(69, 3009, vec![1, 2, 3, 4, 5, 6, 7, 8]));
    let engine = engine_with(vec![backend.clone()]);
    process::attach_by_pid(&engine, 69).unwrap();

    let applied = ce::engine::patch::apply(
        &engine,
        ce::engine::patch::PatchRequest {
            address_expression: "0x1000".into(),
            expected_address: None,
            bytes: vec![0x90, 0x90, 0xCC, 0xCC],
        },
    )
    .unwrap();
    assert_eq!(applied.state, ce::engine::patch::PatchState::Applied);
    assert_eq!(&backend.bytes()[..4], &[0x90, 0x90, 0xCC, 0xCC]);
    assert_eq!(ce::engine::patch::list(&engine).unwrap().len(), 1);

    let overlap = ce::engine::patch::apply(
        &engine,
        ce::engine::patch::PatchRequest {
            address_expression: "0x1002".into(),
            expected_address: None,
            bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
        },
    )
    .unwrap_err();
    assert!(overlap.to_string().contains("conflicts with active patch"));
    assert_eq!(&backend.bytes()[..4], &[0x90, 0x90, 0xCC, 0xCC]);
    assert_eq!(ce::engine::patch::list(&engine).unwrap().len(), 1);

    backend.write(BASE, &[9, 9, 9, 9]).unwrap();
    assert!(ce::engine::patch::restore(&engine, &applied.id, false).is_err());
    let restored = ce::engine::patch::restore(&engine, &applied.id, true).unwrap();
    assert_eq!(restored.state, ce::engine::patch::PatchState::Restored);
    assert_eq!(&backend.bytes()[..4], &[1, 2, 3, 4]);

    backend.fail_next_writes(1);
    let error = ce::engine::patch::apply(
        &engine,
        ce::engine::patch::PatchRequest {
            address_expression: "0x1004".into(),
            expected_address: None,
            bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("failed_rolled_back"));
    assert_eq!(&backend.bytes()[4..8], &[5, 6, 7, 8]);
    let patches = ce::engine::patch::list(&engine).unwrap();
    assert_eq!(patches.len(), 2);
    assert!(patches
        .iter()
        .any(|patch| { patch.record.state == ce::engine::patch::PatchState::FailedRolledBack }));

    backend.fail_protect_in(2);
    let error = ce::engine::patch::apply(
        &engine,
        ce::engine::patch::PatchRequest {
            address_expression: "0x1004".into(),
            expected_address: None,
            bytes: vec![0x10, 0x20, 0x30, 0x40],
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("failed_rolled_back"));
    assert_eq!(&backend.bytes()[4..8], &[5, 6, 7, 8]);

    let applied = ce::engine::patch::apply(
        &engine,
        ce::engine::patch::PatchRequest {
            address_expression: "0x1004".into(),
            expected_address: None,
            bytes: vec![0x21, 0x22, 0x23, 0x24],
        },
    )
    .unwrap();
    backend.fail_next_writes(1);
    assert!(ce::engine::patch::restore(&engine, &applied.id, false).is_err());
    assert_eq!(&backend.bytes()[4..8], &[0x21, 0x22, 0x23, 0x24]);
    let listed = ce::engine::patch::list(&engine).unwrap();
    assert_eq!(
        listed
            .iter()
            .find(|patch| patch.record.id == applied.id)
            .unwrap()
            .record
            .state,
        ce::engine::patch::PatchState::Applied
    );
    ce::engine::patch::restore(&engine, &applied.id, false).unwrap();
    assert_eq!(&backend.bytes()[4..8], &[5, 6, 7, 8]);

    for failure in 0..3 {
        match failure {
            0 => backend.fail_protect_in(1),
            1 => backend.corrupt_read_after_next_write(),
            2 => backend.fail_next_flushes(1),
            _ => unreachable!(),
        }
        let error = ce::engine::patch::apply(
            &engine,
            ce::engine::patch::PatchRequest {
                address_expression: "0x1004".into(),
                expected_address: None,
                bytes: vec![0x31, 0x32, 0x33, 0x34],
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("failed_rolled_back"));
        assert_eq!(&backend.bytes()[4..8], &[5, 6, 7, 8]);
    }
}

#[test]
fn prepared_patch_listing_is_read_only_and_explicit_recovery_checks_identity() {
    let state = tempfile::tempdir().unwrap();
    ce::state::configure(state.path());
    let first = Arc::new(FakeBackend::new(70, 3010, vec![1, 2, 3, 4]));
    let second = Arc::new(FakeBackend::new(71, 3011, vec![5, 6, 7, 8]));
    let engine = engine_with(vec![first.clone(), second]);
    process::attach_by_pid(&engine, 70).unwrap();
    let applied = ce::engine::patch::apply(
        &engine,
        ce::engine::patch::PatchRequest {
            address_expression: "0x1000".into(),
            expected_address: None,
            bytes: vec![9, 9, 9, 9],
        },
    )
    .unwrap();
    let journal = state
        .path()
        .join("patches")
        .join(format!("{}.json", applied.id));
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
    json["state"] = serde_json::json!("prepared");
    std::fs::write(&journal, serde_json::to_vec_pretty(&json).unwrap()).unwrap();

    let listed = ce::engine::patch::list(&engine).unwrap();
    assert_eq!(
        listed[0].record.state,
        ce::engine::patch::PatchState::Prepared
    );
    assert_eq!(listed[0].target_status, "current");
    let plans = ce::engine::recovery::list(&engine).unwrap();
    assert_eq!(plans.len(), 1);
    assert_eq!(
        plans[0].action,
        ce::engine::recovery::RecoveryAction::RestorePatch
    );
    assert!(plans[0].applicable);

    process::attach_by_pid(&engine, 71).unwrap();
    let listed = ce::engine::patch::list(&engine).unwrap();
    assert_eq!(listed[0].target_status, "stale");
    assert!(ce::engine::recovery::apply(
        &engine,
        ce::engine::recovery::RecoveryDomain::Patch,
        &applied.id
    )
    .is_err());

    process::attach_by_pid(&engine, 70).unwrap();
    let recovered = ce::engine::recovery::apply(
        &engine,
        ce::engine::recovery::RecoveryDomain::Patch,
        &applied.id,
    )
    .unwrap();
    assert_eq!(recovered.state, "restored");
    assert_eq!(first.bytes(), vec![1, 2, 3, 4]);
}

#[test]
fn failed_patch_journal_commit_recovers_from_prepared_state() {
    let state = tempfile::tempdir().unwrap();
    ce::state::configure(state.path());
    let backend = Arc::new(FakeBackend::new(701, 3012, vec![1, 2, 3, 4]));
    let engine = engine_with(vec![backend.clone()]);
    process::attach_by_pid(&engine, 701).unwrap();
    backend.lock_patch_journal_on_next_write();

    let error = ce::engine::patch::apply(
        &engine,
        ce::engine::patch::PatchRequest {
            address_expression: "0x1000".into(),
            expected_address: None,
            bytes: vec![9, 9, 9, 9],
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("atomically replace"));
    assert_eq!(backend.bytes(), vec![9, 9, 9, 9]);

    backend.release_patch_journal_lock();
    let listed = ce::engine::patch::list(&engine).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].record.state,
        ce::engine::patch::PatchState::Prepared
    );
    let recovered = ce::engine::recovery::apply(
        &engine,
        ce::engine::recovery::RecoveryDomain::Patch,
        &listed[0].record.id,
    )
    .unwrap();
    assert_eq!(recovered.state, "restored");
    assert_eq!(backend.bytes(), vec![1, 2, 3, 4]);
}

#[test]
fn patch_preserves_each_cross_region_protection() {
    let state = tempfile::tempdir().unwrap();
    ce::state::configure(state.path());
    let backend =
        Arc::new(FakeBackend::new(72, 3012, vec![1, 2, 3, 4, 5, 6, 7, 8]).with_protection_split(4));
    let engine = engine_with(vec![backend.clone()]);
    process::attach_by_pid(&engine, 72).unwrap();
    let patch = ce::engine::patch::apply(
        &engine,
        ce::engine::patch::PatchRequest {
            address_expression: "0x1000".into(),
            expected_address: None,
            bytes: vec![9; 8],
        },
    )
    .unwrap();
    assert_eq!(patch.protections.len(), 2);
    assert_eq!(patch.protections[0].protection, MemoryProtection(0x02));
    assert_eq!(patch.protections[1].protection, MemoryProtection(0x20));
    assert_eq!(backend.protect_calls.load(Ordering::Acquire), 4);
    ce::engine::patch::restore(&engine, &patch.id, false).unwrap();
    assert_eq!(backend.bytes(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(backend.protect_calls.load(Ordering::Acquire), 8);
}
