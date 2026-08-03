//! Single-consumer Windows debug event loop.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use windows::Win32::Foundation::{CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, HANDLE};
use windows::Win32::System::Diagnostics::Debug::{
    ContinueDebugEvent, DebugActiveProcess, DebugActiveProcessStop, DebugBreakProcess,
    DebugSetProcessKillOnExit, WaitForDebugEvent, CREATE_PROCESS_DEBUG_EVENT,
    CREATE_THREAD_DEBUG_EVENT, DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT,
    EXIT_THREAD_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT, OUTPUT_DEBUG_STRING_EVENT, RIP_EVENT,
    UNLOAD_DLL_DEBUG_EVENT,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};

use crate::engine::debug::{
    ContinueDisposition, DebugEvent, DebugEventKind, DebugSessionBackend, SoftwareBreakpoint,
    ThreadArchitecture,
};

use super::software_breakpoint::SoftwareBreakpointManager;

const WAIT_SLICE_MS: u32 = 50;
const ATTACH_TIMEOUT: Duration = Duration::from_secs(10);
const DETACH_TIMEOUT: Duration = Duration::from_secs(5);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const HRESULT_SEM_TIMEOUT: i32 = 0x8007_0079u32 as i32;
const HRESULT_ACCESS_DENIED: i32 = 0x8007_0005u32 as i32;
const STATUS_BREAKPOINT: u32 = 0x8000_0003;

#[derive(Debug)]
enum WorkerCommand {
    Continue {
        event_id: u64,
        disposition: ContinueDisposition,
    },
    SetSoftwareBreakpoint {
        address: u64,
        reply: mpsc::SyncSender<std::result::Result<SoftwareBreakpoint, String>>,
    },
    RemoveSoftwareBreakpoint {
        address: u64,
        reply: mpsc::SyncSender<std::result::Result<(), String>>,
    },
    Detach,
}

#[derive(Debug)]
enum WorkerMessage {
    Event(DebugEvent),
    Error(String),
}

#[derive(Debug, Default)]
struct DebugHandles {
    process: Option<HANDLE>,
    threads: HashMap<u32, HANDLE>,
}

impl DebugHandles {
    fn capture(&mut self, raw: &DEBUG_EVENT) {
        unsafe {
            // SAFETY: the union member is selected from dwDebugEventCode.
            match raw.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let info = raw.u.CreateProcessInfo;
                    self.replace_process(info.hProcess);
                    self.replace_thread(raw.dwThreadId, info.hThread);
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    self.replace_thread(raw.dwThreadId, raw.u.CreateThread.hThread);
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    // The handle remains available while the exit event is
                    // stopped and is released after ContinueDebugEvent.
                }
                _ => {}
            }
        }
    }

    fn replace_process(&mut self, handle: HANDLE) {
        if let Some(previous) = self.process.replace(handle) {
            unsafe { close_if_valid(previous) };
        }
    }

    fn replace_thread(&mut self, thread_id: u32, handle: HANDLE) {
        if let Some(previous) = self.threads.insert(thread_id, handle) {
            unsafe { close_if_valid(previous) };
        }
    }

    fn process(&self) -> Result<HANDLE> {
        self.process
            .context("Debugger process handle is not available yet")
    }

    fn release_after(&mut self, event: &DebugEvent) {
        if matches!(event.kind, DebugEventKind::ThreadExited { .. }) {
            if let Some(handle) = self.threads.remove(&event.thread_id) {
                unsafe { close_if_valid(handle) };
            }
        }
    }
}

impl Drop for DebugHandles {
    fn drop(&mut self) {
        if let Some(handle) = self.process.take() {
            unsafe { close_if_valid(handle) };
        }
        for (_, handle) in self.threads.drain() {
            unsafe { close_if_valid(handle) };
        }
    }
}

#[derive(Debug)]
pub(super) struct WindowsDebugSessionBackend {
    command_tx: Sender<WorkerCommand>,
    event_rx: Mutex<Receiver<WorkerMessage>>,
    worker: Mutex<Option<JoinHandle<Result<()>>>>,
    detached: AtomicBool,
}

impl WindowsDebugSessionBackend {
    pub(super) fn attach(pid: u32, architecture: ThreadArchitecture) -> Result<Arc<Self>> {
        let (command_tx, command_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name(format!("ce-debug-{pid}"))
            .spawn(move || run_worker(pid, architecture, command_rx, event_tx, ready_tx))
            .context("Failed to start Windows debugger event loop")?;

        match ready_rx.recv_timeout(ATTACH_TIMEOUT) {
            Ok(Ok(())) => Ok(Arc::new(Self {
                command_tx,
                event_rx: Mutex::new(event_rx),
                worker: Mutex::new(Some(worker)),
                detached: AtomicBool::new(false),
            })),
            Ok(Err(error)) => {
                let _ = worker.join();
                bail!("{error}")
            }
            Err(RecvTimeoutError::Timeout) => {
                let _ = command_tx.send(WorkerCommand::Detach);
                let _ = worker.join();
                bail!("Timed out while attaching debugger to PID {pid}")
            }
            Err(RecvTimeoutError::Disconnected) => {
                let _ = worker.join();
                bail!("Debugger event loop exited before attach completed")
            }
        }
    }

    fn join_worker(&self) -> Result<()> {
        let worker = self
            .worker
            .lock()
            .map_err(|_| anyhow::anyhow!("Debugger worker lock is poisoned"))?
            .take();
        if let Some(worker) = worker {
            let result = worker
                .join()
                .map_err(|_| anyhow::anyhow!("Debugger event loop panicked"))?;
            result?;
        }
        Ok(())
    }
}

impl DebugSessionBackend for WindowsDebugSessionBackend {
    fn wait_event(&self, timeout: Duration) -> Result<Option<DebugEvent>> {
        let receiver = self
            .event_rx
            .lock()
            .map_err(|_| anyhow::anyhow!("Debugger event receiver lock is poisoned"))?;
        match receiver.recv_timeout(timeout) {
            Ok(WorkerMessage::Event(event)) => Ok(Some(event)),
            Ok(WorkerMessage::Error(error)) => bail!("{error}"),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => {
                bail!("Debugger event loop ended without a pending event")
            }
        }
    }

    fn continue_event(&self, event_id: u64, disposition: ContinueDisposition) -> Result<()> {
        if self.detached.load(Ordering::Acquire) {
            return Ok(());
        }
        self.command_tx
            .send(WorkerCommand::Continue {
                event_id,
                disposition,
            })
            .context("Debugger event loop is no longer accepting continue requests")
    }

    fn set_software_breakpoint(&self, address: u64) -> Result<SoftwareBreakpoint> {
        let (reply, response) = mpsc::sync_channel(1);
        self.command_tx
            .send(WorkerCommand::SetSoftwareBreakpoint { address, reply })
            .context("Debugger event loop is no longer accepting breakpoint requests")?;
        response
            .recv_timeout(COMMAND_TIMEOUT)
            .context("Timed out while setting software breakpoint")?
            .map_err(anyhow::Error::msg)
    }

    fn remove_software_breakpoint(&self, address: u64) -> Result<()> {
        let (reply, response) = mpsc::sync_channel(1);
        self.command_tx
            .send(WorkerCommand::RemoveSoftwareBreakpoint { address, reply })
            .context("Debugger event loop is no longer accepting breakpoint requests")?;
        response
            .recv_timeout(COMMAND_TIMEOUT)
            .context("Timed out while removing software breakpoint")?
            .map_err(anyhow::Error::msg)
    }

    fn detach(&self) -> Result<()> {
        if !self.detached.swap(true, Ordering::AcqRel) {
            let _ = self.command_tx.send(WorkerCommand::Detach);
        }
        self.join_worker()
    }
}

impl Drop for WindowsDebugSessionBackend {
    fn drop(&mut self) {
        if !self.detached.swap(true, Ordering::AcqRel) {
            let _ = self.command_tx.send(WorkerCommand::Detach);
        }
        if let Ok(worker) = self.worker.get_mut() {
            if let Some(worker) = worker.take() {
                let _ = worker.join();
            }
        }
    }
}

fn run_worker(
    pid: u32,
    architecture: ThreadArchitecture,
    command_rx: Receiver<WorkerCommand>,
    event_tx: Sender<WorkerMessage>,
    ready_tx: mpsc::SyncSender<std::result::Result<(), String>>,
) -> Result<()> {
    let mut handles = DebugHandles::default();
    let mut breakpoints = SoftwareBreakpointManager::default();
    if let Err(error) = unsafe {
        // SAFETY: PID belongs to the already-open, identity-checked target.
        DebugActiveProcess(pid)
    } {
        let _ = ready_tx.send(Err(format!("DebugActiveProcess({pid}) failed: {error}")));
        return Ok(());
    }
    if let Err(error) = unsafe {
        // SAFETY: this debugger thread now owns a live attachment. Keeping the
        // target alive if the debugger process exits is required policy.
        DebugSetProcessKillOnExit(false)
    } {
        let _ = ready_tx.send(Err(format!("DebugSetProcessKillOnExit failed: {error}")));
        let _ = detach_running(pid, architecture, &mut handles, &mut breakpoints);
        return Ok(());
    }
    if ready_tx.send(Ok(())).is_err() {
        detach_running(pid, architecture, &mut handles, &mut breakpoints)?;
        return Ok(());
    }

    let mut next_event_id = 1u64;
    let mut initial_breakpoint_pending = true;
    loop {
        match command_rx.try_recv() {
            Ok(WorkerCommand::Detach) | Err(TryRecvError::Disconnected) => {
                detach_running(pid, architecture, &mut handles, &mut breakpoints)?;
                return Ok(());
            }
            Ok(WorkerCommand::Continue { .. }) => {
                let _ = event_tx.send(WorkerMessage::Error(
                    "Received a continue request while no debug event was pending".into(),
                ));
            }
            Ok(WorkerCommand::SetSoftwareBreakpoint { address, reply }) => {
                let result = handles
                    .process()
                    .and_then(|process| breakpoints.set(process, address))
                    .map_err(|error| format!("{error:#}"));
                let _ = reply.send(result);
            }
            Ok(WorkerCommand::RemoveSoftwareBreakpoint { address, reply }) => {
                let result = handles
                    .process()
                    .and_then(|process| breakpoints.remove(process, address))
                    .map_err(|error| format!("{error:#}"));
                let _ = reply.send(result);
            }
            Err(TryRecvError::Empty) => {}
        }

        let mut raw = DEBUG_EVENT::default();
        if let Err(error) = unsafe {
            // SAFETY: raw is initialized writable storage and this is the sole
            // event consumer for the attachment.
            WaitForDebugEvent(&mut raw, WAIT_SLICE_MS)
        } {
            if error.code().0 == HRESULT_SEM_TIMEOUT {
                continue;
            }
            let _ = event_tx.send(WorkerMessage::Error(format!(
                "WaitForDebugEvent failed: {error}"
            )));
            let detach = detach_running(pid, architecture, &mut handles, &mut breakpoints);
            return match detach {
                Ok(()) => Err(error).context("WaitForDebugEvent failed"),
                Err(detach_error) => bail!(
                    "WaitForDebugEvent failed: {error}; debugger detach also failed: {detach_error:#}"
                ),
            };
        }

        handles.capture(&raw);
        let mut event = translate_event(raw, next_event_id, &mut initial_breakpoint_pending);
        next_event_id = next_event_id.saturating_add(1);
        if !event.is_process_exit() {
            let process = handles.process()?;
            let step_consumed = match breakpoints.finish_step(
                process,
                &handles.threads,
                architecture,
                &event,
            ) {
                Ok(consumed) => consumed,
                Err(error) => {
                    let _ = event_tx.send(WorkerMessage::Error(format!(
                        "Software breakpoint single-step recovery failed: {error:#}"
                    )));
                    let rollback =
                        breakpoints.rollback(process, &handles.threads, architecture, Some(&event));
                    let detach = detach_os(pid);
                    return match (rollback, detach) {
                        (Ok(()), Ok(())) => Err(error),
                        (rollback, detach) => bail!(
                            "single-step recovery failed: {error:#}; rollback: {rollback:?}; detach: {detach:?}"
                        ),
                    };
                }
            };
            if step_consumed {
                if let Err(error) = continue_os(&event, ContinueDisposition::Handled) {
                    let _ =
                        breakpoints.rollback(process, &handles.threads, architecture, Some(&event));
                    let _ = detach_os(pid);
                    return Err(error).context("Failed to continue internal single-step event");
                }
                handles.release_after(&event);
                continue;
            }
            breakpoints.classify(&mut event);
        }
        let is_process_exit = event.is_process_exit();
        let recommended = event.recommended_disposition;
        if event_tx.send(WorkerMessage::Event(event.clone())).is_err() {
            if is_process_exit {
                let _ = continue_os(&event, recommended);
            } else if matches!(event.kind, DebugEventKind::SoftwareBreakpoint { .. }) {
                if let Ok(process) = handles.process() {
                    breakpoints.rollback(process, &handles.threads, architecture, Some(&event))?;
                }
                continue_os(&event, ContinueDisposition::Handled)?;
                handles.release_after(&event);
                detach_running(pid, architecture, &mut handles, &mut breakpoints)?;
            } else {
                if let Ok(process) = handles.process() {
                    let _ =
                        breakpoints.rollback(process, &handles.threads, architecture, Some(&event));
                }
                detach_os(pid)?;
            }
            return Ok(());
        }

        loop {
            match command_rx.recv() {
                Ok(WorkerCommand::Continue {
                    event_id,
                    disposition,
                }) if event_id == event.id => {
                    if matches!(event.kind, DebugEventKind::SoftwareBreakpoint { .. }) {
                        let process = handles.process()?;
                        if let Err(error) =
                            breakpoints.begin_step(process, &handles.threads, architecture, &event)
                        {
                            let _ = event_tx.send(WorkerMessage::Error(format!(
                                "Failed to prepare software breakpoint event {}: {error:#}",
                                event.id
                            )));
                            let _ = breakpoints.rollback(
                                process,
                                &handles.threads,
                                architecture,
                                Some(&event),
                            );
                            continue_os(&event, ContinueDisposition::Handled)?;
                            handles.release_after(&event);
                            let detach =
                                detach_running(pid, architecture, &mut handles, &mut breakpoints);
                            return match detach {
                                Ok(()) => Err(error),
                                Err(detach_error) => bail!(
                                    "breakpoint recovery failed: {error:#}; debugger detach also failed: {detach_error:#}"
                                ),
                            };
                        }
                    }
                    if let Err(error) = continue_os(&event, disposition) {
                        let _ = event_tx.send(WorkerMessage::Error(format!(
                            "ContinueDebugEvent failed for event {}: {error:#}",
                            event.id
                        )));
                        let rollback = handles.process().and_then(|process| {
                            breakpoints.rollback(
                                process,
                                &handles.threads,
                                architecture,
                                Some(&event),
                            )
                        });
                        let detach = detach_os(pid);
                        return match detach {
                            Ok(()) if rollback.is_ok() => Err(error),
                            Err(detach_error) => bail!(
                                "continue failed: {error:#}; debugger detach also failed: {detach_error:#}"
                            ),
                            Ok(()) => bail!(
                                "continue failed: {error:#}; breakpoint rollback also failed: {rollback:?}"
                            ),
                        };
                    }
                    break;
                }
                Ok(WorkerCommand::Continue { event_id, .. }) => {
                    let _ = event_tx.send(WorkerMessage::Error(format!(
                        "Continue request for event {event_id} does not match pending event {}",
                        event.id
                    )));
                }
                Ok(WorkerCommand::SetSoftwareBreakpoint { address, reply }) => {
                    let result = handles
                        .process()
                        .and_then(|process| breakpoints.set(process, address))
                        .map_err(|error| format!("{error:#}"));
                    let _ = reply.send(result);
                }
                Ok(WorkerCommand::RemoveSoftwareBreakpoint { address, reply }) => {
                    let result = handles
                        .process()
                        .and_then(|process| breakpoints.remove(process, address))
                        .map_err(|error| format!("{error:#}"));
                    let _ = reply.send(result);
                }
                Ok(WorkerCommand::Detach) | Err(_) => {
                    if is_process_exit {
                        let _ = continue_os(&event, recommended);
                    } else if matches!(event.kind, DebugEventKind::SoftwareBreakpoint { .. }) {
                        if let Ok(process) = handles.process() {
                            breakpoints.rollback(
                                process,
                                &handles.threads,
                                architecture,
                                Some(&event),
                            )?;
                        }
                        continue_os(&event, ContinueDisposition::Handled)?;
                        handles.release_after(&event);
                        detach_running(pid, architecture, &mut handles, &mut breakpoints)?;
                    } else {
                        if let Ok(process) = handles.process() {
                            breakpoints.rollback(
                                process,
                                &handles.threads,
                                architecture,
                                Some(&event),
                            )?;
                        }
                        detach_os(pid)?;
                    }
                    return Ok(());
                }
            }
        }
        handles.release_after(&event);
        if is_process_exit {
            return Ok(());
        }
    }
}

fn continue_os(event: &DebugEvent, disposition: ContinueDisposition) -> Result<()> {
    let status = match disposition {
        ContinueDisposition::Handled => DBG_CONTINUE,
        ContinueDisposition::NotHandled => DBG_EXCEPTION_NOT_HANDLED,
    };
    unsafe {
        // SAFETY: this is called by the sole event consumer exactly once for
        // the currently pending process/thread event pair.
        ContinueDebugEvent(event.process_id, event.thread_id, status)
    }
    .context("ContinueDebugEvent failed")
}

fn detach_os(pid: u32) -> Result<()> {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match unsafe {
            // SAFETY: the worker owns the attachment and calls this while the
            // debuggee is stopped in a pending debug event.
            DebugActiveProcessStop(pid)
        } {
            Ok(()) => return Ok(()),
            Err(error) if error.code().0 == HRESULT_ACCESS_DENIED && Instant::now() < deadline => {
                // A just-delivered remote break can briefly race the kernel's
                // detach eligibility. Keep the debuggee stopped and retry the
                // idempotent stop call within a strict bound.
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("DebugActiveProcessStop({pid}) failed"));
            }
        }
    }
}

/// DebugActiveProcessStop is reliable while the debuggee is stopped in a
/// debug event. Request a private breakpoint when detach begins while running,
/// then consume intermediate bookkeeping events until that stop is reached.
fn detach_running(
    pid: u32,
    architecture: ThreadArchitecture,
    handles: &mut DebugHandles,
    breakpoints: &mut SoftwareBreakpointManager,
) -> Result<()> {
    let process = unsafe {
        // SAFETY: PID belongs to the identity-checked target. The returned
        // handle is closed below before this function can return.
        OpenProcess(PROCESS_ALL_ACCESS, false, pid)
    }
    .with_context(|| format!("Failed to open PID {pid} for debugger detach"))?;
    let break_result = unsafe {
        // SAFETY: process is a live handle with the access required by
        // DebugBreakProcess.
        DebugBreakProcess(process)
    };
    unsafe {
        // SAFETY: process is uniquely owned by this function.
        CloseHandle(process)
    }
    .context("Failed to close debugger detach process handle")?;
    break_result.context("DebugBreakProcess failed during debugger detach")?;

    let deadline = Instant::now() + DETACH_TIMEOUT;
    let mut event_id = u64::MAX / 2;
    let mut no_initial_breakpoint = false;
    while Instant::now() < deadline {
        let mut raw = DEBUG_EVENT::default();
        if let Err(error) = unsafe {
            // SAFETY: this remains the sole event consumer and raw is valid
            // writable storage.
            WaitForDebugEvent(&mut raw, WAIT_SLICE_MS)
        } {
            if error.code().0 == HRESULT_SEM_TIMEOUT {
                continue;
            }
            return Err(error).context("WaitForDebugEvent failed during debugger detach");
        }
        handles.capture(&raw);
        let mut event = translate_event(raw, event_id, &mut no_initial_breakpoint);
        event_id = event_id.saturating_add(1);
        if !event.is_process_exit() {
            if let Ok(debug_process) = handles.process() {
                if breakpoints.finish_step(debug_process, &handles.threads, architecture, &event)? {
                    breakpoints.rollback(debug_process, &handles.threads, architecture, None)?;
                    continue_os(&event, ContinueDisposition::Handled)?;
                    handles.release_after(&event);
                    continue;
                }
                breakpoints.classify(&mut event);
            }
        }
        match &event.kind {
            DebugEventKind::SoftwareBreakpoint { .. } => {
                if let Ok(debug_process) = handles.process() {
                    breakpoints.rollback(
                        debug_process,
                        &handles.threads,
                        architecture,
                        Some(&event),
                    )?;
                }
                continue_os(&event, ContinueDisposition::Handled)?;
                handles.release_after(&event);
            }
            DebugEventKind::Exception {
                code: STATUS_BREAKPOINT,
                ..
            } => {
                if let Ok(debug_process) = handles.process() {
                    breakpoints.rollback(debug_process, &handles.threads, architecture, None)?;
                }
                return detach_os(pid);
            }
            DebugEventKind::ProcessExited { .. } => {
                continue_os(&event, ContinueDisposition::Handled)?;
                return Ok(());
            }
            _ => {
                continue_os(&event, event.recommended_disposition)?;
                handles.release_after(&event);
            }
        }
    }
    bail!("Timed out waiting for the debugger detach breakpoint for PID {pid}")
}

fn translate_event(raw: DEBUG_EVENT, id: u64, initial_breakpoint_pending: &mut bool) -> DebugEvent {
    let kind = unsafe {
        // SAFETY: the selected union member is determined by dwDebugEventCode.
        match raw.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                let info = raw.u.CreateProcessInfo;
                close_if_valid(info.hFile);
                DebugEventKind::ProcessCreated {
                    image_base: info.lpBaseOfImage as usize as u64,
                    start_address: routine_address(info.lpStartAddress),
                }
            }
            EXIT_PROCESS_DEBUG_EVENT => DebugEventKind::ProcessExited {
                exit_code: raw.u.ExitProcess.dwExitCode,
            },
            CREATE_THREAD_DEBUG_EVENT => {
                let info = raw.u.CreateThread;
                DebugEventKind::ThreadCreated {
                    start_address: routine_address(info.lpStartAddress),
                    thread_local_base: info.lpThreadLocalBase as usize as u64,
                }
            }
            EXIT_THREAD_DEBUG_EVENT => DebugEventKind::ThreadExited {
                exit_code: raw.u.ExitThread.dwExitCode,
            },
            LOAD_DLL_DEBUG_EVENT => {
                let info = raw.u.LoadDll;
                close_if_valid(info.hFile);
                DebugEventKind::ModuleLoaded {
                    base: info.lpBaseOfDll as usize as u64,
                }
            }
            UNLOAD_DLL_DEBUG_EVENT => DebugEventKind::ModuleUnloaded {
                base: raw.u.UnloadDll.lpBaseOfDll as usize as u64,
            },
            EXCEPTION_DEBUG_EVENT => {
                let info = raw.u.Exception;
                let record = info.ExceptionRecord;
                let count = usize::try_from(record.NumberParameters)
                    .unwrap_or(record.ExceptionInformation.len())
                    .min(record.ExceptionInformation.len());
                DebugEventKind::Exception {
                    code: record.ExceptionCode.0 as u32,
                    address: record.ExceptionAddress as usize as u64,
                    first_chance: info.dwFirstChance != 0,
                    flags: record.ExceptionFlags,
                    parameters: record.ExceptionInformation[..count]
                        .iter()
                        .map(|value| *value as u64)
                        .collect(),
                }
            }
            OUTPUT_DEBUG_STRING_EVENT => {
                let info = raw.u.DebugString;
                DebugEventKind::DebugString {
                    address: info.lpDebugStringData.0 as usize as u64,
                    length: info.nDebugStringLength,
                    unicode: info.fUnicode != 0,
                }
            }
            RIP_EVENT => DebugEventKind::Rip {
                error: raw.u.RipInfo.dwError,
                kind: raw.u.RipInfo.dwType.0,
            },
            other => DebugEventKind::Unknown { code: other.0 },
        }
    };
    let recommended_disposition = match &kind {
        DebugEventKind::Exception { code, .. }
            if *code == STATUS_BREAKPOINT && *initial_breakpoint_pending =>
        {
            *initial_breakpoint_pending = false;
            ContinueDisposition::Handled
        }
        DebugEventKind::Exception { .. } => ContinueDisposition::NotHandled,
        _ => ContinueDisposition::Handled,
    };
    DebugEvent {
        id,
        process_id: raw.dwProcessId,
        thread_id: raw.dwThreadId,
        kind,
        recommended_disposition,
    }
}

unsafe fn close_if_valid(handle: HANDLE) {
    if !handle.is_invalid() {
        // SAFETY: ownership of handles delivered by these debug events belongs
        // to the debugger, and each is translated exactly once.
        let _ = unsafe { CloseHandle(handle) };
    }
}

fn routine_address(routine: windows::Win32::System::Threading::LPTHREAD_START_ROUTINE) -> u64 {
    routine.map(|address| address as usize as u64).unwrap_or(0)
}
