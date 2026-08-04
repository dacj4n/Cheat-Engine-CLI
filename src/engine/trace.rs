//! Finite debugger-backed trace workflows.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::backend::{BackendModule, MemoryProtection, ProtectionRegion};
use crate::engine::debug::{
    is_breakpoint_exception, is_guard_page_exception, is_single_step_exception, DebugEventKind,
    DebugSessionState, HardwareWatchpointAccess, SuspendedThread, ThreadBackend, ThreadContext,
    ThreadHardwareWatchpoint,
};
use crate::engine::Session;

const WAIT_SLICE: Duration = Duration::from_millis(100);
const MAX_TRACE_HITS: u64 = 10_000;
const MAX_TRACE_TIMEOUT: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteTraceHit {
    pub sequence: u64,
    pub elapsed_ms: u64,
    pub thread_id: u32,
    pub instruction_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<TraceModule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<TraceContext>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceModule {
    pub name: String,
    pub path: String,
    pub base_address: String,
    pub offset: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceContext {
    pub architecture: crate::engine::debug::ThreadArchitecture,
    pub instruction_pointer: String,
    pub stack_pointer: String,
    pub frame_pointer: String,
    pub flags: String,
    pub rax: String,
    pub rbx: String,
    pub rcx: String,
    pub rdx: String,
    pub rsi: String,
    pub rdi: String,
    pub r8: String,
    pub r9: String,
    pub r10: String,
    pub r11: String,
    pub r12: String,
    pub r13: String,
    pub r14: String,
    pub r15: String,
}

impl From<&ThreadContext> for TraceContext {
    fn from(context: &ThreadContext) -> Self {
        let hex = |value| format!("0x{value:X}");
        Self {
            architecture: context.architecture,
            instruction_pointer: hex(context.instruction_pointer),
            stack_pointer: hex(context.stack_pointer),
            frame_pointer: hex(context.frame_pointer),
            flags: hex(context.flags),
            rax: hex(context.rax),
            rbx: hex(context.rbx),
            rcx: hex(context.rcx),
            rdx: hex(context.rdx),
            rsi: hex(context.rsi),
            rdi: hex(context.rdi),
            r8: hex(context.r8),
            r9: hex(context.r9),
            r10: hex(context.r10),
            r11: hex(context.r11),
            r12: hex(context.r12),
            r13: hex(context.r13),
            r14: hex(context.r14),
            r15: hex(context.r15),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteTraceResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub pid: u32,
    pub address: String,
    pub requested_hits: u64,
    pub captured_hits: u64,
    pub timed_out: bool,
    pub target_exited: bool,
    pub duration_ms: u64,
    pub hits: Vec<ExecuteTraceHit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataTraceAccess {
    Writes,
    Accesses,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DataTraceBackend {
    #[default]
    Hardware,
    Guard,
}

impl DataTraceBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Guard => "guard",
        }
    }
}

impl DataTraceAccess {
    fn hardware_access(self) -> HardwareWatchpointAccess {
        match self {
            Self::Writes => HardwareWatchpointAccess::Write,
            Self::Accesses => HardwareWatchpointAccess::ReadWrite,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataTraceHit {
    pub sequence: u64,
    pub elapsed_ms: u64,
    pub thread_id: u32,
    pub accessed_address: String,
    pub instruction_address: Option<String>,
    pub next_instruction_address: String,
    pub instruction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<TraceModule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<TraceContext>,
    pub memory: Option<DataTraceMemory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataTraceMemory {
    pub effective_address: String,
    pub size: u32,
    pub access: String,
    pub base_register: Option<String>,
    pub base_value: Option<String>,
    pub index_register: Option<String>,
    pub index_value: Option<String>,
    pub scale: u32,
    pub displacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataTraceResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub pid: u32,
    pub access: DataTraceAccess,
    #[serde(default)]
    pub backend: DataTraceBackend,
    pub address: String,
    pub size: u32,
    pub requested_hits: u64,
    pub captured_hits: u64,
    pub timed_out: bool,
    pub target_exited: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub hits: Vec<DataTraceHit>,
}

pub fn execute(
    session: &Session,
    address: u64,
    requested_hits: u64,
    timeout: Duration,
) -> Result<ExecuteTraceResult> {
    if requested_hits == 0 {
        bail!("Trace hit count must be greater than zero");
    }
    if requested_hits > MAX_TRACE_HITS {
        bail!("Trace hit count must not exceed {MAX_TRACE_HITS}");
    }
    if timeout.is_zero() {
        bail!("Trace timeout must be greater than zero");
    }
    if timeout > MAX_TRACE_TIMEOUT {
        bail!("Trace timeout must not exceed 3600000 milliseconds");
    }

    session.start_debugger()?;
    let result = execute_attached(session, address, requested_hits, timeout);
    let cleanup = session.stop_debugger();
    match (result, cleanup) {
        (Ok(result), Ok(())) => Ok(result),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup_error)) => {
            Err(cleanup_error).context("Trace completed but debugger cleanup failed")
        }
        (Err(error), Err(cleanup_error)) => {
            bail!("trace failed: {error:#}; debugger cleanup also failed: {cleanup_error:#}")
        }
    }
}

fn execute_attached(
    session: &Session,
    address: u64,
    requested_hits: u64,
    timeout: Duration,
) -> Result<ExecuteTraceResult> {
    let started = Instant::now();
    let deadline = started
        .checked_add(timeout)
        .context("Trace timeout exceeds the supported monotonic clock range")?;
    let interrupt_generation = crate::interrupt::generation();
    let mut target_exited = false;
    let mut startup_complete = false;
    let modules = session.target().backend().modules().unwrap_or_default();

    while Instant::now() < deadline && !startup_complete {
        check_cancelled(interrupt_generation)?;
        let Some(pending) = session.next_debug_event(wait_duration(deadline))? else {
            continue;
        };
        match pending.event().kind {
            DebugEventKind::Exception { code, .. } if is_breakpoint_exception(code) => {
                startup_complete = true
            }
            DebugEventKind::ProcessExited { .. } => target_exited = true,
            _ => {}
        }
        pending.continue_recommended()?;
        if target_exited {
            break;
        }
    }

    let mut hits = Vec::new();
    if startup_complete && !target_exited && Instant::now() < deadline {
        session.set_software_breakpoint(address)?;
        while (hits.len() as u64) < requested_hits && Instant::now() < deadline {
            check_cancelled(interrupt_generation)?;
            let Some(pending) = session.next_debug_event(wait_duration(deadline))? else {
                continue;
            };
            match pending.event().kind {
                DebugEventKind::SoftwareBreakpoint {
                    address: hit_address,
                    ..
                } if hit_address == address => {
                    let mut context = thread_context(session, pending.event().thread_id)?;
                    // Windows reports the architectural context after executing INT3,
                    // while the public software-breakpoint event already identifies
                    // the logical instruction that will be resumed.
                    context.instruction_pointer = hit_address;
                    hits.push(ExecuteTraceHit {
                        sequence: hits.len() as u64 + 1,
                        elapsed_ms: elapsed_ms(started),
                        thread_id: pending.event().thread_id,
                        instruction_address: format!("0x{hit_address:X}"),
                        module: trace_module(&modules, hit_address),
                        context: Some(TraceContext::from(&context)),
                    });
                }
                DebugEventKind::ProcessExited { .. } => target_exited = true,
                _ => {}
            }
            pending.continue_recommended()?;
            if target_exited {
                break;
            }
        }
        if !target_exited && session.debugger_state()? == Some(DebugSessionState::Running) {
            session.remove_software_breakpoint(address)?;
        }
    }

    let captured_hits = hits.len() as u64;
    Ok(ExecuteTraceResult {
        trace_id: None,
        pid: session.target().info().pid,
        address: format!("0x{address:X}"),
        requested_hits,
        captured_hits,
        timed_out: !target_exited && captured_hits < requested_hits,
        target_exited,
        duration_ms: elapsed_ms(started),
        hits,
    })
}

pub fn data(
    session: &Session,
    access: DataTraceAccess,
    address: u64,
    size: u32,
    backend: DataTraceBackend,
    requested_hits: u64,
    timeout: Duration,
) -> Result<DataTraceResult> {
    validate_trace_limits(requested_hits, timeout)?;
    validate_data_trace(session, address, size, backend)?;

    session.start_debugger()?;
    let result = match backend {
        DataTraceBackend::Hardware => {
            hardware_data_attached(session, access, address, size, requested_hits, timeout)
        }
        DataTraceBackend::Guard => {
            guard_data_attached(session, access, address, size, requested_hits, timeout)
        }
    };
    let debugger_cleanup = session.stop_debugger();
    match (result, debugger_cleanup) {
        (Ok(result), Ok(())) => Ok(result),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup_error)) => {
            Err(cleanup_error).context("Data trace completed but debugger cleanup failed")
        }
        (Err(error), Err(cleanup_error)) => {
            bail!("data trace failed: {error:#}; debugger cleanup also failed: {cleanup_error:#}")
        }
    }
}

fn hardware_data_attached(
    session: &Session,
    access: DataTraceAccess,
    address: u64,
    size: u32,
    requested_hits: u64,
    timeout: Duration,
) -> Result<DataTraceResult> {
    let started = Instant::now();
    let deadline = started
        .checked_add(timeout)
        .context("Trace timeout exceeds the supported monotonic clock range")?;
    let interrupt_generation = crate::interrupt::generation();
    let mut target_exited = false;
    let startup_complete =
        consume_debugger_startup(session, deadline, interrupt_generation, &mut target_exited)?;
    let hardware_size = u8::try_from(size).context("Hardware watchpoint size exceeds 8 bytes")?;
    let mut watchpoints =
        HardwareWatchpointSet::new(address, access.hardware_access(), hardware_size);
    let mut hits = Vec::new();
    let modules = session.target().backend().modules().unwrap_or_default();

    let capture_result = (|| -> Result<()> {
        if !startup_complete || target_exited || Instant::now() >= deadline {
            return Ok(());
        }
        watchpoints.sync_threads(session)?;
        while (hits.len() as u64) < requested_hits && Instant::now() < deadline {
            check_cancelled(interrupt_generation)?;
            let Some(pending) = session.next_debug_event(wait_duration(deadline))? else {
                continue;
            };
            let thread_id = pending.event().thread_id;
            let mut hit_disposition = None;
            match pending.event().kind {
                DebugEventKind::ThreadCreated { .. } => watchpoints.sync_threads(session)?,
                DebugEventKind::ThreadExited { .. } => watchpoints.forget_thread(thread_id),
                DebugEventKind::Exception { code, .. } if is_single_step_exception(code) => {
                    if let Some(hit) = watchpoints.take_hit(thread_id)? {
                        let context = hit.context;
                        let resolved =
                            resolve_accessing_instruction(session, &context, address, size, access);
                        let instruction_address = resolved
                            .as_ref()
                            .map_or(context.instruction_pointer, |instruction| {
                                instruction.address
                            });
                        hits.push(DataTraceHit {
                            sequence: hits.len() as u64 + 1,
                            elapsed_ms: elapsed_ms(started),
                            thread_id,
                            accessed_address: format!("0x{address:X}"),
                            instruction_address: resolved
                                .as_ref()
                                .map(|instruction| format!("0x{:X}", instruction.address)),
                            next_instruction_address: format!(
                                "0x{:X}",
                                context.instruction_pointer
                            ),
                            instruction: resolved
                                .as_ref()
                                .map(|instruction| instruction.text.clone()),
                            module: trace_module(&modules, instruction_address),
                            context: Some(TraceContext::from(&context)),
                            memory: resolved.map(|instruction| instruction.memory),
                        });
                        hit_disposition = Some(hit.disposition);
                    }
                }
                DebugEventKind::ProcessExited { .. } => target_exited = true,
                _ => {}
            }
            if let Some(disposition) = hit_disposition {
                if (hits.len() as u64) < requested_hits {
                    pending.continue_with(disposition)?;
                    continue;
                }
                // Keep the process stopped at the final debug event while DR0-DR7
                // are restored. Continuing first would leave a race in which an
                // access watchpoint can fire again before cleanup reaches its thread.
                let cleanup = watchpoints.cleanup();
                pending.continue_with(disposition)?;
                cleanup?;
                break;
            }
            pending.continue_recommended()?;
            if target_exited {
                break;
            }
        }
        Ok(())
    })();

    let watchpoint_cleanup = if target_exited {
        Ok(())
    } else {
        watchpoints.cleanup()
    };
    match (capture_result, watchpoint_cleanup) {
        (Err(error), Ok(())) => return Err(error),
        (Ok(()), Err(cleanup_error)) => {
            return Err(cleanup_error).context("Hardware watchpoint cleanup failed")
        }
        (Err(error), Err(cleanup_error)) => bail!(
            "data trace capture failed: {error:#}; hardware watchpoint cleanup also failed: {cleanup_error:#}"
        ),
        (Ok(()), Ok(())) => {}
    }

    let captured_hits = hits.len() as u64;
    Ok(DataTraceResult {
        trace_id: None,
        pid: session.target().info().pid,
        access,
        backend: DataTraceBackend::Hardware,
        address: format!("0x{address:X}"),
        size,
        requested_hits,
        captured_hits,
        timed_out: !target_exited && captured_hits < requested_hits,
        target_exited,
        duration_ms: elapsed_ms(started),
        warnings: Vec::new(),
        hits,
    })
}

const PAGE_GUARD_FLAG: u32 = 0x100;
const PAGE_NOACCESS_FLAG: u32 = 0x01;
const WINDOWS_PAGE_SIZE: u64 = 4096;

fn guard_data_attached(
    session: &Session,
    access: DataTraceAccess,
    address: u64,
    size: u32,
    requested_hits: u64,
    timeout: Duration,
) -> Result<DataTraceResult> {
    let started = Instant::now();
    let deadline = started
        .checked_add(timeout)
        .context("Trace timeout exceeds the supported monotonic clock range")?;
    let interrupt_generation = crate::interrupt::generation();
    let mut target_exited = false;
    let startup_complete =
        consume_debugger_startup(session, deadline, interrupt_generation, &mut target_exited)?;
    if !startup_complete || target_exited || Instant::now() >= deadline {
        return Ok(DataTraceResult {
            trace_id: None,
            pid: session.target().info().pid,
            access,
            backend: DataTraceBackend::Guard,
            address: format!("0x{address:X}"),
            size,
            requested_hits,
            captured_hits: 0,
            timed_out: !target_exited,
            target_exited,
            duration_ms: elapsed_ms(started),
            warnings: guard_warnings(),
            hits: Vec::new(),
        });
    }
    let modules = session.target().backend().modules().unwrap_or_default();
    let mut pages = GuardPageSet::install(session, address, size)?;
    let mut hits = Vec::new();
    let mut pending_step: Option<PendingGuardStep> = None;

    let capture_result = (|| -> Result<()> {
        loop {
            if pending_step.is_none() {
                check_cancelled(interrupt_generation)?;
                if hits.len() as u64 >= requested_hits || Instant::now() >= deadline {
                    break;
                }
            }
            let wait = if pending_step.is_some() {
                WAIT_SLICE
            } else {
                wait_duration(deadline)
            };
            let Some(pending) = session.next_debug_event(wait)? else {
                continue;
            };
            let thread_id = pending.event().thread_id;
            let mut disposition = None;
            match &pending.event().kind {
                DebugEventKind::Exception { code, .. }
                    if is_single_step_exception(*code)
                        && pending_step
                            .as_ref()
                            .is_some_and(|step| step.thread_id == thread_id) =>
                {
                    let step = pending_step.take().expect("pending guard step exists");
                    disposition = Some(step.finish(session, &mut pages)?);
                }
                DebugEventKind::Exception {
                    code, parameters, ..
                } if is_guard_page_exception(*code) => {
                    let exception_access = parameters.first().copied();
                    let accessed_address = parameters.get(1).copied();
                    if let Some(accessed_address) = accessed_address {
                        if pages.contains(accessed_address) {
                            let thread = thread_backend(session, thread_id)?;
                            let context = thread.context()?;
                            let resolved =
                                resolve_guard_instruction(session, &context, address, size, access);
                            let requested_access = guard_access_matches(exception_access, access);
                            let overlaps = resolved.is_some()
                                || ranges_intersect(accessed_address, 1, address, u64::from(size));
                            let step = PendingGuardStep::begin(session, thread, thread_id)?;
                            pending_step = Some(step);
                            if requested_access && overlaps {
                                let instruction_address = resolved
                                    .as_ref()
                                    .map_or(context.instruction_pointer, |instruction| {
                                        instruction.address
                                    });
                                let next_instruction_address = resolved
                                    .as_ref()
                                    .map_or(context.instruction_pointer, |instruction| {
                                        instruction.next_address
                                    });
                                hits.push(DataTraceHit {
                                    sequence: hits.len() as u64 + 1,
                                    elapsed_ms: elapsed_ms(started),
                                    thread_id,
                                    accessed_address: format!("0x{accessed_address:X}"),
                                    instruction_address: Some(format!("0x{instruction_address:X}")),
                                    next_instruction_address: format!(
                                        "0x{next_instruction_address:X}"
                                    ),
                                    instruction: resolved
                                        .as_ref()
                                        .map(|instruction| instruction.text.clone()),
                                    module: trace_module(&modules, instruction_address),
                                    context: Some(TraceContext::from(&context)),
                                    memory: resolved.map(|instruction| instruction.memory),
                                });
                            }
                            disposition = Some(crate::engine::debug::ContinueDisposition::Handled);
                        }
                    }
                }
                DebugEventKind::ProcessExited { .. } => target_exited = true,
                _ => {}
            }
            if let Some(disposition) = disposition {
                pending.continue_with(disposition)?;
            } else {
                pending.continue_recommended()?;
            }
            if target_exited {
                break;
            }
        }
        Ok(())
    })();

    let step_cleanup = if target_exited {
        Ok(())
    } else if let Some(step) = pending_step.take() {
        step.cleanup(session)
    } else {
        Ok(())
    };
    let page_cleanup = if target_exited {
        Ok(())
    } else {
        pages.cleanup(session)
    };
    combine_guard_results(capture_result, step_cleanup, page_cleanup)?;

    let captured_hits = hits.len() as u64;
    Ok(DataTraceResult {
        trace_id: None,
        pid: session.target().info().pid,
        access,
        backend: DataTraceBackend::Guard,
        address: format!("0x{address:X}"),
        size,
        requested_hits,
        captured_hits,
        timed_out: !target_exited && captured_hits < requested_hits,
        target_exited,
        duration_ms: elapsed_ms(started),
        warnings: guard_warnings(),
        hits,
    })
}

fn guard_warnings() -> Vec<String> {
    vec![
        "PAGE_GUARD is page-granular; unrelated accesses on shared pages are single-stepped and can reduce target performance".into(),
        "Peer threads are suspended on a best-effort basis while guards are re-armed; accesses from a thread Windows refuses to suspend can be missed".into(),
    ]
}

fn guard_access_matches(exception_access: Option<u64>, requested: DataTraceAccess) -> bool {
    match requested {
        DataTraceAccess::Writes => exception_access == Some(1),
        DataTraceAccess::Accesses => matches!(exception_access, Some(0 | 1)),
    }
}

fn combine_guard_results(
    capture: Result<()>,
    step_cleanup: Result<()>,
    page_cleanup: Result<()>,
) -> Result<()> {
    if step_cleanup.is_ok() && page_cleanup.is_ok() {
        return capture;
    }
    let mut errors = Vec::new();
    if let Err(error) = capture {
        errors.push(format!("capture: {error:#}"));
    }
    if let Err(error) = step_cleanup {
        errors.push(format!("single-step cleanup: {error:#}"));
    }
    if let Err(error) = page_cleanup {
        errors.push(format!("page protection cleanup: {error:#}"));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("guard-page trace failed: {}", errors.join("; "))
    }
}

struct GuardPageSet {
    regions: Vec<ProtectionRegion>,
    start: u64,
    end: u64,
    active: bool,
}

impl GuardPageSet {
    fn install(session: &Session, address: u64, size: u32) -> Result<Self> {
        let start = address & !(WINDOWS_PAGE_SIZE - 1);
        let requested_end = address
            .checked_add(u64::from(size))
            .context("Guard-page trace range overflow")?;
        let end = requested_end
            .checked_add(WINDOWS_PAGE_SIZE - 1)
            .context("Guard-page alignment overflow")?
            & !(WINDOWS_PAGE_SIZE - 1);
        let span = usize::try_from(end - start).context("Guard-page span exceeds host range")?;
        let target = session.target();
        let regions = target.backend().protection_regions(start, span)?;
        if regions
            .iter()
            .any(|region| region.protection.0 & (PAGE_GUARD_FLAG | PAGE_NOACCESS_FLAG) != 0)
        {
            bail!("Guard-page trace refuses PAGE_NOACCESS or pre-existing PAGE_GUARD ownership");
        }
        let mut installed: Vec<ProtectionRegion> = Vec::new();
        for region in &regions {
            let result = target.backend().protect(
                region.start,
                usize::try_from(region.size)?,
                MemoryProtection(region.protection.0 | PAGE_GUARD_FLAG),
            );
            if let Err(error) = result {
                for rollback in installed.iter().rev() {
                    let _ = target.backend().protect(
                        rollback.start,
                        usize::try_from(rollback.size).unwrap_or(0),
                        rollback.protection,
                    );
                }
                return Err(error).context("Failed to install guard-page trace protection");
            }
            installed.push(*region);
        }
        Ok(Self {
            regions,
            start,
            end,
            active: true,
        })
    }

    fn contains(&self, address: u64) -> bool {
        address >= self.start && address < self.end
    }

    fn rearm(&mut self, session: &Session) -> Result<()> {
        let target = session.target();
        for region in &self.regions {
            target.backend().protect(
                region.start,
                usize::try_from(region.size)?,
                MemoryProtection(region.protection.0 | PAGE_GUARD_FLAG),
            )?;
        }
        Ok(())
    }

    fn cleanup(&mut self, session: &Session) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        let target = session.target();
        let mut errors = Vec::new();
        for region in &self.regions {
            if let Err(error) = target.backend().protect(
                region.start,
                usize::try_from(region.size)?,
                region.protection,
            ) {
                errors.push(format!("0x{:X}: {error:#}", region.start));
            }
        }
        self.active = false;
        if errors.is_empty() {
            Ok(())
        } else {
            bail!("Could not restore all guard pages: {}", errors.join("; "))
        }
    }
}

struct PendingGuardStep {
    thread_id: u32,
    thread: Arc<dyn ThreadBackend>,
    previous_trap_flag: bool,
    peers: Vec<SuspendedThread>,
}

impl PendingGuardStep {
    fn begin(session: &Session, thread: Arc<dyn ThreadBackend>, thread_id: u32) -> Result<Self> {
        let target = session.target();
        let debug = target
            .backend()
            .debug_backend()
            .context("The active process backend does not support guard-page tracing")?;
        let mut peers = Vec::new();
        for candidate in debug.threads()? {
            if candidate.id() == thread_id {
                continue;
            }
            match SuspendedThread::acquire(Arc::clone(&candidate)) {
                Ok(peer) => peers.push(peer),
                // Threads can remain STILL_ACTIVE while Windows is already
                // tearing them down and rejecting SuspendThread. Isolation is
                // therefore best-effort and reported as a public guard warning.
                Err(_) => continue,
            }
        }
        let previous_trap_flag = match thread.set_trap_flag(true) {
            Ok(previous) => previous,
            Err(error) => {
                resume_peers(peers)?;
                return Err(error).context("Failed to arm guard-page single-step");
            }
        };
        Ok(Self {
            thread_id,
            thread,
            previous_trap_flag,
            peers,
        })
    }

    fn finish(
        mut self,
        _session: &Session,
        pages: &mut GuardPageSet,
    ) -> Result<crate::engine::debug::ContinueDisposition> {
        self.thread.set_trap_flag(self.previous_trap_flag)?;
        // The caller re-arms before resuming peers, so no other target thread can
        // access an unguarded page during the one-instruction window.
        pages.rearm(_session)?;
        resume_peers(std::mem::take(&mut self.peers))?;
        Ok(if self.previous_trap_flag {
            crate::engine::debug::ContinueDisposition::NotHandled
        } else {
            crate::engine::debug::ContinueDisposition::Handled
        })
    }

    fn cleanup(mut self, _session: &Session) -> Result<()> {
        let suspended = SuspendedThread::acquire(Arc::clone(&self.thread))?;
        suspended.set_trap_flag(self.previous_trap_flag)?;
        suspended.resume()?;
        resume_peers(std::mem::take(&mut self.peers))
    }
}

fn resume_peers(peers: Vec<SuspendedThread>) -> Result<()> {
    let mut errors = Vec::new();
    for peer in peers {
        let id = peer.id();
        if let Err(error) = peer.resume() {
            errors.push(format!("thread {id}: {error:#}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!(
            "Could not resume guard-page peer threads: {}",
            errors.join("; ")
        )
    }
}

fn thread_backend(session: &Session, thread_id: u32) -> Result<Arc<dyn ThreadBackend>> {
    let target = session.target();
    let backend = target
        .backend()
        .debug_backend()
        .context("The active process backend does not support thread contexts")?;
    backend
        .threads()?
        .into_iter()
        .find(|thread| thread.id() == thread_id)
        .with_context(|| format!("Debug event thread {thread_id} is no longer available"))
}

fn thread_context(session: &Session, thread_id: u32) -> Result<ThreadContext> {
    let target = session.target();
    let backend = target
        .backend()
        .debug_backend()
        .context("The active process backend does not support thread contexts")?;
    let thread = backend
        .threads()?
        .into_iter()
        .find(|thread| thread.id() == thread_id)
        .with_context(|| format!("Debug event thread {thread_id} is no longer available"))?;
    thread.context()
}

fn trace_module(modules: &[BackendModule], address: u64) -> Option<TraceModule> {
    modules.iter().find_map(|module| {
        let end = module.base.checked_add(module.size)?;
        (address >= module.base && address < end).then(|| TraceModule {
            name: std::path::Path::new(&module.path)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(&module.path)
                .to_string(),
            path: module.path.clone(),
            base_address: format!("0x{:X}", module.base),
            offset: format!("0x{:X}", address - module.base),
        })
    })
}

fn consume_debugger_startup(
    session: &Session,
    deadline: Instant,
    interrupt_generation: u64,
    target_exited: &mut bool,
) -> Result<bool> {
    while Instant::now() < deadline {
        check_cancelled(interrupt_generation)?;
        let Some(pending) = session.next_debug_event(wait_duration(deadline))? else {
            continue;
        };
        let startup_complete = matches!(
            pending.event().kind,
            DebugEventKind::Exception { code, .. } if is_breakpoint_exception(code)
        );
        if matches!(pending.event().kind, DebugEventKind::ProcessExited { .. }) {
            *target_exited = true;
        }
        pending.continue_recommended()?;
        if startup_complete || *target_exited {
            return Ok(startup_complete);
        }
    }
    Ok(false)
}

#[derive(Debug)]
struct InstalledThreadWatchpoint {
    thread: Arc<dyn ThreadBackend>,
    watchpoint: ThreadHardwareWatchpoint,
}

struct HardwareWatchpointHit {
    context: ThreadContext,
    disposition: crate::engine::debug::ContinueDisposition,
}

#[derive(Debug)]
struct HardwareWatchpointSet {
    address: u64,
    access: HardwareWatchpointAccess,
    size: u8,
    threads: HashMap<u32, InstalledThreadWatchpoint>,
}

impl HardwareWatchpointSet {
    fn new(address: u64, access: HardwareWatchpointAccess, size: u8) -> Self {
        Self {
            address,
            access,
            size,
            threads: HashMap::new(),
        }
    }

    fn sync_threads(&mut self, session: &Session) -> Result<()> {
        let target = session.target();
        let debug_backend = target
            .backend()
            .debug_backend()
            .context("The active process backend does not support hardware watchpoints")?;
        let current = debug_backend.threads()?;
        let current_ids: HashSet<_> = current.iter().map(|thread| thread.id()).collect();
        self.threads
            .retain(|thread_id, _| current_ids.contains(thread_id));

        let mut setup_errors = Vec::new();
        for thread in current {
            if self.threads.contains_key(&thread.id()) {
                continue;
            }
            let thread_id = thread.id();
            let suspended = match SuspendedThread::acquire(Arc::clone(&thread)) {
                Ok(suspended) => suspended,
                Err(error) => {
                    // Toolhelp snapshots may briefly retain threads that are already
                    // terminating. A debugger must not abort the entire trace because
                    // one such thread can no longer be suspended; later synchronisation
                    // rounds will retry any genuinely live thread.
                    setup_errors.push(format!("thread {thread_id}: {error:#}"));
                    continue;
                }
            };
            let watchpoint =
                match suspended.install_hardware_watchpoint(self.address, self.access, self.size) {
                    Ok(watchpoint) => watchpoint,
                    Err(error) => {
                        setup_errors.push(format!("thread {thread_id}: {error:#}"));
                        continue;
                    }
                };
            self.threads
                .insert(thread_id, InstalledThreadWatchpoint { thread, watchpoint });
            suspended.resume()?;
        }
        if self.threads.is_empty() {
            if setup_errors.is_empty() {
                bail!("No live target thread accepted the hardware watchpoint");
            }
            bail!(
                "No live target thread accepted the hardware watchpoint: {}",
                setup_errors.join("; ")
            );
        }
        Ok(())
    }

    fn forget_thread(&mut self, thread_id: u32) {
        self.threads.remove(&thread_id);
    }

    fn take_hit(&self, thread_id: u32) -> Result<Option<HardwareWatchpointHit>> {
        let Some(installed) = self.threads.get(&thread_id) else {
            return Ok(None);
        };
        let suspended = SuspendedThread::acquire(Arc::clone(&installed.thread))?;
        let context = suspended.take_hardware_watchpoint_hit(&installed.watchpoint)?;
        suspended.resume()?;
        Ok(context.map(|context| {
            // If another enabled slot or a debug-register/single-step condition
            // fired at the same time, forward that part to the target after taking
            // only our DR6 bit. This preserves pre-existing application watchpoints.
            let owned_bit = 1u64 << installed.watchpoint.slot;
            let foreign_cause_mask = (0xFu64 & !owned_bit) | 0xE000;
            let disposition = if context.dr6 & foreign_cause_mask == 0 {
                crate::engine::debug::ContinueDisposition::Handled
            } else {
                crate::engine::debug::ContinueDisposition::NotHandled
            };
            HardwareWatchpointHit {
                context,
                disposition,
            }
        }))
    }

    fn cleanup(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        let thread_ids: Vec<_> = self.threads.keys().copied().collect();
        for thread_id in thread_ids {
            let Some(installed) = self.threads.remove(&thread_id) else {
                continue;
            };
            let suspended = match SuspendedThread::acquire(Arc::clone(&installed.thread)) {
                Ok(suspended) => suspended,
                Err(_) => continue,
            };
            if let Err(error) = suspended.remove_hardware_watchpoint(&installed.watchpoint) {
                errors.push(format!("thread {thread_id}: {error:#}"));
            }
            if let Err(error) = suspended.resume() {
                errors.push(format!("thread {thread_id} resume: {error:#}"));
            }
        }
        if !errors.is_empty() {
            bail!(
                "Could not restore all hardware watchpoints: {}",
                errors.join("; ")
            );
        }
        Ok(())
    }
}

#[derive(Debug)]
struct ResolvedInstruction {
    address: u64,
    next_address: u64,
    text: String,
    memory: DataTraceMemory,
}

fn resolve_accessing_instruction(
    session: &Session,
    context: &ThreadContext,
    watched_address: u64,
    watched_size: u32,
    access: DataTraceAccess,
) -> Option<ResolvedInstruction> {
    use iced_x86::{Decoder, DecoderOptions, Formatter, InstructionInfoFactory, IntelFormatter};

    let next_ip = context.instruction_pointer;
    let bitness = match context.architecture {
        crate::engine::debug::ThreadArchitecture::X86 => 32,
        crate::engine::debug::ThreadArchitecture::X64 => 64,
    };
    let target = session.target();
    let mut best = None;
    for distance in 1usize..=15 {
        let Some(start) = next_ip.checked_sub(distance as u64) else {
            continue;
        };
        let mut bytes = vec![0u8; distance];
        let Ok(outcome) = target.backend().read(start, &mut bytes) else {
            continue;
        };
        if !outcome.is_complete() {
            continue;
        }
        let mut decoder = Decoder::with_ip(bitness, &bytes, start, DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.is_invalid()
            || instruction.len() != distance
            || instruction.next_ip() != next_ip
        {
            continue;
        }
        let mut factory = InstructionInfoFactory::new();
        let info = factory.info(&instruction);
        let matched = info.used_memory().iter().find_map(|memory| {
            if !access_matches(memory.access(), access) {
                return None;
            }
            let address = memory.virtual_address(0, |register, _, _| {
                register_value(context, next_ip, register)
            })?;
            let memory_size = memory.memory_size().size().max(1) as u64;
            if !ranges_intersect(
                address,
                memory_size,
                watched_address,
                u64::from(watched_size),
            ) {
                return None;
            }
            Some(DataTraceMemory {
                effective_address: format!("0x{address:X}"),
                size: memory.memory_size().size().max(1) as u32,
                access: op_access_name(memory.access()).to_string(),
                base_register: register_name(memory.base()),
                base_value: register_value(context, next_ip, memory.base())
                    .filter(|_| memory.base() != iced_x86::Register::None)
                    .map(|value| format!("0x{value:X}")),
                index_register: register_name(memory.index()),
                index_value: register_value(context, next_ip, memory.index())
                    .filter(|_| memory.index() != iced_x86::Register::None)
                    .map(|value| format!("0x{value:X}")),
                scale: memory.scale(),
                displacement: format!("0x{:X}", memory.displacement()),
            })
        });
        let Some(memory) = matched else {
            continue;
        };
        let mut formatter = IntelFormatter::new();
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        best = Some(ResolvedInstruction {
            address: start,
            next_address: next_ip,
            text,
            memory,
        });
    }
    best
}

fn resolve_guard_instruction(
    session: &Session,
    context: &ThreadContext,
    watched_address: u64,
    watched_size: u32,
    access: DataTraceAccess,
) -> Option<ResolvedInstruction> {
    use iced_x86::{Decoder, DecoderOptions, Formatter, InstructionInfoFactory, IntelFormatter};

    let instruction_ip = context.instruction_pointer;
    let bitness = match context.architecture {
        crate::engine::debug::ThreadArchitecture::X86 => 32,
        crate::engine::debug::ThreadArchitecture::X64 => 64,
    };
    let target = session.target();
    let mut bytes = [0u8; 15];
    let outcome = target.backend().read(instruction_ip, &mut bytes).ok()?;
    if outcome.actual == 0 {
        return None;
    }
    let mut decoder = Decoder::with_ip(
        bitness,
        &bytes[..outcome.actual],
        instruction_ip,
        DecoderOptions::NONE,
    );
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return None;
    }
    let mut factory = InstructionInfoFactory::new();
    let info = factory.info(&instruction);
    let memory = info.used_memory().iter().find_map(|memory| {
        if !access_matches(memory.access(), access) {
            return None;
        }
        let address = memory.virtual_address(0, |register, _, _| {
            register_value(context, instruction.next_ip(), register)
        })?;
        let memory_size = memory.memory_size().size().max(1) as u64;
        if !ranges_intersect(
            address,
            memory_size,
            watched_address,
            u64::from(watched_size),
        ) {
            return None;
        }
        Some(DataTraceMemory {
            effective_address: format!("0x{address:X}"),
            size: memory.memory_size().size().max(1) as u32,
            access: op_access_name(memory.access()).to_string(),
            base_register: register_name(memory.base()),
            base_value: register_value(context, instruction.next_ip(), memory.base())
                .filter(|_| memory.base() != iced_x86::Register::None)
                .map(|value| format!("0x{value:X}")),
            index_register: register_name(memory.index()),
            index_value: register_value(context, instruction.next_ip(), memory.index())
                .filter(|_| memory.index() != iced_x86::Register::None)
                .map(|value| format!("0x{value:X}")),
            scale: memory.scale(),
            displacement: format!("0x{:X}", memory.displacement()),
        })
    })?;
    let mut formatter = IntelFormatter::new();
    let mut text = String::new();
    formatter.format(&instruction, &mut text);
    Some(ResolvedInstruction {
        address: instruction_ip,
        next_address: instruction.next_ip(),
        text,
        memory,
    })
}

fn register_name(register: iced_x86::Register) -> Option<String> {
    (register != iced_x86::Register::None).then(|| format!("{register:?}").to_ascii_lowercase())
}

fn op_access_name(access: iced_x86::OpAccess) -> &'static str {
    use iced_x86::OpAccess;
    match access {
        OpAccess::None => "none",
        OpAccess::Read => "read",
        OpAccess::CondRead => "conditional_read",
        OpAccess::Write => "write",
        OpAccess::CondWrite => "conditional_write",
        OpAccess::ReadWrite => "read_write",
        OpAccess::ReadCondWrite => "read_conditional_write",
        OpAccess::NoMemAccess => "no_memory_access",
    }
}

fn access_matches(access: iced_x86::OpAccess, requested: DataTraceAccess) -> bool {
    use iced_x86::OpAccess;
    match requested {
        DataTraceAccess::Writes => matches!(
            access,
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ),
        DataTraceAccess::Accesses => !matches!(access, OpAccess::None | OpAccess::NoMemAccess),
    }
}

fn ranges_intersect(left: u64, left_size: u64, right: u64, right_size: u64) -> bool {
    left < right.saturating_add(right_size) && right < left.saturating_add(left_size)
}

fn register_value(
    context: &ThreadContext,
    next_ip: u64,
    register: iced_x86::Register,
) -> Option<u64> {
    use iced_x86::Register;
    if matches!(
        register,
        Register::CS | Register::DS | Register::ES | Register::SS
    ) {
        return Some(0);
    }
    if matches!(register, Register::FS | Register::GS) {
        return None;
    }
    if register == Register::RIP {
        return Some(next_ip);
    }
    if register == Register::EIP {
        return Some(u64::from(next_ip as u32));
    }
    let full = register.full_register();
    let value = match full {
        Register::RAX => context.rax,
        Register::RBX => context.rbx,
        Register::RCX => context.rcx,
        Register::RDX => context.rdx,
        Register::RSI => context.rsi,
        Register::RDI => context.rdi,
        Register::RBP => context.frame_pointer,
        Register::RSP => context.stack_pointer,
        Register::R8 => context.r8,
        Register::R9 => context.r9,
        Register::R10 => context.r10,
        Register::R11 => context.r11,
        Register::R12 => context.r12,
        Register::R13 => context.r13,
        Register::R14 => context.r14,
        Register::R15 => context.r15,
        Register::None => 0,
        _ => return None,
    };
    Some(match register.size() {
        1 => value & 0xFF,
        2 => value & 0xFFFF,
        4 => value & 0xFFFF_FFFF,
        _ => value,
    })
}

fn validate_trace_limits(requested_hits: u64, timeout: Duration) -> Result<()> {
    if requested_hits == 0 {
        bail!("Trace hit count must be greater than zero");
    }
    if requested_hits > MAX_TRACE_HITS {
        bail!("Trace hit count must not exceed {MAX_TRACE_HITS}");
    }
    if timeout.is_zero() {
        bail!("Trace timeout must be greater than zero");
    }
    if timeout > MAX_TRACE_TIMEOUT {
        bail!("Trace timeout must not exceed 3600000 milliseconds");
    }
    Ok(())
}

fn validate_data_trace(
    session: &Session,
    address: u64,
    size: u32,
    backend: DataTraceBackend,
) -> Result<()> {
    if size == 0 || size > 1_048_576 {
        bail!("Data trace size must be between 1 and 1048576 bytes");
    }
    address
        .checked_add(u64::from(size))
        .context("Data trace range overflow")?;
    if backend == DataTraceBackend::Hardware {
        let architecture = if session.target().info().is_64bit {
            crate::engine::debug::ThreadArchitecture::X64
        } else {
            crate::engine::debug::ThreadArchitecture::X86
        };
        let hardware_size =
            u8::try_from(size).context("Hardware watchpoint size must be 1, 2, 4, or 8 bytes")?;
        crate::engine::debug::validate_hardware_watchpoint(architecture, address, hardware_size)?;
    }
    Ok(())
}

fn wait_duration(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .min(WAIT_SLICE)
}

fn check_cancelled(generation: u64) -> Result<()> {
    if crate::interrupt::requested_since(generation) {
        bail!("Trace cancelled by Ctrl+C");
    }
    Ok(())
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}
