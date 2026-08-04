//! Debugger domain contracts and lifecycle primitives.
//!
//! This module intentionally contains no command surface yet. It establishes
//! the ownership and state rules that the event loop, watchpoints, and trace
//! commands build on.

use std::collections::HashSet;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

const STATUS_BREAKPOINT: u32 = 0x8000_0003;
const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
const STATUS_GUARD_PAGE_VIOLATION: u32 = 0x8000_0001;
const STATUS_WX86_BREAKPOINT: u32 = 0x4000_001F;
const STATUS_WX86_SINGLE_STEP: u32 = 0x4000_001E;

pub(crate) fn is_breakpoint_exception(code: u32) -> bool {
    matches!(code, STATUS_BREAKPOINT | STATUS_WX86_BREAKPOINT)
}

pub(crate) fn is_single_step_exception(code: u32) -> bool {
    matches!(code, STATUS_SINGLE_STEP | STATUS_WX86_SINGLE_STEP)
}

pub(crate) fn is_guard_page_exception(code: u32) -> bool {
    code == STATUS_GUARD_PAGE_VIOLATION
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreadArchitecture {
    X86,
    X64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareWatchpointAccess {
    Write,
    ReadWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadHardwareWatchpoint {
    pub thread_id: u32,
    pub address: u64,
    pub access: HardwareWatchpointAccess,
    pub size: u8,
    pub slot: u8,
    pub(crate) original_address: u64,
    pub(crate) original_control_bits: u64,
}

pub fn validate_hardware_watchpoint(
    architecture: ThreadArchitecture,
    address: u64,
    size: u8,
) -> Result<()> {
    let valid_size =
        matches!(size, 1 | 2 | 4) || (size == 8 && architecture == ThreadArchitecture::X64);
    if !valid_size {
        bail!(
            "Hardware watchpoint size must be 1, 2, or 4 bytes{}",
            if architecture == ThreadArchitecture::X64 {
                ", or 8 bytes on x64"
            } else {
                ""
            }
        );
    }
    if !address.is_multiple_of(u64::from(size)) {
        bail!("Hardware watchpoint address 0x{address:X} must be aligned to {size} bytes");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadContext {
    pub architecture: ThreadArchitecture,
    pub instruction_pointer: u64,
    pub stack_pointer: u64,
    pub frame_pointer: u64,
    pub flags: u64,
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
}

/// One live target thread. `suspend` and `resume` each perform exactly one OS
/// suspend-count operation; callers must not normalize a pre-existing count.
pub trait ThreadBackend: Debug + Send + Sync {
    fn id(&self) -> u32;
    fn architecture(&self) -> ThreadArchitecture;
    fn suspend(&self) -> Result<u32>;
    fn resume(&self) -> Result<u32>;
    fn context(&self) -> Result<ThreadContext>;
    /// Set or clear EFLAGS.TF while the caller owns a stopped thread, returning
    /// the previous bit so debugger features can restore target state exactly.
    fn set_trap_flag(&self, _enabled: bool) -> Result<bool> {
        bail!("This thread backend does not support Trap Flag updates")
    }
    fn is_alive(&self) -> Result<bool> {
        Ok(true)
    }
    fn install_hardware_watchpoint(
        &self,
        _address: u64,
        _access: HardwareWatchpointAccess,
        _size: u8,
    ) -> Result<ThreadHardwareWatchpoint> {
        bail!("This thread backend does not support hardware watchpoints")
    }
    fn remove_hardware_watchpoint(&self, _watchpoint: &ThreadHardwareWatchpoint) -> Result<()> {
        bail!("This thread backend does not support hardware watchpoints")
    }
    fn take_hardware_watchpoint_hit(
        &self,
        _watchpoint: &ThreadHardwareWatchpoint,
    ) -> Result<Option<ThreadContext>> {
        bail!("This thread backend does not support hardware watchpoints")
    }
}

/// Thread-level debugger capabilities bound to one process identity.
pub trait DebugBackend: Debug + Send + Sync {
    fn threads(&self) -> Result<Vec<Arc<dyn ThreadBackend>>>;
    fn attach_session(&self) -> Result<Arc<dyn DebugSessionBackend>>;
}

/// Platform event transport. Exactly one implementation-owned worker may wait
/// for operating-system debug events for a session.
pub trait DebugSessionBackend: Debug + Send + Sync {
    fn wait_event(&self, timeout: Duration) -> Result<Option<DebugEvent>>;
    fn continue_event(&self, event_id: u64, disposition: ContinueDisposition) -> Result<()>;
    fn set_software_breakpoint(&self, address: u64) -> Result<SoftwareBreakpoint>;
    fn remove_software_breakpoint(&self, address: u64) -> Result<()>;
    fn detach(&self) -> Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareBreakpoint {
    pub address: u64,
    pub original_byte: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinueDisposition {
    Handled,
    NotHandled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DebugEventKind {
    ProcessCreated {
        image_base: u64,
        start_address: u64,
    },
    ProcessExited {
        exit_code: u32,
    },
    ThreadCreated {
        start_address: u64,
        thread_local_base: u64,
    },
    ThreadExited {
        exit_code: u32,
    },
    ModuleLoaded {
        base: u64,
    },
    ModuleUnloaded {
        base: u64,
    },
    Exception {
        code: u32,
        address: u64,
        first_chance: bool,
        flags: u32,
        parameters: Vec<u64>,
    },
    SoftwareBreakpoint {
        address: u64,
        original_byte: u8,
    },
    DebugString {
        address: u64,
        length: u16,
        unicode: bool,
    },
    Rip {
        error: u32,
        kind: u32,
    },
    Unknown {
        code: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugEvent {
    pub id: u64,
    pub process_id: u32,
    pub thread_id: u32,
    pub kind: DebugEventKind,
    pub recommended_disposition: ContinueDisposition,
}

impl DebugEvent {
    pub fn is_process_exit(&self) -> bool {
        matches!(self.kind, DebugEventKind::ProcessExited { .. })
    }
}

/// Owns exactly one suspend increment and releases it exactly once.
///
/// Call `resume` explicitly when an error must be reported. Drop is a final
/// safety net and logs failures because Rust destructors cannot return them.
#[derive(Debug)]
pub struct SuspendedThread {
    thread: Arc<dyn ThreadBackend>,
    previous_suspend_count: u32,
    active: bool,
}

impl SuspendedThread {
    pub fn acquire(thread: Arc<dyn ThreadBackend>) -> Result<Self> {
        let previous_suspend_count = thread.suspend()?;
        Ok(Self {
            thread,
            previous_suspend_count,
            active: true,
        })
    }

    pub fn id(&self) -> u32 {
        self.thread.id()
    }

    pub fn previous_suspend_count(&self) -> u32 {
        self.previous_suspend_count
    }

    pub fn context(&self) -> Result<ThreadContext> {
        self.thread.context()
    }

    pub fn set_trap_flag(&self, enabled: bool) -> Result<bool> {
        self.thread.set_trap_flag(enabled)
    }

    pub fn is_alive(&self) -> Result<bool> {
        self.thread.is_alive()
    }

    pub fn install_hardware_watchpoint(
        &self,
        address: u64,
        access: HardwareWatchpointAccess,
        size: u8,
    ) -> Result<ThreadHardwareWatchpoint> {
        self.thread
            .install_hardware_watchpoint(address, access, size)
    }

    pub fn remove_hardware_watchpoint(&self, watchpoint: &ThreadHardwareWatchpoint) -> Result<()> {
        self.thread.remove_hardware_watchpoint(watchpoint)
    }

    pub fn take_hardware_watchpoint_hit(
        &self,
        watchpoint: &ThreadHardwareWatchpoint,
    ) -> Result<Option<ThreadContext>> {
        self.thread.take_hardware_watchpoint_hit(watchpoint)
    }

    pub fn resume(mut self) -> Result<u32> {
        match self.thread.resume() {
            Ok(previous) => {
                self.active = false;
                Ok(previous)
            }
            Err(_) if !self.thread.is_alive().unwrap_or(true) => {
                self.active = false;
                Ok(0)
            }
            Err(error) => Err(error),
        }
    }
}

/// Owns one suspension increment for every live thread in a stable snapshot.
///
/// Enumeration repeats after each suspension round. Once every currently
/// visible live thread is owned, none of those threads can create another one,
/// so the target remains stopped until `resume` or drop.
#[derive(Debug)]
pub struct SuspendedThreadSet {
    threads: Vec<SuspendedThread>,
}

impl SuspendedThreadSet {
    pub fn acquire(backend: &dyn DebugBackend) -> Result<Self> {
        let mut threads = Vec::new();
        let mut owned = HashSet::new();
        let mut rounds = 0u32;
        loop {
            rounds += 1;
            let snapshot = backend.threads()?;
            let mut added = false;
            for thread in snapshot {
                if owned.contains(&thread.id()) {
                    continue;
                }
                let thread_id = thread.id();
                match SuspendedThread::acquire(Arc::clone(&thread)) {
                    Ok(suspended) => {
                        owned.insert(thread_id);
                        threads.push(suspended);
                        added = true;
                    }
                    Err(_error) if !thread.is_alive().unwrap_or(true) => {}
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("Failed to stop live target thread {thread_id}")
                        });
                    }
                }
            }

            let verification = backend.threads()?;
            let mut missing = Vec::new();
            for thread in verification {
                if !owned.contains(&thread.id()) && thread.is_alive().unwrap_or(true) {
                    missing.push(thread.id());
                }
            }
            if missing.is_empty() {
                return Ok(Self { threads });
            }
            if !added || rounds >= 64 {
                bail!(
                    "Could not stop all live target threads after {rounds} rounds; still running: {}",
                    missing
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
    }

    pub fn len(&self) -> usize {
        self.threads.len()
    }

    pub fn is_empty(&self) -> bool {
        self.threads.is_empty()
    }

    pub fn instruction_pointers(&self) -> Result<Vec<(u32, u64)>> {
        self.threads
            .iter()
            .map(|thread| {
                thread
                    .context()
                    .map(|context| (thread.id(), context.instruction_pointer))
            })
            .collect()
    }

    pub fn resume(mut self) -> Result<()> {
        let mut errors = Vec::new();
        while let Some(thread) = self.threads.pop() {
            let thread_id = thread.id();
            if let Err(error) = thread.resume() {
                errors.push(format!("thread {thread_id}: {error:#}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!("Could not resume all target threads: {}", errors.join("; "))
        }
    }
}

impl Drop for SuspendedThread {
    fn drop(&mut self) {
        if self.active {
            if let Err(error) = self.thread.resume() {
                log::error!(
                    "failed to release debugger-owned suspension for thread {}: {error:#}",
                    self.thread.id()
                );
            }
            self.active = false;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugSessionState {
    Detached,
    Attaching,
    Running,
    Stopped,
    Detaching,
    Recovering,
    Exited,
    ErrorWithJournal,
}

#[derive(Debug)]
pub struct DebugSessionLifecycle {
    state: DebugSessionState,
}

impl Default for DebugSessionLifecycle {
    fn default() -> Self {
        Self {
            state: DebugSessionState::Detached,
        }
    }
}

impl DebugSessionLifecycle {
    pub fn state(&self) -> DebugSessionState {
        self.state
    }

    pub fn transition(&mut self, next: DebugSessionState) -> Result<()> {
        use DebugSessionState::*;
        let valid = matches!(
            (self.state, next),
            (Detached, Attaching)
                | (Attaching, Running | Recovering | Detached | Exited)
                | (Running, Stopped | Detaching | Recovering | Exited)
                | (Stopped, Running | Detaching | Recovering | Exited)
                | (Detaching, Detached | Recovering | Exited)
                | (Recovering, Detached | Exited | ErrorWithJournal)
                | (ErrorWithJournal, Recovering)
                | (Exited, Detached)
        );
        if !valid {
            bail!(
                "Invalid debugger state transition: {:?} -> {:?}",
                self.state,
                next
            );
        }
        self.state = next;
        Ok(())
    }
}

/// Owns one platform debug attachment and its lifecycle.
#[derive(Debug)]
pub struct DebugSession {
    backend: Arc<dyn DebugSessionBackend>,
    lifecycle: Arc<Mutex<DebugSessionLifecycle>>,
}

impl DebugSession {
    pub fn attach(debug_backend: &dyn DebugBackend) -> Result<Self> {
        let lifecycle = Arc::new(Mutex::new(DebugSessionLifecycle::default()));
        transition_shared(&lifecycle, DebugSessionState::Attaching)?;
        let backend = match debug_backend.attach_session() {
            Ok(backend) => backend,
            Err(error) => {
                transition_shared(&lifecycle, DebugSessionState::Detached)?;
                return Err(error).context("Failed to attach debugger session");
            }
        };
        transition_shared(&lifecycle, DebugSessionState::Running)?;
        Ok(Self { backend, lifecycle })
    }

    pub fn state(&self) -> Result<DebugSessionState> {
        self.lifecycle
            .lock()
            .map_err(|_| anyhow::anyhow!("Debugger lifecycle lock is poisoned"))
            .map(|lifecycle| lifecycle.state())
    }

    pub fn next_event(&self, timeout: Duration) -> Result<Option<PendingDebugEvent>> {
        if self.state()? != DebugSessionState::Running {
            bail!("Debugger must be running before waiting for an event");
        }
        let Some(event) = self.backend.wait_event(timeout)? else {
            return Ok(None);
        };
        transition_shared(&self.lifecycle, DebugSessionState::Stopped)?;
        Ok(Some(PendingDebugEvent {
            backend: Arc::clone(&self.backend),
            lifecycle: Arc::clone(&self.lifecycle),
            event: Some(event),
        }))
    }

    pub fn set_software_breakpoint(&self, address: u64) -> Result<SoftwareBreakpoint> {
        if self.state()? != DebugSessionState::Running {
            bail!("Debugger must be running before setting a software breakpoint");
        }
        self.backend.set_software_breakpoint(address)
    }

    pub fn remove_software_breakpoint(&self, address: u64) -> Result<()> {
        if self.state()? != DebugSessionState::Running {
            bail!("Debugger must be running before removing a software breakpoint");
        }
        self.backend.remove_software_breakpoint(address)
    }

    pub fn detach(&self) -> Result<()> {
        let state = self.state()?;
        match state {
            DebugSessionState::Detached => return Ok(()),
            DebugSessionState::Exited => {
                self.backend.detach()?;
                transition_shared(&self.lifecycle, DebugSessionState::Detached)?;
                return Ok(());
            }
            DebugSessionState::Running | DebugSessionState::Stopped => {
                transition_shared(&self.lifecycle, DebugSessionState::Detaching)?;
            }
            other => bail!("Cannot detach debugger while it is {other:?}"),
        }
        match self.backend.detach() {
            Ok(()) => transition_shared(&self.lifecycle, DebugSessionState::Detached),
            Err(error) => {
                transition_shared(&self.lifecycle, DebugSessionState::Recovering)?;
                Err(error).context("Debugger detach failed")
            }
        }
    }
}

impl Drop for DebugSession {
    fn drop(&mut self) {
        if let Err(error) = self.detach() {
            log::error!("failed to detach debugger session during drop: {error:#}");
        }
    }
}

/// A stopped OS debug event that must be continued exactly once.
#[derive(Debug)]
pub struct PendingDebugEvent {
    backend: Arc<dyn DebugSessionBackend>,
    lifecycle: Arc<Mutex<DebugSessionLifecycle>>,
    event: Option<DebugEvent>,
}

impl PendingDebugEvent {
    pub fn event(&self) -> &DebugEvent {
        self.event
            .as_ref()
            .expect("pending debug event was already continued")
    }

    pub fn continue_recommended(self) -> Result<()> {
        let disposition = self.event().recommended_disposition;
        self.continue_with(disposition)
    }

    pub fn continue_with(mut self, disposition: ContinueDisposition) -> Result<()> {
        let event = self
            .event
            .take()
            .expect("pending debug event was already continued");
        self.backend.continue_event(event.id, disposition)?;
        update_after_continue(&self.lifecycle, &event)
    }
}

impl Drop for PendingDebugEvent {
    fn drop(&mut self) {
        let Some(event) = self.event.take() else {
            return;
        };
        if let Err(error) = self
            .backend
            .continue_event(event.id, event.recommended_disposition)
        {
            log::error!(
                "failed to continue dropped debug event {}: {error:#}",
                event.id
            );
            return;
        }
        if let Err(error) = update_after_continue(&self.lifecycle, &event) {
            log::error!(
                "failed to update lifecycle for dropped debug event {}: {error:#}",
                event.id
            );
        }
    }
}

fn update_after_continue(
    lifecycle: &Arc<Mutex<DebugSessionLifecycle>>,
    event: &DebugEvent,
) -> Result<()> {
    let current = lifecycle
        .lock()
        .map_err(|_| anyhow::anyhow!("Debugger lifecycle lock is poisoned"))?
        .state();
    if current != DebugSessionState::Stopped {
        return Ok(());
    }
    transition_shared(
        lifecycle,
        if event.is_process_exit() {
            DebugSessionState::Exited
        } else {
            DebugSessionState::Running
        },
    )
}

fn transition_shared(
    lifecycle: &Arc<Mutex<DebugSessionLifecycle>>,
    next: DebugSessionState,
) -> Result<()> {
    lifecycle
        .lock()
        .map_err(|_| anyhow::anyhow!("Debugger lifecycle lock is poisoned"))?
        .transition(next)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[derive(Debug)]
    struct FakeThread {
        suspend_count: AtomicU32,
        suspend_calls: AtomicU32,
        resume_calls: AtomicU32,
    }

    impl FakeThread {
        fn new(initial_suspend_count: u32) -> Self {
            Self {
                suspend_count: AtomicU32::new(initial_suspend_count),
                suspend_calls: AtomicU32::new(0),
                resume_calls: AtomicU32::new(0),
            }
        }
    }

    impl ThreadBackend for FakeThread {
        fn id(&self) -> u32 {
            7
        }

        fn architecture(&self) -> ThreadArchitecture {
            ThreadArchitecture::X64
        }

        fn suspend(&self) -> Result<u32> {
            self.suspend_calls.fetch_add(1, Ordering::AcqRel);
            Ok(self.suspend_count.fetch_add(1, Ordering::AcqRel))
        }

        fn resume(&self) -> Result<u32> {
            self.resume_calls.fetch_add(1, Ordering::AcqRel);
            let previous = self.suspend_count.fetch_sub(1, Ordering::AcqRel);
            Ok(previous)
        }

        fn context(&self) -> Result<ThreadContext> {
            unreachable!()
        }
    }

    #[derive(Debug, Default)]
    struct FakeSessionBackend {
        events: Mutex<VecDeque<DebugEvent>>,
        continues: Mutex<Vec<(u64, ContinueDisposition)>>,
        detach_calls: AtomicU32,
    }

    impl DebugSessionBackend for FakeSessionBackend {
        fn wait_event(&self, _timeout: Duration) -> Result<Option<DebugEvent>> {
            Ok(self.events.lock().unwrap().pop_front())
        }

        fn continue_event(&self, event_id: u64, disposition: ContinueDisposition) -> Result<()> {
            self.continues.lock().unwrap().push((event_id, disposition));
            Ok(())
        }

        fn set_software_breakpoint(&self, address: u64) -> Result<SoftwareBreakpoint> {
            Ok(SoftwareBreakpoint {
                address,
                original_byte: 0x90,
            })
        }

        fn remove_software_breakpoint(&self, _address: u64) -> Result<()> {
            Ok(())
        }

        fn detach(&self) -> Result<()> {
            self.detach_calls.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    #[derive(Debug)]
    struct FakeDebugBackend {
        session: Arc<FakeSessionBackend>,
    }

    #[derive(Debug)]
    struct FakeThreadListBackend {
        thread: Arc<dyn ThreadBackend>,
    }

    impl DebugBackend for FakeThreadListBackend {
        fn threads(&self) -> Result<Vec<Arc<dyn ThreadBackend>>> {
            Ok(vec![Arc::clone(&self.thread)])
        }

        fn attach_session(&self) -> Result<Arc<dyn DebugSessionBackend>> {
            unreachable!()
        }
    }

    impl DebugBackend for FakeDebugBackend {
        fn threads(&self) -> Result<Vec<Arc<dyn ThreadBackend>>> {
            Ok(Vec::new())
        }

        fn attach_session(&self) -> Result<Arc<dyn DebugSessionBackend>> {
            Ok(self.session.clone())
        }
    }

    #[test]
    fn suspension_drop_releases_only_its_own_increment() {
        let thread = Arc::new(FakeThread::new(2));
        let backend: Arc<dyn ThreadBackend> = thread.clone();
        {
            let suspension = SuspendedThread::acquire(backend).unwrap();
            assert_eq!(suspension.previous_suspend_count(), 2);
            assert_eq!(thread.suspend_count.load(Ordering::Acquire), 3);
        }
        assert_eq!(thread.suspend_count.load(Ordering::Acquire), 2);
        assert_eq!(thread.suspend_calls.load(Ordering::Acquire), 1);
        assert_eq!(thread.resume_calls.load(Ordering::Acquire), 1);
    }

    #[test]
    fn explicit_resume_is_not_repeated_by_drop() {
        let thread = Arc::new(FakeThread::new(0));
        let backend: Arc<dyn ThreadBackend> = thread.clone();
        SuspendedThread::acquire(backend).unwrap().resume().unwrap();
        assert_eq!(thread.suspend_count.load(Ordering::Acquire), 0);
        assert_eq!(thread.resume_calls.load(Ordering::Acquire), 1);
    }

    #[test]
    fn suspended_thread_set_stops_and_restores_every_owned_increment() {
        let thread = Arc::new(FakeThread::new(2));
        let backend = FakeThreadListBackend {
            thread: thread.clone(),
        };
        let suspension = SuspendedThreadSet::acquire(&backend).unwrap();
        assert_eq!(suspension.len(), 1);
        assert_eq!(thread.suspend_count.load(Ordering::Acquire), 3);
        suspension.resume().unwrap();
        assert_eq!(thread.suspend_count.load(Ordering::Acquire), 2);
        assert_eq!(thread.suspend_calls.load(Ordering::Acquire), 1);
        assert_eq!(thread.resume_calls.load(Ordering::Acquire), 1);
    }

    #[test]
    fn lifecycle_accepts_operational_and_recovery_paths() {
        let mut lifecycle = DebugSessionLifecycle::default();
        for state in [
            DebugSessionState::Attaching,
            DebugSessionState::Running,
            DebugSessionState::Stopped,
            DebugSessionState::Recovering,
            DebugSessionState::Detached,
        ] {
            lifecycle.transition(state).unwrap();
        }
        assert_eq!(lifecycle.state(), DebugSessionState::Detached);
    }

    #[test]
    fn lifecycle_rejects_skipping_attach() {
        let mut lifecycle = DebugSessionLifecycle::default();
        let error = lifecycle
            .transition(DebugSessionState::Running)
            .unwrap_err();
        assert!(error.to_string().contains("Detached -> Running"));
        assert_eq!(lifecycle.state(), DebugSessionState::Detached);
    }

    #[test]
    fn dropped_pending_event_continues_exactly_once_and_resumes_lifecycle() {
        let transport = Arc::new(FakeSessionBackend::default());
        transport.events.lock().unwrap().push_back(DebugEvent {
            id: 9,
            process_id: 10,
            thread_id: 11,
            kind: DebugEventKind::ThreadCreated {
                start_address: 0x1234,
                thread_local_base: 0x2000,
            },
            recommended_disposition: ContinueDisposition::Handled,
        });
        let backend = FakeDebugBackend {
            session: Arc::clone(&transport),
        };
        let session = DebugSession::attach(&backend).unwrap();
        let pending = session.next_event(Duration::ZERO).unwrap().unwrap();
        assert_eq!(session.state().unwrap(), DebugSessionState::Stopped);
        drop(pending);
        assert_eq!(session.state().unwrap(), DebugSessionState::Running);
        assert_eq!(
            *transport.continues.lock().unwrap(),
            vec![(9, ContinueDisposition::Handled)]
        );
        session.detach().unwrap();
        assert_eq!(transport.detach_calls.load(Ordering::Acquire), 1);
    }

    #[test]
    fn process_exit_event_moves_session_to_exited_after_continue() {
        let transport = Arc::new(FakeSessionBackend::default());
        transport.events.lock().unwrap().push_back(DebugEvent {
            id: 1,
            process_id: 10,
            thread_id: 11,
            kind: DebugEventKind::ProcessExited { exit_code: 7 },
            recommended_disposition: ContinueDisposition::Handled,
        });
        let backend = FakeDebugBackend {
            session: Arc::clone(&transport),
        };
        let session = DebugSession::attach(&backend).unwrap();
        session
            .next_event(Duration::ZERO)
            .unwrap()
            .unwrap()
            .continue_recommended()
            .unwrap();
        assert_eq!(session.state().unwrap(), DebugSessionState::Exited);
        session.detach().unwrap();
        assert_eq!(session.state().unwrap(), DebugSessionState::Detached);
    }
}
