//! Explicit engine and session ownership.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::engine::backend::{ProcessBackend, ProcessProvider};
use crate::engine::ctfile::CtTable;
use crate::engine::debug::{
    DebugSession, DebugSessionState, PendingDebugEvent, SoftwareBreakpoint,
};
use crate::engine::process::TargetProcess;
use crate::engine::scan::types::{
    ScanSession, MIN_SUPPORTED_SCAN_SESSION_SCHEMA_VERSION, SCAN_SESSION_SCHEMA_VERSION,
};
use crate::engine::task::{FreezeConfig, StartedWatch, TaskInfo, TaskManager, WatchConfig};

/// Stable identifier for one in-memory attachment session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(u64);

impl SessionId {
    pub fn get(self) -> u64 {
        self.0
    }
}

/// State owned by one process attachment.
#[derive(Debug)]
pub struct Session {
    id: SessionId,
    target: Arc<TargetProcess>,
    scan: Mutex<ScanSession>,
    ct_table: Mutex<CtTable>,
    tasks: TaskManager,
    table_tasks: Mutex<BTreeMap<u64, u64>>,
    debugger: Mutex<Option<DebugSession>>,
}

impl Session {
    fn new(id: SessionId, target: Arc<TargetProcess>) -> Self {
        let identity = target.identity();
        let scan = ScanSession {
            target_pid: target.info().pid,
            target_creation_time: Some(identity.creation_time),
            target_image_path: Some(identity.normalized_image_path),
            target_is_64bit: Some(identity.is_64bit),
            target_pointer_width: Some(identity.pointer_width),
            ..ScanSession::default()
        };
        let ct_table = CtTable {
            process_name: Some(target.info().name.clone()),
            ..CtTable::default()
        };
        Self {
            id,
            target,
            scan: Mutex::new(scan),
            ct_table: Mutex::new(ct_table),
            tasks: TaskManager::default(),
            table_tasks: Mutex::new(BTreeMap::new()),
            debugger: Mutex::new(None),
        }
    }

    pub fn id(&self) -> SessionId {
        self.id
    }

    pub fn target(&self) -> Arc<TargetProcess> {
        Arc::clone(&self.target)
    }

    pub fn scan_snapshot(&self) -> Result<ScanSession> {
        self.scan
            .lock()
            .map_err(|_| anyhow::anyhow!("Scan session lock is poisoned"))
            .map(|scan| scan.clone())
    }

    pub fn replace_scan(&self, mut scan: ScanSession) -> Result<()> {
        if !(MIN_SUPPORTED_SCAN_SESSION_SCHEMA_VERSION..=SCAN_SESSION_SCHEMA_VERSION)
            .contains(&scan.schema_version)
        {
            bail!(
                "Unsupported scan session schema version {}",
                scan.schema_version
            );
        }
        let target_pid = self.target.info().pid;
        if scan.target_pid == 0 {
            scan.target_pid = target_pid;
        } else if scan.target_pid != target_pid {
            bail!(
                "Scan session belongs to PID {}, attachment session targets PID {}",
                scan.target_pid,
                target_pid
            );
        }
        let identity = self.target.identity();
        let creation_time = identity.creation_time;
        if let Some(scan_creation_time) = scan.target_creation_time {
            if scan_creation_time != creation_time {
                bail!(
                    "Scan session belongs to a different lifetime of PID {}",
                    target_pid
                );
            }
        }
        if scan
            .target_image_path
            .as_deref()
            .is_some_and(|path| path != identity.normalized_image_path)
        {
            bail!("Scan session belongs to a different target image");
        }
        if scan
            .target_is_64bit
            .is_some_and(|is_64bit| is_64bit != identity.is_64bit)
            || scan
                .target_pointer_width
                .is_some_and(|width| width != identity.pointer_width)
        {
            bail!("Scan session target architecture does not match the attachment");
        }
        scan.schema_version = SCAN_SESSION_SCHEMA_VERSION;
        scan.target_creation_time = Some(creation_time);
        scan.target_image_path = Some(identity.normalized_image_path);
        scan.target_is_64bit = Some(identity.is_64bit);
        scan.target_pointer_width = Some(identity.pointer_width);
        *self
            .scan
            .lock()
            .map_err(|_| anyhow::anyhow!("Scan session lock is poisoned"))? = scan;
        Ok(())
    }

    pub fn reset_scan(&self) -> Result<()> {
        let identity = self.target.identity();
        self.replace_scan(ScanSession {
            target_pid: self.target.info().pid,
            target_creation_time: Some(identity.creation_time),
            target_image_path: Some(identity.normalized_image_path),
            target_is_64bit: Some(identity.is_64bit),
            target_pointer_width: Some(identity.pointer_width),
            ..ScanSession::default()
        })
    }

    pub fn ct_table_snapshot(&self) -> Result<CtTable> {
        self.ct_table
            .lock()
            .map_err(|_| anyhow::anyhow!("CT table lock is poisoned"))
            .map(|table| table.clone())
    }

    pub fn replace_ct_table(&self, table: CtTable) -> Result<()> {
        *self
            .ct_table
            .lock()
            .map_err(|_| anyhow::anyhow!("CT table lock is poisoned"))? = table;
        Ok(())
    }

    pub fn update_ct_table<T>(&self, update: impl FnOnce(&mut CtTable) -> Result<T>) -> Result<T> {
        let mut table = self
            .ct_table
            .lock()
            .map_err(|_| anyhow::anyhow!("CT table lock is poisoned"))?;
        update(&mut table)
    }

    pub fn start_freeze(self: &Arc<Self>, config: FreezeConfig) -> Result<TaskInfo> {
        self.tasks.start_freeze(Arc::downgrade(self), config)
    }

    pub fn start_table_freeze(
        self: &Arc<Self>,
        entry_id: u64,
        config: FreezeConfig,
    ) -> Result<TaskInfo> {
        let existing = self
            .table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .get(&entry_id)
            .copied();
        if let Some(task_id) = existing {
            let active = self
                .tasks
                .list()?
                .into_iter()
                .find(|task| task.id == task_id)
                .is_some_and(|task| task.state == crate::engine::task::TaskState::Running);
            if active {
                bail!("Address table entry {entry_id} is already frozen by task {task_id}");
            }
            self.table_tasks
                .lock()
                .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
                .remove(&entry_id);
        }
        let task = self.start_freeze(config)?;
        self.table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .insert(entry_id, task.id);
        Ok(task)
    }

    pub fn stop_table_freeze(&self, entry_id: u64) -> Result<TaskInfo> {
        let task_id = self
            .table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .remove(&entry_id)
            .with_context(|| format!("Address table entry {entry_id} is not frozen"))?;
        self.stop_task(task_id)
    }

    pub fn wait_table_freeze(&self, entry_id: u64) -> Result<TaskInfo> {
        let task_id = self
            .table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .remove(&entry_id)
            .with_context(|| format!("Address table entry {entry_id} is not frozen"))?;
        self.wait_task(task_id)
    }

    pub fn stop_table_freeze_if_present(&self, entry_id: u64) -> Result<Option<TaskInfo>> {
        let task_id = self
            .table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .remove(&entry_id);
        task_id.map(|task_id| self.stop_task(task_id)).transpose()
    }

    pub fn stop_all_table_freezes(&self) -> Result<()> {
        let task_ids = self
            .table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .values()
            .copied()
            .collect::<Vec<_>>();
        for task_id in task_ids {
            self.stop_task(task_id)?;
        }
        self.table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .clear();
        Ok(())
    }

    pub fn start_watch(self: &Arc<Self>, config: WatchConfig) -> Result<StartedWatch> {
        self.tasks.start_watch(Arc::downgrade(self), config)
    }

    pub fn list_tasks(&self) -> Result<Vec<TaskInfo>> {
        self.tasks.list()
    }

    /// Return the currently running task associated with each address-table entry.
    ///
    /// Table freeze ownership is session-local; once a task is stopped or joined
    /// it is removed from this map and no longer appears here.
    pub fn table_freeze_tasks(&self) -> Result<BTreeMap<u64, TaskInfo>> {
        let table_tasks = self
            .table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .clone();
        let tasks = self.tasks.list()?;
        Ok(table_tasks
            .into_iter()
            .filter_map(|(entry_id, task_id)| {
                tasks
                    .iter()
                    .find(|task| task.id == task_id)
                    .cloned()
                    .map(|task| (entry_id, task))
            })
            .collect())
    }

    pub fn wait_task(&self, id: u64) -> Result<TaskInfo> {
        self.tasks.wait(id)
    }

    pub fn stop_task(&self, id: u64) -> Result<TaskInfo> {
        self.tasks.stop(id)
    }

    pub fn remove_task(&self, id: u64) -> Result<TaskInfo> {
        let task = self.tasks.remove(id)?;
        self.table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .retain(|_, task_id| *task_id != id);
        Ok(task)
    }

    pub fn stop_all_tasks(&self) -> Result<()> {
        self.tasks.stop_all_and_join()?;
        self.table_tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Table task map lock is poisoned"))?
            .clear();
        Ok(())
    }

    pub fn start_debugger(&self) -> Result<DebugSessionState> {
        let mut debugger = self
            .debugger
            .lock()
            .map_err(|_| anyhow::anyhow!("Debugger session lock is poisoned"))?;
        if debugger.is_some() {
            bail!("A debugger session is already attached to this target");
        }
        let backend = self
            .target
            .backend()
            .debug_backend()
            .context("The active process backend does not support debugging")?;
        let session = DebugSession::attach(backend)?;
        let state = session.state()?;
        *debugger = Some(session);
        Ok(state)
    }

    pub fn debugger_state(&self) -> Result<Option<DebugSessionState>> {
        self.debugger
            .lock()
            .map_err(|_| anyhow::anyhow!("Debugger session lock is poisoned"))?
            .as_ref()
            .map(DebugSession::state)
            .transpose()
    }

    pub fn next_debug_event(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Option<PendingDebugEvent>> {
        self.debugger
            .lock()
            .map_err(|_| anyhow::anyhow!("Debugger session lock is poisoned"))?
            .as_ref()
            .context("No debugger session is attached")?
            .next_event(timeout)
    }

    pub fn set_software_breakpoint(&self, address: u64) -> Result<SoftwareBreakpoint> {
        self.debugger
            .lock()
            .map_err(|_| anyhow::anyhow!("Debugger session lock is poisoned"))?
            .as_ref()
            .context("No debugger session is attached")?
            .set_software_breakpoint(address)
    }

    pub fn remove_software_breakpoint(&self, address: u64) -> Result<()> {
        self.debugger
            .lock()
            .map_err(|_| anyhow::anyhow!("Debugger session lock is poisoned"))?
            .as_ref()
            .context("No debugger session is attached")?
            .remove_software_breakpoint(address)
    }

    pub fn stop_debugger(&self) -> Result<()> {
        let debugger = self
            .debugger
            .lock()
            .map_err(|_| anyhow::anyhow!("Debugger session lock is poisoned"))?
            .take();
        if let Some(debugger) = debugger {
            debugger.detach()?;
        }
        Ok(())
    }

    fn shutdown(&self) -> Result<()> {
        self.stop_debugger()?;
        self.stop_all_tasks()
    }
}

#[derive(Debug, Default)]
struct SessionState {
    active: Option<SessionId>,
    sessions: HashMap<SessionId, Arc<Session>>,
}

/// Owns all attachment sessions belonging to one engine instance.
#[derive(Debug)]
pub struct SessionManager {
    next_id: AtomicU64,
    state: RwLock<SessionState>,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            state: RwLock::new(SessionState::default()),
        }
    }
}

impl SessionManager {
    pub fn active_id(&self) -> Result<Option<SessionId>> {
        self.state
            .read()
            .map_err(|_| anyhow::anyhow!("Session manager lock is poisoned"))
            .map(|state| state.active)
    }

    pub fn active_session(&self) -> Result<Option<Arc<Session>>> {
        let state = self
            .state
            .read()
            .map_err(|_| anyhow::anyhow!("Session manager lock is poisoned"))?;
        Ok(state
            .active
            .and_then(|id| state.sessions.get(&id).map(Arc::clone)))
    }

    pub fn session(&self, id: SessionId) -> Result<Option<Arc<Session>>> {
        self.state
            .read()
            .map_err(|_| anyhow::anyhow!("Session manager lock is poisoned"))
            .map(|state| state.sessions.get(&id).map(Arc::clone))
    }

    pub fn set_active(&self, id: SessionId) -> Result<Arc<Session>> {
        let mut state = self
            .state
            .write()
            .map_err(|_| anyhow::anyhow!("Session manager lock is poisoned"))?;
        let session = state
            .sessions
            .get(&id)
            .map(Arc::clone)
            .ok_or_else(|| anyhow::anyhow!("Unknown session ID {}", id.get()))?;
        state.active = Some(id);
        Ok(session)
    }

    pub fn detach(&self) -> Result<Option<Arc<Session>>> {
        let mut state = self
            .state
            .write()
            .map_err(|_| anyhow::anyhow!("Session manager lock is poisoned"))?;
        let previous = state.active.take();
        let session = previous.and_then(|id| state.sessions.remove(&id));
        drop(state);
        if let Some(session) = &session {
            session.shutdown()?;
        }
        Ok(session)
    }

    fn create(&self, target: Arc<TargetProcess>) -> Result<Arc<Session>> {
        let raw_id = self
            .next_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| anyhow::anyhow!("Session ID space exhausted"))?;
        let id = SessionId(raw_id);
        let session = Arc::new(Session::new(id, target));
        let mut state = self
            .state
            .write()
            .map_err(|_| anyhow::anyhow!("Session manager lock is poisoned"))?;
        let previous = state
            .active
            .and_then(|previous| state.sessions.remove(&previous));
        state.sessions.insert(id, Arc::clone(&session));
        state.active = Some(id);
        drop(state);
        if let Some(previous) = &previous {
            previous.shutdown()?;
        }
        drop(previous);
        Ok(session)
    }
}

/// Top-level owner for process attachments and their mutable domain state.
#[derive(Debug)]
pub struct Engine {
    sessions: SessionManager,
    provider: Arc<dyn ProcessProvider>,
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            sessions: SessionManager::default(),
            provider: Arc::new(crate::platform::windows::WindowsProcessProvider),
        }
    }
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sessions(&self) -> &SessionManager {
        &self.sessions
    }

    pub fn with_provider(provider: Arc<dyn ProcessProvider>) -> Self {
        Self {
            sessions: SessionManager::default(),
            provider,
        }
    }

    pub fn provider(&self) -> &dyn ProcessProvider {
        self.provider.as_ref()
    }

    pub fn active_session(&self) -> Result<Option<Arc<Session>>> {
        self.sessions.active_session()
    }

    pub fn active_target(&self) -> Result<Option<Arc<TargetProcess>>> {
        self.active_session()
            .map(|session| session.map(|session| session.target()))
    }

    pub fn attach_pid(&self, pid: u32) -> Result<Arc<Session>> {
        let backend = self.provider.open(pid)?;
        self.attach_backend(backend)
    }

    pub fn detach(&self) -> Result<Option<Arc<Session>>> {
        self.sessions.detach()
    }

    pub(crate) fn attach_target(&self, target: Arc<TargetProcess>) -> Result<Arc<Session>> {
        self.sessions.create(target)
    }

    pub fn attach_backend(&self, backend: Arc<dyn ProcessBackend>) -> Result<Arc<Session>> {
        self.attach_target(Arc::new(TargetProcess::new(backend)))
    }
}
