//! Session-owned background task lifecycle.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::engine::address::AddressExpression;
use crate::engine::context::Session;
use crate::engine::scan::types::ValueType;
use crate::engine::value::ValueCodec;

const MIN_INTERVAL_MS: u64 = 10;
const MAX_CONSECUTIVE_ERRORS: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Freeze,
    Watch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Running,
    Stopped,
    Completed,
    Failed,
}

#[derive(Debug, Clone)]
pub struct FreezeConfig {
    pub address: String,
    pub value: String,
    pub value_type: ValueType,
    pub interval_ms: u64,
    pub verify: bool,
    pub max_ticks: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub addresses: Vec<String>,
    pub value_type: ValueType,
    pub count: usize,
    pub interval_ms: u64,
    pub max_snapshots: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchValue {
    pub address_expression: String,
    pub address: String,
    pub value_type: String,
    pub value: String,
    pub bytes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchSnapshot {
    pub sequence: u64,
    pub timestamp_unix_ms: u64,
    pub ok: bool,
    pub values: Vec<WatchValue>,
    pub error: Option<String>,
}

pub struct StartedWatch {
    pub task: TaskInfo,
    pub snapshots: Receiver<WatchSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskInfo {
    pub id: u64,
    pub kind: TaskKind,
    pub state: TaskState,
    pub address: String,
    pub value: String,
    pub value_type: String,
    pub interval_ms: u64,
    pub successful_ticks: u64,
    pub writes: u64,
    pub consecutive_errors: u32,
    pub last_error: Option<String>,
}

#[derive(Debug)]
struct TaskRuntime {
    state: TaskState,
    successful_ticks: u64,
    writes: u64,
    consecutive_errors: u32,
    last_error: Option<String>,
}

impl Default for TaskRuntime {
    fn default() -> Self {
        Self {
            state: TaskState::Running,
            successful_ticks: 0,
            writes: 0,
            consecutive_errors: 0,
            last_error: None,
        }
    }
}

#[derive(Debug)]
struct TaskEntry {
    id: u64,
    kind: TaskKind,
    address: String,
    value: String,
    value_type: ValueType,
    interval_ms: u64,
    runtime: Arc<Mutex<TaskRuntime>>,
    cancellation: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

impl TaskEntry {
    fn info(&self) -> Result<TaskInfo> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| anyhow::anyhow!("Task runtime lock is poisoned"))?;
        Ok(TaskInfo {
            id: self.id,
            kind: self.kind,
            state: runtime.state,
            address: self.address.clone(),
            value: self.value.clone(),
            value_type: self.value_type.to_string(),
            interval_ms: self.interval_ms,
            successful_ticks: runtime.successful_ticks,
            writes: runtime.writes,
            consecutive_errors: runtime.consecutive_errors,
            last_error: runtime.last_error.clone(),
        })
    }
}

#[derive(Debug, Clone)]
struct CancellationToken {
    inner: Arc<CancellationInner>,
    interrupt_generation: u64,
}

#[derive(Debug)]
struct CancellationInner {
    cancelled: AtomicBool,
    wait_lock: Mutex<()>,
    wake: Condvar,
}

impl CancellationToken {
    fn new() -> Self {
        Self {
            inner: Arc::new(CancellationInner {
                cancelled: AtomicBool::new(false),
                wait_lock: Mutex::new(()),
                wake: Condvar::new(),
            }),
            interrupt_generation: crate::interrupt::generation(),
        }
    }

    fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Release);
        self.inner.wake.notify_all();
    }

    fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
            || crate::interrupt::requested_since(self.interrupt_generation)
    }

    fn wait_until(&self, deadline: Instant) -> bool {
        if self.is_cancelled() {
            return true;
        }
        let Ok(guard) = self.inner.wait_lock.lock() else {
            return true;
        };
        let mut guard = guard;
        while !self.is_cancelled() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let slice = remaining.min(Duration::from_millis(50));
            let Ok((next_guard, _)) = self.inner.wake.wait_timeout(guard, slice) else {
                return true;
            };
            guard = next_guard;
        }
        self.is_cancelled()
    }
}

#[derive(Debug)]
pub struct TaskManager {
    next_id: AtomicU64,
    tasks: Mutex<BTreeMap<u64, TaskEntry>>,
}

impl Default for TaskManager {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            tasks: Mutex::new(BTreeMap::new()),
        }
    }
}

impl TaskManager {
    pub fn start_freeze(&self, session: Weak<Session>, config: FreezeConfig) -> Result<TaskInfo> {
        if config.interval_ms < MIN_INTERVAL_MS {
            bail!("Freeze interval must be at least {MIN_INTERVAL_MS} ms");
        }
        if config.max_ticks == Some(0) {
            bail!("Freeze tick count must be greater than zero");
        }
        let owner = session
            .upgrade()
            .context("Target session no longer exists")?;
        let expression = AddressExpression::from_str(&config.address)
            .context("Invalid freeze address expression")?;
        expression.resolve_for_session(&owner)?;
        let desired = ValueCodec::new(owner.target().info().is_64bit)
            .encode(&config.value, config.value_type)?;
        drop(owner);

        let id = self
            .next_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| anyhow::anyhow!("Task ID space exhausted"))?;
        let runtime = Arc::new(Mutex::new(TaskRuntime::default()));
        let cancellation = CancellationToken::new();
        let worker_runtime = Arc::clone(&runtime);
        let worker_cancellation = cancellation.clone();
        let worker_config = config.clone();
        let handle = thread::Builder::new()
            .name(format!("ce-freeze-{id}"))
            .spawn(move || {
                run_freeze(
                    session,
                    expression,
                    desired,
                    worker_config,
                    worker_runtime,
                    worker_cancellation,
                );
            })
            .context("Failed to start freeze task")?;

        let entry = TaskEntry {
            id,
            kind: TaskKind::Freeze,
            address: config.address,
            value: config.value,
            value_type: config.value_type,
            interval_ms: config.interval_ms,
            runtime,
            cancellation,
            handle: Some(handle),
        };
        let info = entry.info()?;
        self.tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Task manager lock is poisoned"))?
            .insert(id, entry);
        Ok(info)
    }

    pub fn start_watch(&self, session: Weak<Session>, config: WatchConfig) -> Result<StartedWatch> {
        if config.interval_ms < MIN_INTERVAL_MS {
            bail!("Watch interval must be at least {MIN_INTERVAL_MS} ms");
        }
        if config.addresses.is_empty() {
            bail!("Watch requires at least one address expression");
        }
        if config.max_snapshots == 0 {
            bail!("Watch snapshot count must be greater than zero");
        }
        let owner = session
            .upgrade()
            .context("Target session no longer exists")?;
        let expressions = config
            .addresses
            .iter()
            .map(|address| {
                let expression = AddressExpression::from_str(address)
                    .with_context(|| format!("Invalid watch address expression '{address}'"))?;
                expression.resolve_for_session(&owner)?;
                Ok(expression)
            })
            .collect::<Result<Vec<_>>>()?;
        ValueCodec::new(owner.target().info().is_64bit)
            .read_size(config.value_type, config.count)?;
        drop(owner);

        let id = self
            .next_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| anyhow::anyhow!("Task ID space exhausted"))?;
        let runtime = Arc::new(Mutex::new(TaskRuntime::default()));
        let cancellation = CancellationToken::new();
        let worker_runtime = Arc::clone(&runtime);
        let worker_cancellation = cancellation.clone();
        let worker_config = config.clone();
        let (sender, snapshots) = mpsc::sync_channel(64);
        let handle = thread::Builder::new()
            .name(format!("ce-watch-{id}"))
            .spawn(move || {
                run_watch(
                    session,
                    expressions,
                    worker_config,
                    worker_runtime,
                    worker_cancellation,
                    sender,
                );
            })
            .context("Failed to start watch task")?;

        let entry = TaskEntry {
            id,
            kind: TaskKind::Watch,
            address: config.addresses.join(", "),
            value: String::new(),
            value_type: config.value_type,
            interval_ms: config.interval_ms,
            runtime,
            cancellation,
            handle: Some(handle),
        };
        let info = entry.info()?;
        self.tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Task manager lock is poisoned"))?
            .insert(id, entry);
        Ok(StartedWatch {
            task: info,
            snapshots,
        })
    }

    pub fn list(&self) -> Result<Vec<TaskInfo>> {
        let mut tasks = self
            .tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Task manager lock is poisoned"))?;
        reap_finished(&mut tasks);
        tasks.values().map(TaskEntry::info).collect()
    }

    pub fn wait(&self, id: u64) -> Result<TaskInfo> {
        let handle = {
            let mut tasks = self
                .tasks
                .lock()
                .map_err(|_| anyhow::anyhow!("Task manager lock is poisoned"))?;
            tasks
                .get_mut(&id)
                .with_context(|| format!("Task {id} was not found"))?
                .handle
                .take()
        };
        if let Some(handle) = handle {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("Task {id} panicked"))?;
        }
        self.info(id)
    }

    pub fn stop(&self, id: u64) -> Result<TaskInfo> {
        let (cancellation, handle, runtime) = {
            let mut tasks = self
                .tasks
                .lock()
                .map_err(|_| anyhow::anyhow!("Task manager lock is poisoned"))?;
            let entry = tasks
                .get_mut(&id)
                .with_context(|| format!("Task {id} was not found"))?;
            (
                entry.cancellation.clone(),
                entry.handle.take(),
                Arc::clone(&entry.runtime),
            )
        };
        cancellation.cancel();
        if let Some(handle) = handle {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("Task {id} panicked"))?;
        }
        let mut state = runtime
            .lock()
            .map_err(|_| anyhow::anyhow!("Task runtime lock is poisoned"))?;
        if state.state == TaskState::Running {
            state.state = TaskState::Stopped;
        }
        drop(state);
        self.info(id)
    }

    pub fn remove(&self, id: u64) -> Result<TaskInfo> {
        let handle = {
            let mut tasks = self
                .tasks
                .lock()
                .map_err(|_| anyhow::anyhow!("Task manager lock is poisoned"))?;
            let entry = tasks
                .get_mut(&id)
                .with_context(|| format!("Task {id} was not found"))?;
            if entry.info()?.state == TaskState::Running {
                bail!("Task {id} is still running; stop it before removing the history")
            }
            entry.handle.take()
        };
        if let Some(handle) = handle {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("Task {id} panicked"))?;
        }
        let mut tasks = self
            .tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Task manager lock is poisoned"))?;
        let entry = tasks
            .remove(&id)
            .with_context(|| format!("Task {id} was not found"))?;
        entry.info()
    }

    pub fn stop_all_and_join(&self) -> Result<()> {
        let pending = {
            let mut tasks = self
                .tasks
                .lock()
                .map_err(|_| anyhow::anyhow!("Task manager lock is poisoned"))?;
            tasks
                .values_mut()
                .map(|entry| {
                    entry.cancellation.cancel();
                    (entry.id, entry.handle.take(), Arc::clone(&entry.runtime))
                })
                .collect::<Vec<_>>()
        };
        for (id, handle, runtime) in pending {
            if let Some(handle) = handle {
                handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("Task {id} panicked"))?;
            }
            let mut state = runtime
                .lock()
                .map_err(|_| anyhow::anyhow!("Task runtime lock is poisoned"))?;
            if state.state == TaskState::Running {
                state.state = TaskState::Stopped;
            }
        }
        Ok(())
    }

    fn info(&self, id: u64) -> Result<TaskInfo> {
        self.tasks
            .lock()
            .map_err(|_| anyhow::anyhow!("Task manager lock is poisoned"))?
            .get(&id)
            .with_context(|| format!("Task {id} was not found"))?
            .info()
    }
}

impl Drop for TaskManager {
    fn drop(&mut self) {
        let _ = self.stop_all_and_join();
    }
}

fn reap_finished(tasks: &mut BTreeMap<u64, TaskEntry>) {
    for entry in tasks.values_mut() {
        if entry.handle.as_ref().is_some_and(JoinHandle::is_finished) {
            if let Some(handle) = entry.handle.take() {
                let _ = handle.join();
            }
        }
    }
}

fn run_freeze(
    session: Weak<Session>,
    expression: AddressExpression,
    desired: Vec<u8>,
    config: FreezeConfig,
    runtime: Arc<Mutex<TaskRuntime>>,
    cancellation: CancellationToken,
) {
    let interval = Duration::from_millis(config.interval_ms);
    let mut deadline = Instant::now();
    loop {
        if cancellation.is_cancelled() {
            set_terminal_state(&runtime, TaskState::Stopped, None);
            return;
        }
        let tick = (|| -> Result<bool> {
            let owner = session
                .upgrade()
                .context("Target session no longer exists")?;
            let address = usize::try_from(expression.resolve_for_session(&owner)?)
                .context("Freeze address exceeds host range")?;
            let target = owner.target();
            let current =
                crate::engine::memory::read_raw_with_target(&target, address, desired.len())?;
            if current.len() != desired.len() {
                bail!(
                    "Partial freeze read at 0x{address:X}: expected {} bytes, read {}",
                    desired.len(),
                    current.len()
                );
            }
            if current == desired {
                return Ok(false);
            }
            crate::engine::memory::write_raw_with_target(&target, address, &desired)?;
            if config.verify {
                let verified =
                    crate::engine::memory::read_raw_with_target(&target, address, desired.len())?;
                if verified != desired {
                    bail!("Freeze verification failed at 0x{address:X}");
                }
            }
            Ok(true)
        })();

        match tick {
            Ok(wrote) => {
                let completed = {
                    let Ok(mut state) = runtime.lock() else {
                        return;
                    };
                    state.successful_ticks = state.successful_ticks.saturating_add(1);
                    state.writes = state.writes.saturating_add(u64::from(wrote));
                    state.consecutive_errors = 0;
                    state.last_error = None;
                    config
                        .max_ticks
                        .is_some_and(|maximum| state.successful_ticks >= maximum)
                };
                if completed {
                    set_terminal_state(&runtime, TaskState::Completed, None);
                    return;
                }
            }
            Err(error) => {
                let failed = {
                    let Ok(mut state) = runtime.lock() else {
                        return;
                    };
                    state.consecutive_errors = state.consecutive_errors.saturating_add(1);
                    state.last_error = Some(format!("{error:#}"));
                    state.consecutive_errors >= MAX_CONSECUTIVE_ERRORS
                };
                if failed {
                    set_terminal_state(&runtime, TaskState::Failed, None);
                    return;
                }
            }
        }

        deadline += interval;
        while deadline <= Instant::now() {
            deadline += interval;
        }
        if cancellation.wait_until(deadline) {
            set_terminal_state(&runtime, TaskState::Stopped, None);
            return;
        }
    }
}

fn run_watch(
    session: Weak<Session>,
    expressions: Vec<AddressExpression>,
    config: WatchConfig,
    runtime: Arc<Mutex<TaskRuntime>>,
    cancellation: CancellationToken,
    snapshots: SyncSender<WatchSnapshot>,
) {
    let interval = Duration::from_millis(config.interval_ms);
    let mut deadline = Instant::now();
    let mut sequence = 0u64;
    loop {
        if cancellation.is_cancelled() {
            set_terminal_state(&runtime, TaskState::Stopped, None);
            return;
        }
        sequence = sequence.saturating_add(1);
        let tick = collect_watch_snapshot(&session, &expressions, &config, sequence);
        match tick {
            Ok(snapshot) => {
                if snapshots.send(snapshot).is_err() {
                    set_terminal_state(&runtime, TaskState::Stopped, None);
                    return;
                }
                let completed = {
                    let Ok(mut state) = runtime.lock() else {
                        return;
                    };
                    state.successful_ticks = state.successful_ticks.saturating_add(1);
                    state.consecutive_errors = 0;
                    state.last_error = None;
                    state.successful_ticks >= config.max_snapshots
                };
                if completed {
                    set_terminal_state(&runtime, TaskState::Completed, None);
                    return;
                }
            }
            Err(error) => {
                let message = format!("{error:#}");
                let record = WatchSnapshot {
                    sequence,
                    timestamp_unix_ms: unix_millis(),
                    ok: false,
                    values: Vec::new(),
                    error: Some(message.clone()),
                };
                if snapshots.send(record).is_err() {
                    set_terminal_state(&runtime, TaskState::Stopped, None);
                    return;
                }
                let failed = {
                    let Ok(mut state) = runtime.lock() else {
                        return;
                    };
                    state.consecutive_errors = state.consecutive_errors.saturating_add(1);
                    state.last_error = Some(message);
                    state.consecutive_errors >= MAX_CONSECUTIVE_ERRORS
                };
                if failed {
                    set_terminal_state(&runtime, TaskState::Failed, None);
                    return;
                }
            }
        }

        deadline += interval;
        while deadline <= Instant::now() {
            deadline += interval;
        }
        if cancellation.wait_until(deadline) {
            set_terminal_state(&runtime, TaskState::Stopped, None);
            return;
        }
    }
}

fn collect_watch_snapshot(
    session: &Weak<Session>,
    expressions: &[AddressExpression],
    config: &WatchConfig,
    sequence: u64,
) -> Result<WatchSnapshot> {
    let owner = session
        .upgrade()
        .context("Target session no longer exists")?;
    let target = owner.target();
    let codec = ValueCodec::new(target.info().is_64bit);
    let read_size = codec.read_size(config.value_type, config.count)?;
    let mut values = Vec::with_capacity(expressions.len());
    for (source, expression) in config.addresses.iter().zip(expressions) {
        let address = usize::try_from(expression.resolve_for_session(&owner)?)
            .context("Watch address exceeds host range")?;
        let bytes = crate::engine::memory::read_raw_with_target(&target, address, read_size)?;
        if bytes.len() != read_size {
            bail!(
                "Partial watch read at 0x{address:X}: expected {read_size} bytes, read {}",
                bytes.len()
            );
        }
        values.push(WatchValue {
            address_expression: source.clone(),
            address: format!("0x{address:X}"),
            value_type: config.value_type.to_string(),
            value: codec.decode(&bytes, config.value_type)?,
            bytes: crate::engine::value::format_hex(&bytes),
        });
    }
    Ok(WatchSnapshot {
        sequence,
        timestamp_unix_ms: unix_millis(),
        ok: true,
        values,
        error: None,
    })
}

fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or_default()
}

fn set_terminal_state(runtime: &Arc<Mutex<TaskRuntime>>, state: TaskState, error: Option<String>) {
    if let Ok(mut runtime) = runtime.lock() {
        if runtime.state == TaskState::Running {
            runtime.state = state;
        }
        if error.is_some() {
            runtime.last_error = error;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insert_task(manager: &TaskManager, id: u64, state: TaskState) {
        let runtime = Arc::new(Mutex::new(TaskRuntime {
            state,
            successful_ticks: 1,
            writes: 1,
            consecutive_errors: 0,
            last_error: None,
        }));
        let entry = TaskEntry {
            id,
            kind: TaskKind::Freeze,
            address: "0x1000".to_owned(),
            value: "42".to_owned(),
            value_type: ValueType::I32,
            interval_ms: 100,
            runtime,
            cancellation: CancellationToken::new(),
            handle: None,
        };
        manager.tasks.lock().unwrap().insert(id, entry);
    }

    #[test]
    fn remove_deletes_terminal_task_history() {
        let manager = TaskManager::default();
        insert_task(&manager, 1, TaskState::Stopped);

        let removed = manager.remove(1).unwrap();
        assert_eq!(removed.id, 1);
        assert_eq!(removed.state, TaskState::Stopped);
        assert!(manager.list().unwrap().is_empty());
        assert!(manager.remove(1).is_err());
    }

    #[test]
    fn remove_requires_stopping_running_task_first() {
        let manager = TaskManager::default();
        insert_task(&manager, 1, TaskState::Running);

        let error = manager.remove(1).unwrap_err().to_string();
        assert!(error.contains("still running"));
        assert_eq!(manager.list().unwrap().len(), 1);
    }
}
