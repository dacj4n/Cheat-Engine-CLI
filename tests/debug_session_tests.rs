//! Real-process tests for the Windows debug event-loop lifecycle.

mod support;

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use ce::engine::debug::{
    ContinueDisposition, DebugEventKind, DebugSessionState, HardwareWatchpointAccess,
    SuspendedThread,
};
use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};

const STATUS_BREAKPOINT: u32 = 0x8000_0003;
const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
static DEBUG_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn real_debug_session_detaches_without_killing_or_stalling_target() {
    let _guard = debug_test_guard();
    let (mut child, pid, _) = start_debug_target();
    let engine = ce::engine::Engine::new();
    let session = engine.attach_pid(pid).unwrap();
    assert_eq!(
        session.start_debugger().unwrap(),
        DebugSessionState::Running
    );

    let summary = continue_startup_events(&session);
    assert!(summary.process_created);
    assert!(summary.thread_created);
    assert!(summary.module_loaded);
    assert!(summary.initial_breakpoint);
    assert_eq!(
        session.debugger_state().unwrap(),
        Some(DebugSessionState::Running)
    );

    engine.detach().unwrap();
    assert_eq!(session.debugger_state().unwrap(), None);
    assert!(child.try_wait().unwrap().is_none());

    send_command(&mut child, "s");
    thread::sleep(Duration::from_millis(100));
    assert!(child.try_wait().unwrap().is_none());
    send_command(&mut child, "q");
    wait_for_exit(&mut child);
}

#[test]
fn real_debug_session_observes_and_continues_target_exit() {
    let _guard = debug_test_guard();
    let (mut child, pid, _) = start_debug_target();
    let engine = ce::engine::Engine::new();
    let session = engine.attach_pid(pid).unwrap();
    session.start_debugger().unwrap();
    continue_startup_events(&session);

    send_command(&mut child, "q");
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut exit_code = None;
    while Instant::now() < deadline {
        let Some(pending) = session
            .next_debug_event(Duration::from_millis(500))
            .unwrap()
        else {
            continue;
        };
        if let DebugEventKind::ProcessExited { exit_code: code } = pending.event().kind {
            exit_code = Some(code);
        }
        pending.continue_recommended().unwrap();
        if exit_code.is_some() {
            break;
        }
    }

    assert_eq!(exit_code, Some(0));
    assert_eq!(
        session.debugger_state().unwrap(),
        Some(DebugSessionState::Exited)
    );
    wait_for_exit(&mut child);
    engine.detach().unwrap();
    assert_eq!(session.debugger_state().unwrap(), None);
}

#[test]
fn repeated_debug_attach_detach_returns_handles_and_keeps_target_alive() {
    let _guard = debug_test_guard();
    let (mut child, pid, _) = start_debug_target();
    let engine = ce::engine::Engine::new();
    let session = engine.attach_pid(pid).unwrap();
    let baseline = current_handle_count();

    for _ in 0..10 {
        session.start_debugger().unwrap();
        continue_startup_events(&session);
        session.stop_debugger().unwrap();
        assert_eq!(session.debugger_state().unwrap(), None);
        assert!(child.try_wait().unwrap().is_none());
    }

    let after = current_handle_count();
    assert!(
        after <= baseline + 4,
        "debug attach/detach leaked handles: baseline={baseline}, after={after}"
    );
    send_command(&mut child, "q");
    wait_for_exit(&mut child);
}

#[test]
fn software_breakpoint_reinserts_after_hits_and_restores_on_remove() {
    let _guard = debug_test_guard();
    let (mut child, pid, target) = start_debug_target();
    let engine = ce::engine::Engine::new();
    let session = engine.attach_pid(pid).unwrap();
    session.start_debugger().unwrap();
    continue_startup_events(&session);

    let original =
        ce::engine::memory::read_raw(&engine, target.attack_func as usize, 1).unwrap()[0];
    assert_ne!(original, 0xCC);
    let breakpoint = session.set_software_breakpoint(target.attack_func).unwrap();
    assert_eq!(breakpoint.original_byte, original);
    assert_eq!(
        session.set_software_breakpoint(target.attack_func).unwrap(),
        breakpoint
    );
    assert_eq!(
        ce::engine::memory::read_raw(&engine, target.attack_func as usize, 1).unwrap(),
        [0xCC]
    );

    for expected_health in [95, 90] {
        send_command(&mut child, "a");
        let pending = wait_for_software_breakpoint(&session, target.attack_func);
        pending.continue_recommended().unwrap();
        wait_for_i32(&engine, target.health, expected_health);
        wait_for_byte(&engine, target.attack_func, 0xCC);
    }

    session
        .remove_software_breakpoint(target.attack_func)
        .unwrap();
    assert_eq!(
        ce::engine::memory::read_raw(&engine, target.attack_func as usize, 1).unwrap(),
        [original]
    );
    send_command(&mut child, "a");
    wait_for_i32(&engine, target.health, 85);

    session.set_software_breakpoint(target.attack_func).unwrap();
    session.stop_debugger().unwrap();
    assert_eq!(
        ce::engine::memory::read_raw(&engine, target.attack_func as usize, 1).unwrap(),
        [original]
    );
    send_command(&mut child, "a");
    wait_for_i32(&engine, target.health, 80);

    engine.detach().unwrap();
    assert!(child.try_wait().unwrap().is_none());
    send_command(&mut child, "q");
    wait_for_exit(&mut child);
}

#[test]
fn detaching_with_pending_software_breakpoint_restores_instruction_and_ip() {
    let _guard = debug_test_guard();
    let (mut child, pid, target) = start_debug_target();
    let engine = ce::engine::Engine::new();
    let session = engine.attach_pid(pid).unwrap();
    session.start_debugger().unwrap();
    continue_startup_events(&session);

    let original =
        ce::engine::memory::read_raw(&engine, target.attack_func as usize, 1).unwrap()[0];
    session.set_software_breakpoint(target.attack_func).unwrap();
    send_command(&mut child, "a");
    let pending = wait_for_software_breakpoint(&session, target.attack_func);

    session.stop_debugger().unwrap();
    drop(pending);
    assert_eq!(
        ce::engine::memory::read_raw(&engine, target.attack_func as usize, 1).unwrap(),
        [original]
    );
    wait_for_i32(&engine, target.health, 95);
    assert!(child.try_wait().unwrap().is_none());

    send_command(&mut child, "a");
    wait_for_i32(&engine, target.health, 90);
    engine.detach().unwrap();
    send_command(&mut child, "q");
    wait_for_exit(&mut child);
}

#[test]
fn hardware_write_watchpoint_hits_and_restores_every_thread_debug_context() {
    let _guard = debug_test_guard();
    let (mut child, pid, target) = start_debug_target();
    let engine = ce::engine::Engine::new();
    let session = engine.attach_pid(pid).unwrap();
    session.start_debugger().unwrap();
    continue_startup_events(&session);

    let target_process = session.target();
    let debug_backend = target_process
        .backend()
        .debug_backend()
        .expect("Windows target supports debugging");
    let threads = debug_backend.threads().unwrap();
    let mut watchpoints = Vec::new();
    let mut originals = std::collections::HashMap::new();
    for thread in &threads {
        let Ok(suspended) = SuspendedThread::acquire(std::sync::Arc::clone(thread)) else {
            continue;
        };
        originals.insert(thread.id(), suspended.context().unwrap());
        let watchpoint = suspended
            .install_hardware_watchpoint(target.health, HardwareWatchpointAccess::Write, 4)
            .unwrap();
        watchpoints.push((std::sync::Arc::clone(thread), watchpoint));
        suspended.resume().unwrap();
    }
    assert!(!watchpoints.is_empty());

    send_command(&mut child, "a");
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut hit_context = None;
    while Instant::now() < deadline {
        let Some(pending) = session
            .next_debug_event(Duration::from_millis(500))
            .unwrap()
        else {
            continue;
        };
        let is_single_step = matches!(
            pending.event().kind,
            DebugEventKind::Exception {
                code: STATUS_SINGLE_STEP,
                ..
            }
        );
        if is_single_step {
            let thread_id = pending.event().thread_id;
            let (thread, watchpoint) = watchpoints
                .iter()
                .find(|(_, watchpoint)| watchpoint.thread_id == thread_id)
                .expect("single-step thread owns a watchpoint");
            let suspended = SuspendedThread::acquire(std::sync::Arc::clone(thread)).unwrap();
            hit_context = suspended.take_hardware_watchpoint_hit(watchpoint).unwrap();
            suspended.resume().unwrap();
            pending.continue_with(ContinueDisposition::Handled).unwrap();
            if hit_context.is_some() {
                break;
            }
        } else {
            pending.continue_recommended().unwrap();
        }
    }

    let hit_context = hit_context.expect("hardware write watchpoint did not trigger");
    assert_ne!(hit_context.instruction_pointer, 0);
    wait_for_i32(&engine, target.health, 95);

    for (thread, watchpoint) in &watchpoints {
        let suspended = SuspendedThread::acquire(std::sync::Arc::clone(thread)).unwrap();
        suspended.remove_hardware_watchpoint(watchpoint).unwrap();
        let restored = suspended.context().unwrap();
        suspended.resume().unwrap();
        let original = originals.get(&thread.id()).unwrap();
        assert_eq!(restored.dr0, original.dr0);
        assert_eq!(restored.dr1, original.dr1);
        assert_eq!(restored.dr2, original.dr2);
        assert_eq!(restored.dr3, original.dr3);
        assert_eq!(restored.dr7, original.dr7);
    }

    send_command(&mut child, "a");
    wait_for_i32(&engine, target.health, 90);
    assert!(session
        .next_debug_event(Duration::from_millis(250))
        .unwrap()
        .is_none());

    engine.detach().unwrap();
    assert!(child.try_wait().unwrap().is_none());
    send_command(&mut child, "q");
    wait_for_exit(&mut child);
}

#[derive(Default)]
struct StartupSummary {
    process_created: bool,
    thread_created: bool,
    module_loaded: bool,
    initial_breakpoint: bool,
}

fn continue_startup_events(session: &ce::engine::Session) -> StartupSummary {
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut summary = StartupSummary::default();
    while Instant::now() < deadline {
        let Some(pending) = session
            .next_debug_event(Duration::from_millis(500))
            .unwrap()
        else {
            continue;
        };
        match &pending.event().kind {
            DebugEventKind::ProcessCreated { .. } => summary.process_created = true,
            DebugEventKind::ThreadCreated { .. } => summary.thread_created = true,
            DebugEventKind::ModuleLoaded { .. } => summary.module_loaded = true,
            DebugEventKind::Exception { code, .. } if *code == STATUS_BREAKPOINT => {
                summary.initial_breakpoint = true;
            }
            _ => {}
        }
        pending.continue_recommended().unwrap();
        if summary.process_created
            && summary.thread_created
            && summary.module_loaded
            && summary.initial_breakpoint
        {
            return summary;
        }
    }
    panic!("debugger startup events did not complete before timeout")
}

#[derive(Debug, Clone, Copy)]
struct DebugTargetInfo {
    health: u64,
    attack_func: u64,
}

fn start_debug_target() -> (ManagedChild, u32, DebugTargetInfo) {
    configure_test_state();
    let info_path = unique_output_path("debug-session", "txt");
    let mut command = Command::new(test_target_exe("ce-scene20"));
    command
        .arg(&info_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()]).unwrap();
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&info_path) {
            let mut lines = text.lines();
            if lines.next().and_then(|line| line.parse::<u32>().ok()) == Some(pid) {
                let mut health = None;
                let mut attack_func = None;
                for line in lines {
                    let Some((name, value)) = line.split_once(':') else {
                        continue;
                    };
                    let value = u64::from_str_radix(value.trim_start_matches("0x"), 16).ok();
                    match name {
                        "health" => health = value,
                        "attack_func" => attack_func = value,
                        _ => {}
                    }
                }
                if let (Some(health), Some(attack_func)) = (health, attack_func) {
                    return (
                        child,
                        pid,
                        DebugTargetInfo {
                            health,
                            attack_func,
                        },
                    );
                }
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("debug target exited before attach: {status}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("debug target did not publish its PID before timeout")
}

fn wait_for_software_breakpoint(
    session: &ce::engine::Session,
    address: u64,
) -> ce::engine::debug::PendingDebugEvent {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let Some(pending) = session
            .next_debug_event(Duration::from_millis(500))
            .unwrap()
        else {
            continue;
        };
        if matches!(
            pending.event().kind,
            DebugEventKind::SoftwareBreakpoint {
                address: hit_address,
                ..
            } if hit_address == address
        ) {
            return pending;
        }
        pending.continue_recommended().unwrap();
    }
    panic!("software breakpoint at 0x{address:X} was not observed before timeout")
}

fn wait_for_byte(engine: &ce::engine::Engine, address: u64, expected: u8) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if ce::engine::memory::read_raw(engine, address as usize, 1)
            .ok()
            .is_some_and(|bytes| bytes == [expected])
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("byte at 0x{address:X} did not become 0x{expected:02X}")
}

fn wait_for_i32(engine: &ce::engine::Engine, address: u64, expected: i32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if ce::engine::memory::read_raw(engine, address as usize, 4)
            .ok()
            .filter(|bytes| bytes.len() == 4)
            .map(|bytes| i32::from_ne_bytes(bytes.try_into().unwrap()))
            == Some(expected)
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("i32 at 0x{address:X} did not become {expected}")
}

fn send_command(child: &mut ManagedChild, command: &str) {
    let stdin = child.stdin.as_mut().expect("debug target stdin is piped");
    writeln!(stdin, "{command}").unwrap();
    stdin.flush().unwrap();
}

fn wait_for_exit(child: &mut ManagedChild) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("debug target did not exit before timeout")
}

fn current_handle_count() -> u32 {
    let mut count = 0;
    unsafe {
        // SAFETY: GetCurrentProcess returns a valid pseudo-handle and count is
        // writable storage for the duration of the call.
        GetProcessHandleCount(GetCurrentProcess(), &mut count)
    }
    .unwrap();
    count
}

fn debug_test_guard() -> MutexGuard<'static, ()> {
    DEBUG_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
