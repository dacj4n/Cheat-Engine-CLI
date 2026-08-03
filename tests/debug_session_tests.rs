//! Real-process tests for the Windows debug event-loop lifecycle.

mod support;

use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ce::engine::debug::{DebugEventKind, DebugSessionState};
use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};

const STATUS_BREAKPOINT: u32 = 0x8000_0003;

#[test]
fn real_debug_session_detaches_without_killing_or_stalling_target() {
    let (mut child, pid) = start_debug_target();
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
    let (mut child, pid) = start_debug_target();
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
    let (mut child, pid) = start_debug_target();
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

fn start_debug_target() -> (ManagedChild, u32) {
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
        if std::fs::read_to_string(&info_path)
            .ok()
            .and_then(|text| text.lines().next()?.parse::<u32>().ok())
            == Some(pid)
        {
            return (child, pid);
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("debug target exited before attach: {status}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("debug target did not publish its PID before timeout")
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
