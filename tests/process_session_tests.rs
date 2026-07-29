//! Process-session ownership and reattachment regression tests.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ce::engine::ctfile::{CtEntry, CtTable};
use ce::engine::process;
use ce::engine::scan::types::{ScanResult, ScanSession, ValueType};
use ce::engine::Engine;
use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};

fn current_handle_count() -> u32 {
    let mut count = 0;
    unsafe {
        // SAFETY: GetCurrentProcess returns a valid pseudo-handle and count points to writable memory.
        GetProcessHandleCount(GetCurrentProcess(), &mut count)
            .expect("failed to query current process handle count");
    }
    count
}

fn start_target(label: &str) -> (ManagedChild, u32, PathBuf) {
    configure_test_state();
    let info_path = unique_output_path(label, "txt");
    let mut command = Command::new(test_target_exe("ce-target"));
    command.arg(&info_path).stdout(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start ce-target.exe");
    let pid = child.id();

    for _ in 0..20 {
        if std::fs::read_to_string(&info_path)
            .ok()
            .and_then(|text| text.lines().next()?.parse::<u32>().ok())
            == Some(pid)
        {
            return (child, pid, info_path);
        }
        thread::sleep(Duration::from_millis(100));
    }

    let _ = child.kill();
    panic!("target process {pid} did not become ready");
}

fn first_target_address(info_path: &Path) -> usize {
    let text = std::fs::read_to_string(info_path).expect("failed to read target info");
    let address = text
        .lines()
        .nth(2)
        .and_then(|line| line.split(',').next())
        .expect("target info has no address");
    usize::from_str_radix(address.trim_start_matches("0x"), 16).expect("target address is invalid")
}

#[test]
fn reattach_replaces_session_without_invalidating_existing_handle_lease() {
    let (_first, first_pid, first_info) = start_target("process_session_first");
    let (_second, second_pid, _second_info) = start_target("process_session_second");
    let engine = Engine::new();

    process::attach_by_pid(&engine, first_pid).expect("failed to attach first target");
    let first_lease = process::operation_lease(&engine).expect("missing first operation lease");
    let repeated_lease =
        process::operation_lease(&engine).expect("missing repeated operation lease");

    assert!(
        first_lease.same_target(&repeated_lease),
        "one attachment should reuse its target"
    );
    assert_eq!(first_lease.identity().pid, first_pid);

    let first_address = first_target_address(&first_info);
    let first_expression = format!("0x{first_address:X}");
    ce::engine::ctfile::add(&engine, &first_expression, "Health", "i32")
        .expect("failed to add CT entry to first session");
    assert_eq!(
        ce::engine::ctfile::get_table(&engine).unwrap().entries[0]
            .value
            .as_deref()
            .map(str::len),
        Some(8),
        "an i32 CT entry must capture exactly four bytes"
    );
    assert!(ce::engine::ctfile::add(&engine, &first_expression, "Text", "string").is_err());
    process::attach_by_pid(&engine, second_pid).expect("failed to attach second target");
    let second_lease = process::operation_lease(&engine).expect("missing second operation lease");

    assert_eq!(
        process::get_attached(&engine).map(|info| info.pid),
        Some(second_pid)
    );
    assert!(
        !first_lease.same_target(&second_lease),
        "reattaching must replace the target"
    );
    assert_eq!(second_lease.identity().pid, second_pid);
    assert!(ce::engine::ctfile::get_table(&engine)
        .unwrap()
        .entries
        .is_empty());
    let mut bytes = [0u8; 4];
    let outcome = first_lease
        .read(first_address as u64, &mut bytes)
        .expect("old lease should keep reading its original target");
    assert!(outcome.is_complete());
    assert_eq!(first_lease.identity().pid, first_pid);
}

#[test]
fn independent_engines_isolate_targets_and_scan_sessions() {
    let (_first, first_pid, _first_info) = start_target("engine_isolation_first");
    let (_second, second_pid, _second_info) = start_target("engine_isolation_second");
    let engine_a = Engine::new();
    let engine_b = Engine::new();

    let session_a = engine_a
        .attach_pid(first_pid)
        .expect("engine A failed to attach");
    let session_b = engine_b
        .attach_pid(second_pid)
        .expect("engine B failed to attach");

    assert_eq!(session_a.target().info().pid, first_pid);
    assert_eq!(session_b.target().info().pid, second_pid);
    assert_ne!(
        session_a.target().identity(),
        session_b.target().identity(),
        "different target processes must have different lifetime identities"
    );

    session_a
        .replace_scan(ScanSession {
            scan_number: 1,
            results: vec![ScanResult::new(0x1111, vec![1, 0, 0, 0], ValueType::I32)],
            ..ScanSession::default()
        })
        .unwrap();
    session_b
        .replace_scan(ScanSession {
            scan_number: 2,
            results: vec![ScanResult::new(0x2222, vec![2, 0, 0, 0], ValueType::I32)],
            ..ScanSession::default()
        })
        .unwrap();

    session_a
        .replace_ct_table(CtTable {
            process_name: Some("engine-a.exe".into()),
            entries: vec![CtEntry {
                id: 1,
                parent_id: None,
                group: false,
                description: "A".into(),
                address: "0x1111".into(),
                value_type: "i32".into(),
                count: 1,
                value: Some("01000000".into()),
                frozen: false,
                freeze_interval: 100,
            }],
            ..CtTable::default()
        })
        .unwrap();
    session_b
        .replace_ct_table(CtTable {
            process_name: Some("engine-b.exe".into()),
            entries: vec![CtEntry {
                id: 1,
                parent_id: None,
                group: false,
                description: "B".into(),
                address: "0x2222".into(),
                value_type: "i64".into(),
                count: 1,
                value: Some("0200000000000000".into()),
                frozen: false,
                freeze_interval: 100,
            }],
            ..CtTable::default()
        })
        .unwrap();
    let wrong_target = ScanSession {
        target_pid: second_pid,
        ..ScanSession::default()
    };
    assert!(session_a.replace_scan(wrong_target).is_err());

    assert_eq!(
        session_a.scan_snapshot().unwrap().results[0].address,
        0x1111
    );
    assert_eq!(
        session_b.scan_snapshot().unwrap().results[0].address,
        0x2222
    );
    assert_eq!(
        session_a.ct_table_snapshot().unwrap().entries[0].description,
        "A"
    );
    assert_eq!(
        session_b.ct_table_snapshot().unwrap().entries[0].description,
        "B"
    );
    let replacement_a = engine_a
        .attach_pid(second_pid)
        .expect("engine A failed to reattach");
    assert_ne!(replacement_a.id(), session_a.id());
    assert_eq!(replacement_a.scan_snapshot().unwrap().scan_number, 0);
    assert!(replacement_a
        .ct_table_snapshot()
        .unwrap()
        .entries
        .is_empty());
    assert_eq!(
        engine_b
            .active_target()
            .unwrap()
            .expect("engine B lost its target")
            .info()
            .pid,
        second_pid
    );
    assert_eq!(
        session_b.scan_snapshot().unwrap().results[0].address,
        0x2222
    );
    assert_eq!(
        session_b.ct_table_snapshot().unwrap().entries[0].description,
        "B"
    );
    assert!(
        engine_a
            .sessions()
            .session(session_a.id())
            .unwrap()
            .is_none(),
        "replaced sessions must not retain process handles in the manager"
    );
    assert_eq!(
        session_a.scan_snapshot().unwrap().results[0].address,
        0x1111,
        "an in-flight Arc lease must keep its original session valid"
    );
    assert_eq!(
        session_a.ct_table_snapshot().unwrap().entries[0].description,
        "A"
    );

    let detached = engine_a.detach().unwrap().expect("missing active session");
    assert!(Arc::ptr_eq(&detached, &replacement_a));
    assert!(engine_a.active_session().unwrap().is_none());
    assert!(
        engine_a
            .sessions()
            .session(replacement_a.id())
            .unwrap()
            .is_none(),
        "detached sessions must be released by the manager"
    );
}

#[test]
fn one_hundred_attach_detach_cycles_release_sessions_and_handles() {
    let (_target, pid, _info) = start_target("process_session_attach_detach_stress");
    let engine = Engine::new();
    let baseline_handles = current_handle_count();

    for cycle in 0..100 {
        let session = engine
            .attach_pid(pid)
            .unwrap_or_else(|error| panic!("attach cycle {cycle} failed: {error:#}"));
        let id = session.id();
        drop(session);

        let detached = engine
            .detach()
            .unwrap_or_else(|error| panic!("detach cycle {cycle} failed: {error:#}"))
            .unwrap_or_else(|| panic!("detach cycle {cycle} returned no session"));
        assert_eq!(detached.id(), id);
        drop(detached);
        assert!(engine.active_session().unwrap().is_none());
        assert!(engine.sessions().session(id).unwrap().is_none());
    }

    let final_handles = current_handle_count();
    assert!(
        final_handles <= baseline_handles + 2,
        "handle count grew from {baseline_handles} to {final_handles}"
    );
}
