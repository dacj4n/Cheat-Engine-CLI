//! Cross-bitness gates for an x64 CLI debugging and patching a real x86 target.

mod support;

use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ce::engine::backend::ProcessProvider;
use ce::engine::debug::{SuspendedThread, ThreadArchitecture};
use ce::platform::windows::WindowsProcessProvider;
use support::{configure_test_state, i686_test_target_exe, unique_output_path, ManagedChild};

fn start_wow64_target() -> (ManagedChild, u32, u64, String) {
    configure_test_state();
    let executable = i686_test_target_exe("ce-scene22");
    assert!(
        executable.is_file(),
        "i686 target is missing at {}; build ce-scene22 for i686-pc-windows-msvc",
        executable.display()
    );
    let info_path = unique_output_path("wow64-code-injection", "txt");
    let mut command = Command::new(executable);
    command
        .arg(&info_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start the WOW64 target");
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&info_path) {
            let mut lines = text.lines();
            if lines.next().and_then(|line| line.parse::<u32>().ok()) == Some(pid) {
                let fields: HashMap<_, _> = lines.filter_map(|line| line.split_once(':')).collect();
                if let (Some(health), Some(writer)) = (fields.get("health"), fields.get("writer")) {
                    let health_address =
                        u64::from_str_radix(health.trim_start_matches("0x"), 16).unwrap();
                    return (child, pid, health_address, (*writer).to_owned());
                }
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("WOW64 target exited before publishing state: {status}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("WOW64 target did not publish state before timeout")
}

fn start_wow64_tutorial9() -> (ManagedChild, u32, HashMap<String, String>) {
    configure_test_state();
    let executable = i686_test_target_exe("ce-tutorial-cli");
    assert!(
        executable.is_file(),
        "i686 Tutorial target is missing at {}",
        executable.display()
    );
    let info_path = unique_output_path("wow64-tutorial9", "txt");
    let mut command = Command::new(executable);
    command
        .arg(&info_path)
        .arg("9")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start the WOW64 Tutorial target");
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&info_path) {
            let mut lines = text.lines();
            if lines.next().and_then(|line| line.parse::<u32>().ok()) == Some(pid) {
                let fields = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect::<HashMap<_, _>>();
                if fields.contains_key("health") && fields.contains_key("root") {
                    return (child, pid, fields);
                }
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("WOW64 Tutorial target exited before publishing state: {status}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("WOW64 Tutorial target did not publish state before timeout")
}

fn start_wow64_structure_target() -> (ManagedChild, u32, Vec<(String, u64)>, u64) {
    configure_test_state();
    let executable = i686_test_target_exe("ce-scene23");
    assert!(
        executable.is_file(),
        "i686 structure target is missing at {}",
        executable.display()
    );
    let info_path = unique_output_path("wow64-structure", "txt");
    let mut command = Command::new(executable);
    command
        .arg(&info_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start the WOW64 structure target");
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&info_path) {
            let fields = text
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .collect::<HashMap<_, _>>();
            if let (Some(player), Some(enemy1), Some(enemy2), Some(writer)) = (
                fields.get("player"),
                fields.get("enemy1"),
                fields.get("enemy2"),
                fields.get("writer"),
            ) {
                let parse =
                    |value: &str| u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap();
                return (
                    child,
                    pid,
                    vec![
                        ("player".into(), parse(player)),
                        ("enemy1".into(), parse(enemy1)),
                        ("enemy2".into(), parse(enemy2)),
                    ],
                    parse(writer),
                );
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("WOW64 structure target exited before publishing state: {status}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("WOW64 structure target did not publish state before timeout")
}

#[test]
fn x64_cli_captures_and_compares_real_wow64_structures() {
    let (mut target, pid, instances, _) = start_wow64_structure_target();
    let definition = ce::storage::structure_store::create_definition(
        "Wow64Actor".into(),
        32,
        vec![ce::engine::structure::parse_field("team@0:u32").unwrap()],
    )
    .unwrap();
    let engine = ce::engine::Engine::new();
    ce::engine::process::attach_process(&engine, &pid.to_string()).unwrap();
    let session = engine.active_session().unwrap().unwrap();
    assert_eq!(session.target().identity().pointer_width, 4);
    let first = ce::engine::structure::snapshot(&session, &definition.id, &instances).unwrap();
    send_command(&mut target, "p");
    thread::sleep(Duration::from_millis(100));
    let second = ce::engine::structure::snapshot(&session, &definition.id, &instances).unwrap();
    let comparison = ce::engine::structure::compare(
        &[first.id, second.id],
        ce::engine::structure::StructureCompareFilter::Changed,
        true,
        8,
    )
    .unwrap();
    assert!(comparison.candidates.iter().any(|candidate| {
        candidate.offset == 4 && candidate.source == "auto_guess" && candidate.changed
    }));
    engine.detach().unwrap();
    send_command(&mut target, "q");
}

#[test]
fn x64_cli_conditionally_injects_and_restores_real_wow64_writer() {
    let (mut target, pid, instances, writer) = start_wow64_structure_target();
    let player = instances[0].1;
    let enemy = instances[1].1;
    let engine = ce::engine::Engine::new();
    ce::engine::process::attach_process(&engine, &pid.to_string()).unwrap();
    assert_eq!(
        engine
            .active_session()
            .unwrap()
            .unwrap()
            .target()
            .identity()
            .pointer_width,
        4
    );
    let original = ce::engine::memory::read_raw(&engine, writer as usize, 8).unwrap();
    engine.detach().unwrap();
    let expected = original
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let restore = original
        .iter()
        .map(|byte| format!("0x{byte:02X}"))
        .collect::<Vec<_>>()
        .join(",");
    let script = unique_output_path("wow64-shared-code", "aa");
    std::fs::write(
        &script,
        format!(
            "[ENABLE]\nalloc(newmem,4096,0x{writer:X})\nassert(0x{writer:X},{expected})\nnewmem:\nmov ecx,dword ptr [esp+4]\ncmp dword ptr [ecx],1\njne originalcode\nadd dword ptr [ecx+4],2\noriginalcode:\ndb {restore}\n0x{writer:X}:\njmp newmem\n[DISABLE]\n0x{writer:X}:\ndb {restore}\ndealloc(newmem)\n"
        ),
    )
    .unwrap();
    let enabled = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "script",
            "enable",
        ])
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        enabled.status.success(),
        "WOW64 shared code enable failed: {}",
        String::from_utf8_lossy(&enabled.stderr)
    );
    let enabled: serde_json::Value = serde_json::from_slice(&enabled.stdout).unwrap();
    let instance_id = enabled["data"][0]["id"].as_str().unwrap();
    send_command(&mut target, "p");
    send_command(&mut target, "e");
    thread::sleep(Duration::from_millis(100));
    let engine = ce::engine::Engine::new();
    ce::engine::process::attach_process(&engine, &pid.to_string()).unwrap();
    assert_eq!(read_i32(&engine, player + 4), 101);
    assert_eq!(read_i32(&engine, enemy + 4), 99);
    engine.detach().unwrap();
    let disabled = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "script",
            "disable",
            instance_id,
        ])
        .output()
        .unwrap();
    assert!(
        disabled.status.success(),
        "WOW64 shared code disable failed: {}",
        String::from_utf8_lossy(&disabled.stderr)
    );
    send_command(&mut target, "p");
    send_command(&mut target, "e");
    thread::sleep(Duration::from_millis(100));
    let engine = ce::engine::Engine::new();
    ce::engine::process::attach_process(&engine, &pid.to_string()).unwrap();
    assert_eq!(read_i32(&engine, player + 4), 100);
    assert_eq!(read_i32(&engine, enemy + 4), 98);
    engine.detach().unwrap();
    send_command(&mut target, "q");
}

fn send_command(target: &mut ManagedChild, command: &str) {
    let stdin = target.stdin.as_mut().expect("WOW64 target stdin is piped");
    writeln!(stdin, "{command}").unwrap();
    stdin.flush().unwrap();
}

fn read_i32(engine: &ce::engine::Engine, address: u64) -> i32 {
    let bytes = ce::engine::memory::read_raw(engine, address as usize, 4).unwrap();
    i32::from_le_bytes(bytes.try_into().unwrap())
}

fn wait_for_i32(engine: &ce::engine::Engine, address: u64, expected: i32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if read_i32(engine, address) == expected {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "WOW64 value at 0x{address:X} did not become {expected}; current={}",
        read_i32(engine, address)
    );
}

#[test]
fn wow64_pointer_scan_survives_restart_and_relocation() {
    let state = tempfile::tempdir().unwrap();
    let (mut first, first_pid, first_fields) = start_wow64_tutorial9();
    let map = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &first_pid.to_string(),
            "--output",
            "json",
            "--state-dir",
        ])
        .arg(state.path())
        .args(["pointer", "map", "create"])
        .output()
        .unwrap();
    assert!(map.status.success());
    let map: serde_json::Value = serde_json::from_slice(&map.stdout).unwrap();
    assert_eq!(map["data"]["pointer_width"], 4);
    let map_id = map["data"]["id"].as_str().unwrap();
    let scan = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(state.path())
        .args([
            "pointer",
            "scan",
            map_id,
            first_fields.get("health").unwrap(),
            "--depth",
            "4",
            "--max-offset",
            "64",
            "--module",
            "ce-tutorial-cli.exe",
        ])
        .output()
        .unwrap();
    assert!(
        scan.status.success(),
        "WOW64 pointer traversal failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let scan: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert!(scan["data"]["entries"].as_u64().unwrap() > 0);
    let scan_id = scan["data"]["id"].as_str().unwrap().to_string();
    send_command(&mut first, "q");
    first.wait().unwrap();

    let (mut second, second_pid, second_fields) = start_wow64_tutorial9();
    assert_ne!(first_pid, second_pid);
    let rescan = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &second_pid.to_string(),
            "--output",
            "json",
            "--state-dir",
        ])
        .arg(state.path())
        .args([
            "pointer",
            "rescan",
            &scan_id,
            second_fields.get("health").unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rescan.status.success(),
        "WOW64 pointer rescan failed: {}",
        String::from_utf8_lossy(&rescan.stderr)
    );
    let rescan: serde_json::Value = serde_json::from_slice(&rescan.stdout).unwrap();
    assert_eq!(rescan["data"]["rescan_generation"], 1);
    assert!(rescan["data"]["entries"].as_u64().unwrap() > 0);
    let rescan_id = rescan["data"]["id"].as_str().unwrap().to_string();

    let expression = format!(
        "[[[[{}]+{}]+{}]+{}]+{}",
        second_fields.get("root").unwrap(),
        second_fields.get("offset1").unwrap(),
        second_fields.get("offset2").unwrap(),
        second_fields.get("offset3").unwrap(),
        second_fields.get("health_offset").unwrap()
    );
    let engine = ce::engine::Engine::new();
    engine.attach_pid(second_pid).unwrap();
    let expression: ce::engine::address::AddressExpression = expression.parse().unwrap();
    let before = expression.resolve(&engine).unwrap();
    send_command(&mut second, "r");
    thread::sleep(Duration::from_millis(100));
    let after = expression.resolve(&engine).unwrap();
    assert_ne!(before, after);
    assert!(after <= u64::from(u32::MAX));
    engine.detach().unwrap();
    let rescan_again = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &second_pid.to_string(),
            "--output",
            "json",
            "--state-dir",
        ])
        .arg(state.path())
        .args(["pointer", "rescan", &rescan_id, &format!("0x{after:X}")])
        .output()
        .unwrap();
    assert!(rescan_again.status.success());
    let rescan_again: serde_json::Value = serde_json::from_slice(&rescan_again.stdout).unwrap();
    assert_eq!(rescan_again["data"]["rescan_generation"], 2);
    assert!(rescan_again["data"]["entries"].as_u64().unwrap() > 0);
    send_command(&mut second, "q");
}

#[test]
fn wow64_context_trace_and_code_injection_restore_gate() {
    let (mut target, pid, health, writer) = start_wow64_target();
    assert!(health <= u64::from(u32::MAX));

    let backend = WindowsProcessProvider.open(pid).unwrap();
    assert!(!backend.info().is_64bit);
    assert_eq!(backend.identity().pointer_width, 4);
    let debug = backend
        .debug_backend()
        .expect("WOW64 target must expose debugger capabilities");
    let thread = debug.threads().unwrap().into_iter().next().unwrap();
    assert_eq!(thread.architecture(), ThreadArchitecture::X86);
    let suspended = SuspendedThread::acquire(thread).unwrap();
    let context = suspended.context().unwrap();
    assert_eq!(context.architecture, ThreadArchitecture::X86);
    assert!(context.instruction_pointer <= u64::from(u32::MAX));
    assert!(context.stack_pointer <= u64::from(u32::MAX));
    let initial_trap_flag = context.flags & 0x100;
    suspended.resume().unwrap();

    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let pointer_state = tempfile::tempdir().unwrap();
    let pointer_map = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "--state-dir",
        ])
        .arg(pointer_state.path())
        .args(["pointer", "map", "create"])
        .output()
        .unwrap();
    assert!(
        pointer_map.status.success(),
        "WOW64 pointer-map creation failed: {}",
        String::from_utf8_lossy(&pointer_map.stderr)
    );
    let pointer_map: serde_json::Value = serde_json::from_slice(&pointer_map.stdout).unwrap();
    assert_eq!(pointer_map["data"]["pointer_width"], 4);
    assert_eq!(pointer_map["data"]["alignment"], 4);
    assert!(pointer_map["data"]["entries"].as_u64().unwrap() > 0);
    assert_eq!(pointer_map["data"]["checksum_verified"], true);
    let writer_address = u64::from_str_radix(writer.trim_start_matches("0x"), 16).unwrap();
    let original_entry = ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap();

    let execute_trace = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "execute",
            &writer,
            "--count",
            "1",
            "--timeout",
            "10000",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(400));
    send_command(&mut target, "c");
    let execute_output = execute_trace.wait_with_output().unwrap();
    assert!(
        execute_output.status.success(),
        "WOW64 execute trace failed: {}",
        String::from_utf8_lossy(&execute_output.stderr)
    );
    let execute_json: serde_json::Value = serde_json::from_slice(&execute_output.stdout).unwrap();
    assert_eq!(execute_json["data"]["captured_hits"], 1);
    assert_eq!(
        execute_json["data"]["hits"][0]["context"]["architecture"],
        "x86"
    );
    assert!(execute_json["data"]["hits"][0]["module"]["name"]
        .as_str()
        .is_some_and(|name| name.eq_ignore_ascii_case("ce-scene22.exe")));
    let execute_ip = execute_json["data"]["hits"][0]["context"]["instruction_pointer"]
        .as_str()
        .unwrap();
    assert!(
        u64::from_str_radix(execute_ip.trim_start_matches("0x"), 16).unwrap()
            <= u64::from(u32::MAX)
    );
    wait_for_i32(&engine, health, 99);

    let trace = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "writes",
            &format!("0x{health:X}"),
            "--size",
            "4",
            "--count",
            "1",
            "--timeout",
            "10000",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(400));
    send_command(&mut target, "c");
    let trace_output = trace.wait_with_output().unwrap();
    assert!(
        trace_output.status.success(),
        "WOW64 write trace failed: {}",
        String::from_utf8_lossy(&trace_output.stderr)
    );
    let trace_json: serde_json::Value = serde_json::from_slice(&trace_output.stdout).unwrap();
    assert_eq!(
        trace_json["data"]["captured_hits"],
        1,
        "unexpected WOW64 trace result: {trace_json}; target status: {:?}",
        target.try_wait().unwrap()
    );
    assert_eq!(
        trace_json["data"]["hits"][0]["memory"]["effective_address"],
        format!("0x{health:X}")
    );
    assert_eq!(
        trace_json["data"]["hits"][0]["context"]["architecture"],
        "x86"
    );
    for register in ["rax", "rbx", "rcx", "rdx", "stack_pointer"] {
        let value = trace_json["data"]["hits"][0]["context"][register]
            .as_str()
            .unwrap();
        assert!(
            u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap() <= u64::from(u32::MAX)
        );
    }
    wait_for_i32(&engine, health, 98);
    let protections_before_guard = backend.protection_regions(health, 16).unwrap();

    let guard_trace = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "writes",
            &format!("0x{:X}", health + 1),
            "--size",
            "16",
            "--backend",
            "guard",
            "--count",
            "1",
            "--timeout",
            "10000",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(400));
    send_command(&mut target, "c");
    let guard_output = guard_trace.wait_with_output().unwrap();
    assert!(
        guard_output.status.success(),
        "WOW64 guard trace failed: {}",
        String::from_utf8_lossy(&guard_output.stderr)
    );
    let guard_json: serde_json::Value = serde_json::from_slice(&guard_output.stdout).unwrap();
    assert_eq!(guard_json["data"]["backend"], "guard");
    assert_eq!(guard_json["data"]["captured_hits"], 1);
    assert_eq!(
        guard_json["data"]["hits"][0]["context"]["architecture"],
        "x86"
    );
    wait_for_i32(&engine, health, 97);
    assert_eq!(
        backend.protection_regions(health, 16).unwrap(),
        protections_before_guard
    );
    let thread = debug.threads().unwrap().into_iter().next().unwrap();
    let suspended = SuspendedThread::acquire(thread).unwrap();
    assert_eq!(
        suspended.context().unwrap().flags & 0x100,
        initial_trap_flag
    );
    suspended.resume().unwrap();
    ce::engine::memory::write_memory(
        &engine,
        health as usize,
        "98",
        &ce::engine::scan::types::ValueType::I32,
    )
    .unwrap();

    let applied = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "patch",
            "inject",
            &writer,
            "83",
            "01",
            "02",
            "--overwrite",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "WOW64 injection failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    let patch_id = applied["data"][0]["id"].as_str().unwrap();
    let cave = applied["data"][0]["allocation"]["address"]
        .as_str()
        .unwrap();
    let cave_address = u64::from_str_radix(cave.trim_start_matches("0x"), 16).unwrap();
    assert!(cave_address <= u64::from(u32::MAX));

    send_command(&mut target, "c");
    wait_for_i32(&engine, health, 100);
    assert!(target.try_wait().unwrap().is_none());

    let restored = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "patch",
            "restore",
            patch_id,
        ])
        .output()
        .unwrap();
    assert!(
        restored.status.success(),
        "WOW64 restore failed: {}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert!(ce::engine::memory::read_raw(&engine, cave_address as usize, 1).is_err());
    send_command(&mut target, "c");
    wait_for_i32(&engine, health, 99);

    let expected = original_entry
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let restore = original_entry
        .iter()
        .map(|byte| format!("0x{byte:02X}"))
        .collect::<Vec<_>>()
        .join(",");
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("wow64-code-cave.aa");
    std::fs::write(
        &script,
        format!(
            "[ENABLE]\nalloc(newmem,4096,{writer})\nassert({writer},{expected})\nnewmem:\nadd dword ptr [ecx],1\nadd dword ptr [ecx],1\n{writer}:\njmp newmem\n[DISABLE]\n{writer}:\ndb {restore}\ndealloc(newmem)\n"
        ),
    )
    .unwrap();
    let enabled = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "script",
            "enable",
        ])
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        enabled.status.success(),
        "WOW64 AA code-cave enable failed: {}",
        String::from_utf8_lossy(&enabled.stderr)
    );
    let enabled: serde_json::Value = serde_json::from_slice(&enabled.stdout).unwrap();
    assert_eq!(enabled["data"][0]["kind"], "code_cave");
    let instance_id = enabled["data"][0]["id"].as_str().unwrap();
    let aa_patch_id = enabled["data"][0]["patch_id"].as_str().unwrap();
    let patches = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "patch",
            "list",
        ])
        .output()
        .unwrap();
    assert!(patches.status.success());
    let patches: serde_json::Value = serde_json::from_slice(&patches.stdout).unwrap();
    let aa_cave = patches["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|patch| patch["id"] == aa_patch_id)
        .unwrap()["allocation"]["address"]
        .as_str()
        .unwrap();
    let aa_cave_address = u64::from_str_radix(aa_cave.trim_start_matches("0x"), 16).unwrap();
    assert!(aa_cave_address <= u64::from(u32::MAX));
    send_command(&mut target, "c");
    wait_for_i32(&engine, health, 101);

    let disabled = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "script",
            "disable",
            instance_id,
        ])
        .output()
        .unwrap();
    assert!(
        disabled.status.success(),
        "WOW64 AA code-cave disable failed: {}",
        String::from_utf8_lossy(&disabled.stderr)
    );
    assert!(ce::engine::memory::read_raw(&engine, aa_cave_address as usize, 1).is_err());
    assert_eq!(
        ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap(),
        original_entry
    );
    send_command(&mut target, "c");
    wait_for_i32(&engine, health, 100);
    assert!(target.try_wait().unwrap().is_none());

    let aob_script = directory.path().join("wow64-aob-code-cave.aa");
    std::fs::write(
        &aob_script,
        format!(
            "[ENABLE]\naobscanmodule(INJECT,ce-scene22.exe,{expected})\nalloc(newmem,4096,INJECT)\nassert(INJECT,{expected})\nnewmem:\ndb 0x83,0x01,0x02\nINJECT:\njmp newmem\nregistersymbol(INJECT)\n[DISABLE]\nunregistersymbol(INJECT)\nINJECT:\ndb {restore}\ndealloc(newmem)\n"
        ),
    )
    .unwrap();
    let aob_enabled = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "script",
            "enable",
        ])
        .arg(&aob_script)
        .output()
        .unwrap();
    assert!(
        aob_enabled.status.success(),
        "WOW64 AOB AA code-cave enable failed: {}",
        String::from_utf8_lossy(&aob_enabled.stderr)
    );
    let aob_enabled: serde_json::Value = serde_json::from_slice(&aob_enabled.stdout).unwrap();
    assert_eq!(aob_enabled["data"][0]["resolved_address"], writer);
    assert_eq!(
        aob_enabled["data"][0]["registered_symbols"]["INJECT"],
        writer
    );
    let aob_instance_id = aob_enabled["data"][0]["id"].as_str().unwrap();
    let symbol_read = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "read",
            "inject",
            "--type",
            "bytes",
            "--count",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        symbol_read.status.success(),
        "WOW64 registered symbol read failed: {}",
        String::from_utf8_lossy(&symbol_read.stderr)
    );
    send_command(&mut target, "c");
    wait_for_i32(&engine, health, 102);

    let aob_disabled = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "script",
            "disable",
            aob_instance_id,
        ])
        .output()
        .unwrap();
    assert!(
        aob_disabled.status.success(),
        "WOW64 AOB AA code-cave disable failed: {}",
        String::from_utf8_lossy(&aob_disabled.stderr)
    );
    assert_eq!(
        ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap(),
        original_entry
    );
    send_command(&mut target, "c");
    wait_for_i32(&engine, health, 101);
    assert!(target.try_wait().unwrap().is_none());
    engine.detach().unwrap();
    send_command(&mut target, "q");
}
