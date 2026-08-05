//! End-to-end tests for the stable machine-output envelope.

mod support;

use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows::Win32::System::Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};
use windows::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
    CREATE_NEW_PROCESS_GROUP, PROCESS_INFORMATION, STARTUPINFOW,
};

use ce::engine::backend::ProcessProvider;
use ce::platform::windows::WindowsProcessProvider;

use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};

fn start_memory_target() -> (ManagedChild, u32, String) {
    configure_test_state();
    let info_path = unique_output_path("output_contract_target", "txt");
    let mut command = Command::new(test_target_exe("ce-target"));
    command.arg(&info_path).stdout(std::process::Stdio::null());
    let child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start ce-target.exe");
    let pid = child.id();

    for _ in 0..30 {
        thread::sleep(Duration::from_millis(100));
        if let Ok(content) = std::fs::read_to_string(&info_path) {
            let mut lines = content.lines();
            if lines.next().and_then(|line| line.parse::<u32>().ok()) != Some(pid) {
                continue;
            }
            if let Some(address) = lines
                .nth(1)
                .and_then(|line| line.split(',').next())
                .map(str::to_string)
            {
                return (child, pid, address);
            }
        }
    }
    panic!("ce-target.exe did not publish its memory addresses");
}

fn start_trace_target() -> (ManagedChild, u32, String, String) {
    configure_test_state();
    let info_path = unique_output_path("output_contract_trace", "txt");
    let mut command = Command::new(test_target_exe("ce-scene20"));
    command
        .arg(&info_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start ce-scene20.exe");
    let pid = child.id();

    for _ in 0..50 {
        thread::sleep(Duration::from_millis(100));
        if let Ok(content) = std::fs::read_to_string(&info_path) {
            let mut lines = content.lines();
            if lines.next().and_then(|line| line.parse::<u32>().ok()) != Some(pid) {
                continue;
            }
            let fields: std::collections::HashMap<_, _> = lines
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name, value.to_owned()))
                .collect();
            if let (Some(address), Some(health)) = (fields.get("attack_func"), fields.get("health"))
            {
                return (child, pid, address.clone(), health.clone());
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("ce-scene20.exe exited before publishing trace address: {status}");
        }
    }
    panic!("ce-scene20.exe did not publish its trace address");
}

fn start_pointer_target() -> (ManagedChild, u32, String, String) {
    configure_test_state();
    let info_path = unique_output_path("output_contract_pointer", "txt");
    let mut command = Command::new(test_target_exe("ce-scene21"));
    command
        .arg(&info_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start ce-scene21.exe");
    let pid = child.id();
    for _ in 0..50 {
        thread::sleep(Duration::from_millis(100));
        if let Ok(content) = std::fs::read_to_string(&info_path) {
            let fields: std::collections::HashMap<_, _> = content
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name, value.to_owned()))
                .collect();
            if let (Some(slot), Some(value)) =
                (fields.get("pointer_slot"), fields.get("initial_value"))
            {
                return (child, pid, slot.clone(), value.clone());
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("ce-scene21.exe exited before publishing pointers: {status}");
        }
    }
    panic!("ce-scene21.exe did not publish pointer state");
}

fn start_injection_target() -> (ManagedChild, u32, String, String) {
    configure_test_state();
    let info_path = unique_output_path("output_contract_injection", "txt");
    let mut command = Command::new(test_target_exe("ce-scene22"));
    command
        .arg(&info_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start ce-scene22.exe");
    let pid = child.id();
    for _ in 0..50 {
        thread::sleep(Duration::from_millis(100));
        if let Ok(content) = std::fs::read_to_string(&info_path) {
            let fields: std::collections::HashMap<_, _> = content
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name, value.to_owned()))
                .collect();
            if let (Some(health), Some(writer)) = (fields.get("health"), fields.get("writer")) {
                return (child, pid, health.clone(), writer.clone());
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("ce-scene22.exe exited before publishing injection state: {status}");
        }
    }
    panic!("ce-scene22.exe did not publish injection state");
}

fn start_structure_target() -> (ManagedChild, u32, Vec<String>, String) {
    configure_test_state();
    let info_path = unique_output_path("output_contract_structure", "txt");
    let mut command = Command::new(test_target_exe("ce-scene23"));
    command
        .arg(&info_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start ce-scene23.exe");
    let pid = child.id();
    for _ in 0..50 {
        thread::sleep(Duration::from_millis(100));
        if let Ok(content) = std::fs::read_to_string(&info_path) {
            let fields: std::collections::HashMap<_, _> = content
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name, value.to_owned()))
                .collect();
            if let (Some(player), Some(enemy1), Some(enemy2), Some(writer)) = (
                fields.get("player"),
                fields.get("enemy1"),
                fields.get("enemy2"),
                fields.get("writer"),
            ) {
                return (
                    child,
                    pid,
                    vec![player.clone(), enemy1.clone(), enemy2.clone()],
                    writer.clone(),
                );
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("ce-scene23.exe exited before publishing structure state: {status}");
        }
    }
    panic!("ce-scene23.exe did not publish structure state");
}

fn structure_command(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json"])
        .args(arguments)
        .output()
        .expect("failed to execute structure command");
    assert!(
        output.status.success(),
        "structure command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn persisted_trace_count() -> usize {
    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "trace", "list"])
        .output()
        .expect("failed to list persisted traces");
    assert!(
        output.status.success(),
        "trace list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["data"]["total"]
        .as_u64()
        .unwrap() as usize
}

fn send_trace_command(target: &mut ManagedChild, command: &str) {
    let stdin = target.stdin.as_mut().expect("trace target stdin is piped");
    writeln!(stdin, "{command}").unwrap();
    stdin.flush().unwrap();
}

fn read_target_i32(engine: &ce::engine::Engine, address: u64) -> i32 {
    let bytes = ce::engine::memory::read_raw(engine, address as usize, 4).unwrap();
    i32::from_le_bytes(bytes.try_into().unwrap())
}

fn wait_for_target_i32(engine: &ce::engine::Engine, address: u64, expected: i32) {
    for _ in 0..50 {
        if read_target_i32(engine, address) == expected {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "target value at 0x{address:X} did not become {expected}; current={}",
        read_target_i32(engine, address)
    );
}

fn start_cancellable_ce(arguments: &str) -> PROCESS_INFORMATION {
    let executable = std::path::PathBuf::from(env!("CARGO_BIN_EXE_ce"));
    let application = executable
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let command = format!("\"{}\" {arguments}", executable.display());
    let mut command = std::ffi::OsStr::new(&command)
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    unsafe {
        // SAFETY: application and command are writable NUL-terminated buffers;
        // the returned process handle is owned by cancel_cancellable_ce.
        CreateProcessW(
            PCWSTR(application.as_ptr()),
            PWSTR(command.as_mut_ptr()),
            None,
            None,
            false,
            CREATE_NEW_PROCESS_GROUP,
            None,
            PCWSTR::null(),
            &startup,
            &mut process,
        )
        .expect("failed to start cancellable ce process");
        CloseHandle(process.hThread).unwrap();
    }
    process
}

fn cancel_cancellable_ce(process: PROCESS_INFORMATION) -> u32 {
    unsafe {
        GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, process.dwProcessId)
            .expect("failed to cancel ce process");
    }
    let wait = unsafe { WaitForSingleObject(process.hProcess, 15_000) };
    if wait != WAIT_OBJECT_0 {
        unsafe {
            TerminateProcess(process.hProcess, 99).unwrap();
            let _ = WaitForSingleObject(process.hProcess, 5_000);
            CloseHandle(process.hProcess).unwrap();
        }
        panic!("cancelled ce process did not exit within 15 seconds");
    }
    let mut exit_code = 0;
    unsafe {
        GetExitCodeProcess(process.hProcess, &mut exit_code).unwrap();
        CloseHandle(process.hProcess).unwrap();
    }
    exit_code
}

#[test]
fn process_list_json_is_one_parseable_command_result() {
    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "ps", "--name", "ce-output-no-match"])
        .output()
        .expect("failed to execute ce");

    assert!(
        output.status.success(),
        "ce failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout must contain exactly one JSON value");
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["command"], "process.list");
    assert_eq!(json["ok"], true);
    assert_eq!(json["warnings"], serde_json::json!([]));
    assert!(json["data"].is_array());
}

#[test]
fn invalid_output_format_is_rejected() {
    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "xml", "ps"])
        .output()
        .expect("failed to execute ce");

    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid output format"));
}

#[test]
fn default_help_contains_only_the_supported_command_surface() {
    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .arg("--help")
        .output()
        .expect("failed to execute ce --help");
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    for command in [
        "ps",
        "attach",
        "detach",
        "status",
        "modules",
        "read",
        "write",
        "scan",
        "dump",
        "disasm",
        "freeze",
        "patch",
        "script",
        "watch",
        "trace",
        "pointer",
        "inspect",
        "asm",
        "table",
        "completion",
        "repl",
    ] {
        assert!(help.contains(command), "help is missing {command}");
    }
    for removed in [
        "  speed ",
        "  inject ",
        "  scanner ",
        "  breakpoint ",
        "  dissect ",
        "  compare ",
        "  connect ",
        "experimental",
    ] {
        assert!(!help.contains(removed), "help still contains {removed}");
    }
}

#[test]
fn structure_snapshots_compare_real_instances_and_detect_corruption() {
    let (mut target, pid, addresses, _) = start_structure_target();
    let defined = structure_command(&[
        "inspect",
        "structure",
        "define",
        "Actor",
        "--size",
        "32",
        "--field",
        "team@0:u32",
        "--field",
        "speed@8:f32",
        "--field",
        "flags@12:u32",
        "--field",
        "name@16:utf8[16]",
    ]);
    let definition_id = defined["data"]["id"].as_str().unwrap().to_owned();

    let snapshot = |definition_id: &str, addresses: &[String]| {
        let mut arguments = vec![
            "--process".to_owned(),
            pid.to_string(),
            "inspect".into(),
            "structure".into(),
            "snapshot".into(),
            "create".into(),
            definition_id.to_owned(),
        ];
        arguments.extend(addresses.iter().cloned());
        let references = arguments.iter().map(String::as_str).collect::<Vec<_>>();
        structure_command(&references)["data"]["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let first_id = snapshot(&definition_id, &addresses);

    let different = structure_command(&[
        "inspect",
        "structure",
        "compare",
        &first_id,
        "--filter",
        "different",
    ]);
    assert!(different["data"]["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|candidate| candidate["offset"] == 0 && candidate["field_name"] == "team"));

    writeln!(target.stdin.as_mut().unwrap(), "p").unwrap();
    target.stdin.as_mut().unwrap().flush().unwrap();
    thread::sleep(Duration::from_millis(100));
    let second_id = snapshot(&definition_id, &addresses);
    let changed = structure_command(&[
        "inspect",
        "structure",
        "compare",
        &first_id,
        &second_id,
        "--filter",
        "changed",
        "--auto-guess",
        "--guess-limit",
        "8",
    ]);
    assert!(changed["data"]["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|candidate| candidate["offset"] == 4
            && candidate["source"] == "auto_guess"
            && candidate["changed"] == true));

    let state = structure_command(&["state", "list"]);
    assert!(state["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["domain"] == "structure_snapshot" && entry["id"] == second_id));

    let remove = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["inspect", "structure", "remove", &definition_id])
        .output()
        .unwrap();
    assert!(!remove.status.success());
    assert!(String::from_utf8_lossy(&remove.stderr).contains("referenced by a snapshot"));

    let data_path = ce::state::root()
        .join("structures")
        .join("snapshots")
        .join(&second_id)
        .join("data.bin");
    let mut data = std::fs::read(&data_path).unwrap();
    data[0] ^= 0xFF;
    std::fs::write(&data_path, data).unwrap();
    let corrupted = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["inspect", "structure", "snapshot", "show", &second_id])
        .output()
        .unwrap();
    assert!(!corrupted.status.success());
    assert!(String::from_utf8_lossy(&corrupted.stderr).contains("checksum is inconsistent"));

    let pruned = structure_command(&["state", "prune", "--older-than-days", "0", "--apply"]);
    assert!(pruned["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["domain"] == "structure_snapshot" && entry["id"] == second_id));
    assert!(!data_path.exists());
    assert!(ce::state::root()
        .join("pruned")
        .join("structure-snapshots")
        .join(&second_id)
        .join("data.bin")
        .is_file());
}

#[test]
fn shared_code_condition_changes_only_selected_actor_and_restores() {
    let (mut target, pid, addresses, writer) = start_structure_target();
    let player = u64::from_str_radix(addresses[0].trim_start_matches("0x"), 16).unwrap();
    let enemy = u64::from_str_radix(addresses[1].trim_start_matches("0x"), 16).unwrap();
    let writer_address = u64::from_str_radix(writer.trim_start_matches("0x"), 16).unwrap();
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let expected = ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap();
    let expected_text = expected
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    engine.detach().unwrap();

    let script = unique_output_path("shared-code", "aa");
    std::fs::write(
        &script,
        format!(
            "[ENABLE]\nalloc(newmem,4096,0x{writer_address:X})\nassert(0x{writer_address:X},{expected_text})\nnewmem:\ncmp dword ptr [rcx],1\njne originalcode\nadd dword ptr [rcx+4],2\noriginalcode:\ndb {expected}\n0x{writer_address:X}:\njmp newmem\n[DISABLE]\n0x{writer_address:X}:\ndb {expected}\ndealloc(newmem)\n",
            expected = expected
                .iter()
                .map(|byte| format!("0x{byte:02X}"))
                .collect::<Vec<_>>()
                .join(",")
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
        "shared code enable failed: {}",
        String::from_utf8_lossy(&enabled.stderr)
    );
    let instance: serde_json::Value = serde_json::from_slice(&enabled.stdout).unwrap();
    let instance_id = instance["data"][0]["id"].as_str().unwrap().to_owned();

    for (command, expected_key) in [
        ("regions", "inspect.regions"),
        ("symbols", "inspect.symbols"),
        ("allocations", "inspect.allocations"),
    ] {
        let inspected = Command::new(env!("CARGO_BIN_EXE_ce"))
            .args([
                "--process",
                &pid.to_string(),
                "--output",
                "json",
                "inspect",
                command,
            ])
            .output()
            .unwrap();
        assert!(
            inspected.status.success(),
            "{command} inspect failed: {}",
            String::from_utf8_lossy(&inspected.stderr)
        );
        let inspected: serde_json::Value = serde_json::from_slice(&inspected.stdout).unwrap();
        assert_eq!(inspected["command"], expected_key);
        assert!(inspected["data"]
            .as_array()
            .is_some_and(|entries| !entries.is_empty()));
    }

    send_trace_command(&mut target, "p");
    thread::sleep(Duration::from_millis(100));
    send_trace_command(&mut target, "e");
    thread::sleep(Duration::from_millis(100));
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    assert_eq!(read_target_i32(&engine, player + 4), 101);
    assert_eq!(read_target_i32(&engine, enemy + 4), 99);
    engine.detach().unwrap();

    let disabled = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "script",
            "disable",
            &instance_id,
        ])
        .output()
        .unwrap();
    assert!(
        disabled.status.success(),
        "shared code disable failed: {}",
        String::from_utf8_lossy(&disabled.stderr)
    );
    send_trace_command(&mut target, "p");
    thread::sleep(Duration::from_millis(100));
    send_trace_command(&mut target, "e");
    thread::sleep(Duration::from_millis(100));
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    assert_eq!(read_target_i32(&engine, player + 4), 100);
    assert_eq!(read_target_i32(&engine, enemy + 4), 98);
    engine.detach().unwrap();
    send_trace_command(&mut target, "q");
}

#[test]
fn auto_assembler_check_is_read_only_strict_and_machine_stable() {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("safe.aa");
    std::fs::write(
        &script,
        "[ENABLE]\nalloc(newmem,64)\nregistersymbol(newmem)\nnewmem:\nnop\ndb 1,0x2\n[DISABLE]\nunregistersymbol(newmem)\ndealloc(newmem)\n",
    )
    .unwrap();
    let checked = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "script", "check"])
        .arg(&script)
        .args(["--bitness", "32"])
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "script check failed: {}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(json["command"], "script.check");
    assert_eq!(json["data"]["schema_version"], 1);
    assert_eq!(json["data"]["bitness"], 32);
    assert_eq!(json["data"]["enable"]["statement_count"], 5);
    assert_eq!(json["data"]["disable"]["statement_count"], 2);

    let raw = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "raw", "script", "check"])
        .arg(&script)
        .output()
        .unwrap();
    assert!(raw.status.success());
    let raw = String::from_utf8(raw.stdout).unwrap();
    assert!(raw.ends_with("\t64\t5\t2\n"));

    std::fs::write(&script, "[ENABLE]\ninclude(evil)\n[DISABLE]\nnop\n").unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "script", "check"])
        .arg(&script)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&rejected.stderr).unwrap();
    assert_eq!(error["command"], "script");
    assert_eq!(error["error"]["code"], 2);
    assert!(error["error"]["message"]
        .as_str()
        .unwrap()
        .contains("unsupported"));
}

#[test]
fn auto_assembler_enable_disable_is_asserted_recoverable_and_idempotent() {
    let (_target, pid, address) = start_memory_target();
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let address_value = u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap();
    let original = ce::engine::memory::read_raw(&engine, address_value as usize, 4).unwrap();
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
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("single-write.aa");
    std::fs::write(
        &script,
        format!(
            "[ENABLE]\nassert({address},{expected})\n{address}:\ndd 777\n[DISABLE]\n{address}:\ndb {restore}\n"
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
        "script enable failed: {}",
        String::from_utf8_lossy(&enabled.stderr)
    );
    let enabled: serde_json::Value = serde_json::from_slice(&enabled.stdout).unwrap();
    assert_eq!(enabled["command"], "script.enable");
    assert_eq!(enabled["data"][0]["state"], "enabled");
    let instance_id = enabled["data"][0]["id"].as_str().unwrap();
    assert!(enabled["data"][0]["patch_id"].as_str().is_some());
    assert_eq!(read_target_i32(&engine, address_value), 777);

    for _ in 0..2 {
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
            "script disable failed: {}",
            String::from_utf8_lossy(&disabled.stderr)
        );
        let disabled: serde_json::Value = serde_json::from_slice(&disabled.stdout).unwrap();
        assert_eq!(disabled["data"][0]["state"], "disabled");
        assert_eq!(
            ce::engine::memory::read_raw(&engine, address_value as usize, 4).unwrap(),
            original
        );
    }

    let listed = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "script", "list"])
        .output()
        .unwrap();
    assert!(listed.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["command"], "script.list");
    assert!(listed["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|instance| { instance["id"] == instance_id && instance["state"] == "disabled" }));

    let journal = ce::state::root()
        .join("scripts")
        .join(format!("{instance_id}.json"));
    let mut interrupted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
    interrupted["state"] = serde_json::json!("prepared");
    interrupted["patch_id"] = serde_json::Value::Null;
    std::fs::write(&journal, serde_json::to_vec_pretty(&interrupted).unwrap()).unwrap();
    let listed_prepared = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "script",
            "list",
        ])
        .output()
        .unwrap();
    assert!(listed_prepared.status.success());
    let listed_prepared: serde_json::Value =
        serde_json::from_slice(&listed_prepared.stdout).unwrap();
    assert!(listed_prepared["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|instance| instance["id"] == instance_id && instance["state"] == "prepared"));

    let plan = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "recover",
            "show",
            "script",
            instance_id,
        ])
        .output()
        .unwrap();
    assert!(plan.status.success());
    let plan: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan["command"], "recover.show");
    assert_eq!(plan["data"]["action"], "inspect_original_bytes");
    assert_eq!(plan["data"]["applicable"], true);

    let recovered = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "recover",
            "apply",
            "script",
            instance_id,
        ])
        .output()
        .unwrap();
    assert!(
        recovered.status.success(),
        "explicit recovery failed: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    let recovered: serde_json::Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert_eq!(recovered["command"], "recover.apply");
    assert_eq!(recovered["data"]["state"], "failed_rolled_back");

    let interrupted_enable = Command::new(env!("CARGO_BIN_EXE_ce"))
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
    assert!(interrupted_enable.status.success());
    let interrupted_enable: serde_json::Value =
        serde_json::from_slice(&interrupted_enable.stdout).unwrap();
    let orphan_instance_id = interrupted_enable["data"][0]["id"].as_str().unwrap();
    let orphan_patch_id = interrupted_enable["data"][0]["patch_id"].as_str().unwrap();
    assert_eq!(read_target_i32(&engine, address_value), 777);
    let orphan_journal = ce::state::root()
        .join("scripts")
        .join(format!("{orphan_instance_id}.json"));
    let mut orphan: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&orphan_journal).unwrap()).unwrap();
    orphan["state"] = serde_json::json!("prepared");
    orphan["patch_id"] = serde_json::Value::Null;
    std::fs::write(&orphan_journal, serde_json::to_vec_pretty(&orphan).unwrap()).unwrap();

    let inferred = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "recover",
            "show",
            "script",
            orphan_instance_id,
        ])
        .output()
        .unwrap();
    assert!(inferred.status.success());
    let inferred: serde_json::Value = serde_json::from_slice(&inferred.stdout).unwrap();
    assert_eq!(inferred["data"]["action"], "restore_inferred_patch");
    assert_eq!(inferred["data"]["patch_id"], orphan_patch_id);

    let recovered_orphan = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "recover",
            "apply",
            "script",
            orphan_instance_id,
        ])
        .output()
        .unwrap();
    assert!(
        recovered_orphan.status.success(),
        "orphan recovery failed: {}",
        String::from_utf8_lossy(&recovered_orphan.stderr)
    );
    assert_eq!(
        ce::engine::memory::read_raw(&engine, address_value as usize, 4).unwrap(),
        original
    );

    ce::engine::memory::write_memory(
        &engine,
        address_value as usize,
        "01 02 03 04",
        &ce::engine::scan::types::ValueType::Bytes,
    )
    .unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--process", &pid.to_string(), "script", "enable"])
        .arg(&script)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("assert failed"));
    assert_eq!(
        ce::engine::memory::read_raw(&engine, address_value as usize, 4).unwrap(),
        vec![1, 2, 3, 4]
    );
    ce::engine::memory::write_memory(
        &engine,
        address_value as usize,
        &expected,
        &ce::engine::scan::types::ValueType::Bytes,
    )
    .unwrap();
    engine.detach().unwrap();
}

#[test]
fn execute_trace_is_finite_json_and_leaves_the_target_running() {
    let (mut target, pid, address, _) = start_trace_target();
    let mut trace = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "execute",
            &address,
            "--count",
            "2",
            "--timeout",
            "10000",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to start execute trace");

    let mut completed = false;
    for _ in 0..100 {
        if trace.try_wait().unwrap().is_some() {
            completed = true;
            break;
        }
        let stdin = target.stdin.as_mut().expect("trace target stdin is piped");
        writeln!(stdin, "a").unwrap();
        stdin.flush().unwrap();
        thread::sleep(Duration::from_millis(100));
    }
    if !completed {
        let _ = trace.kill();
    }
    let output = trace.wait_with_output().unwrap();
    assert!(
        completed && output.status.success(),
        "trace failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("trace stdout must be one JSON value");
    assert_eq!(json["command"], "trace.execute");
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["address"], address);
    assert_eq!(json["data"]["requested_hits"], 2);
    assert_eq!(json["data"]["captured_hits"], 2);
    assert_eq!(json["data"]["timed_out"], false);
    assert_eq!(json["data"]["target_exited"], false);
    assert_eq!(json["data"]["hits"].as_array().unwrap().len(), 2);
    assert!(json["data"]["hits"][0]["module"]["name"]
        .as_str()
        .is_some_and(|name| name.ends_with(".exe")));
    assert_eq!(
        json["data"]["hits"][0]["context"]["instruction_pointer"],
        address
    );
    assert!(json["data"]["hits"][0]["context"]["stack_pointer"]
        .as_str()
        .is_some_and(|value| value.starts_with("0x")));
    let trace_id = json["data"]["trace_id"].as_str().unwrap();
    assert!(trace_id.starts_with(&format!("trace-{pid}-")));
    assert!(target.try_wait().unwrap().is_none());

    let listed = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output",
            "json",
            "trace",
            "list",
            "--kind",
            "execute",
            "--pid",
            &pid.to_string(),
            "--limit",
            "1",
        ])
        .output()
        .unwrap();
    assert!(listed.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["command"], "trace.list");
    assert_eq!(listed["data"]["returned"], 1);
    assert!(listed["data"]["traces"]
        .as_array()
        .unwrap()
        .iter()
        .any(|trace| {
            trace["id"] == trace_id
                && trace["kind"] == "execute"
                && trace["captured_hits"] == 2
                && trace["completion"] == "complete"
        }));

    let shown = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output", "json", "trace", "show", trace_id, "--offset", "1", "--limit", "1",
        ])
        .output()
        .unwrap();
    assert!(shown.status.success());
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["command"], "trace.show");
    assert_eq!(shown["data"]["session"]["id"], trace_id);
    assert_eq!(shown["data"]["session"]["target"]["pid"], pid);
    assert_eq!(shown["data"]["total_hits"], 2);
    assert_eq!(shown["data"]["filtered_hits"], 2);
    assert_eq!(shown["data"]["returned"], 1);
    assert_eq!(shown["data"]["hits"][0]["sequence"], 2);

    let unique = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output",
            "json",
            "trace",
            "show",
            trace_id,
            "--instruction",
            &address,
            "--unique-instruction",
        ])
        .output()
        .unwrap();
    assert!(unique.status.success());
    let unique: serde_json::Value = serde_json::from_slice(&unique.stdout).unwrap();
    assert_eq!(unique["data"]["filtered_hits"], 1);
    assert_eq!(unique["data"]["hits"][0]["instruction_address"], address);

    let module_name = json["data"]["hits"][0]["module"]["name"].as_str().unwrap();
    let by_module = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output",
            "json",
            "trace",
            "show",
            trace_id,
            "--module",
            &module_name.to_ascii_uppercase(),
        ])
        .output()
        .unwrap();
    assert!(by_module.status.success());
    let by_module: serde_json::Value = serde_json::from_slice(&by_module.stdout).unwrap();
    assert_eq!(by_module["data"]["filtered_hits"], 2);

    let thread_value = json["data"]["hits"][0]["thread_id"].as_u64().unwrap();
    let expected_thread_hits = json["data"]["hits"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|hit| hit["thread_id"].as_u64() == Some(thread_value))
        .count();
    let thread_id = thread_value.to_string();
    let by_thread = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output", "json", "trace", "show", trace_id, "--thread", &thread_id,
        ])
        .output()
        .unwrap();
    assert!(by_thread.status.success());
    let by_thread: serde_json::Value = serde_json::from_slice(&by_thread.stdout).unwrap();
    assert_eq!(
        by_thread["data"]["filtered_hits"],
        expected_thread_hits as u64
    );

    let timeout_output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "execute",
            &address,
            "--timeout",
            "250",
        ])
        .output()
        .expect("failed to run finite trace timeout");
    assert!(
        timeout_output.status.success(),
        "trace timeout failed: {}",
        String::from_utf8_lossy(&timeout_output.stderr)
    );
    let timeout_json: serde_json::Value = serde_json::from_slice(&timeout_output.stdout)
        .expect("trace timeout stdout must be one JSON value");
    assert_eq!(timeout_json["data"]["captured_hits"], 0);
    assert_eq!(timeout_json["data"]["timed_out"], true);
    assert!(timeout_json["data"]["trace_id"].as_str().is_some());
    assert!(target.try_wait().unwrap().is_none());

    let stdin = target.stdin.as_mut().expect("trace target stdin is piped");
    writeln!(stdin, "q").unwrap();
    stdin.flush().unwrap();
}

#[test]
fn data_trace_writes_and_accesses_resolve_real_instructions() {
    let (mut target, pid, _, health) = start_trace_target();

    for (mode, backend) in [
        ("writes", "hardware"),
        ("accesses", "hardware"),
        ("writes", "guard"),
        ("accesses", "guard"),
    ] {
        let mut trace = Command::new(env!("CARGO_BIN_EXE_ce"))
            .args([
                "--process",
                &pid.to_string(),
                "--output",
                "json",
                "trace",
                mode,
                &health,
                "--size",
                "4",
                "--backend",
                backend,
                "--count",
                "2",
                "--timeout",
                "10000",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to start data trace");
        let mut completed = false;
        for _ in 0..100 {
            if trace.try_wait().unwrap().is_some() {
                completed = true;
                break;
            }
            let stdin = target.stdin.as_mut().expect("trace target stdin is piped");
            writeln!(stdin, "a").unwrap();
            stdin.flush().unwrap();
            thread::sleep(Duration::from_millis(100));
        }
        if !completed {
            let _ = trace.kill();
        }
        let output = trace.wait_with_output().unwrap();
        assert!(
            completed && output.status.success(),
            "trace {mode} ({backend}) failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["command"], format!("trace.{mode}"));
        assert_eq!(json["data"]["backend"], backend);
        assert!(json["data"]["trace_id"].as_str().is_some());
        assert_eq!(json["data"]["captured_hits"], 2);
        assert_eq!(json["data"]["timed_out"], false);
        let hits = json["data"]["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 2);
        for hit in hits {
            assert!(hit["instruction_address"].as_str().is_some());
            assert!(hit["instruction"].as_str().is_some());
            assert_eq!(hit["accessed_address"], health);
            assert_eq!(hit["memory"]["effective_address"], health);
            assert!(hit["memory"]["base_register"].as_str().is_some());
            assert!(hit["memory"]["base_value"].as_str().is_some());
            assert!(
                hit["module"]["name"].as_str().is_some(),
                "missing module for {mode} ({backend}) hit: {hit}"
            );
            assert!(hit["module"]["offset"]
                .as_str()
                .is_some_and(|value| value.starts_with("0x")));
            assert!(hit["context"]["instruction_pointer"]
                .as_str()
                .is_some_and(|value| value.starts_with("0x")));
            assert!(hit["context"]["flags"]
                .as_str()
                .is_some_and(|value| value.starts_with("0x")));
        }
        assert!(
            target.try_wait().unwrap().is_none(),
            "trace target exited after {mode} capture"
        );
    }

    let health_value = u64::from_str_radix(health.trim_start_matches("0x"), 16).unwrap();
    let unaligned = format!("0x{:X}", health_value + 1);
    let guard = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "writes",
            &unaligned,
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
    send_trace_command(&mut target, "a");
    let guard = guard.wait_with_output().unwrap();
    assert!(
        guard.status.success(),
        "unaligned range guard trace failed: {}",
        String::from_utf8_lossy(&guard.stderr)
    );
    let guard: serde_json::Value = serde_json::from_slice(&guard.stdout).unwrap();
    assert_eq!(guard["data"]["backend"], "guard");
    assert_eq!(guard["data"]["size"], 16);
    assert_eq!(guard["data"]["captured_hits"], 1);
    assert_eq!(
        guard["data"]["hits"][0]["memory"]["effective_address"],
        health
    );
    assert_eq!(guard["data"]["warnings"].as_array().unwrap().len(), 2);
    let guard_trace_id = guard["data"]["trace_id"].as_str().unwrap();
    let guard_replay = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "trace", "show", guard_trace_id])
        .output()
        .unwrap();
    assert!(guard_replay.status.success());
    let guard_replay: serde_json::Value = serde_json::from_slice(&guard_replay.stdout).unwrap();
    assert_eq!(guard_replay["data"]["session"]["backend"], "guard");
    assert_eq!(guard_replay["data"]["session"]["size"], 16);
    assert_eq!(
        guard_replay["data"]["hits"][0]["memory"]["effective_address"],
        health
    );

    let rejected_hardware = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "writes",
            &unaligned,
            "--size",
            "16",
        ])
        .output()
        .unwrap();
    assert_eq!(rejected_hardware.status.code(), Some(2));
    assert!(rejected_hardware.stdout.is_empty());
    let rejected_hardware: serde_json::Value =
        serde_json::from_slice(&rejected_hardware.stderr).unwrap();
    assert!(rejected_hardware["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Hardware watchpoint size"));

    let stdin = target.stdin.as_mut().expect("trace target stdin is piped");
    writeln!(stdin, "q").unwrap();
    stdin.flush().unwrap();
}

#[test]
fn tutorial_step6_access_context_pointer_scan_and_relocation_freeze_workflow() {
    let (mut target, pid, pointer_slot, initial_value) = start_pointer_target();
    let trace = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "accesses",
            &initial_value,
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
    thread::sleep(Duration::from_millis(300));
    send_trace_command(&mut target, "c");
    let output = trace.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "pointer access trace failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let trace: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let memory = &trace["data"]["hits"][0]["memory"];
    assert_eq!(memory["effective_address"], initial_value);
    let pointer_value = memory["base_value"]
        .as_str()
        .expect("pointer access must expose its base register value");
    assert_eq!(pointer_value, initial_value);

    let scan = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "scan",
            "exact",
            pointer_value,
            "--type",
            "ptr",
            "--module",
            "ce-scene21.exe",
        ])
        .output()
        .unwrap();
    assert!(
        scan.status.success(),
        "pointer scan failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert!(summary["data"]["matches"].as_u64().unwrap() >= 1);
    let results = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "scan",
            "results",
            "--limit",
            "100",
        ])
        .output()
        .unwrap();
    assert!(results.status.success());
    let results: serde_json::Value = serde_json::from_slice(&results.stdout).unwrap();
    assert!(results["data"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|result| result["address"] == pointer_slot));

    let expression = format!("[{pointer_slot}]");
    let freeze = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "freeze",
            "start",
            &expression,
            "5000",
            "--type",
            "i32",
            "--interval",
            "10",
            "--ticks",
            "100",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    send_trace_command(&mut target, "r");
    let freeze = freeze.wait_with_output().unwrap();
    assert!(
        freeze.status.success(),
        "pointer freeze failed: {}",
        String::from_utf8_lossy(&freeze.stderr)
    );
    let freeze: serde_json::Value = serde_json::from_slice(&freeze.stdout).unwrap();
    assert_eq!(freeze["data"][0]["state"], "completed");

    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let resolved: ce::engine::address::AddressExpression = expression.parse().unwrap();
    let relocated = resolved.resolve(&engine).unwrap();
    assert_ne!(format!("0x{relocated:X}"), initial_value);
    assert_eq!(read_target_i32(&engine, relocated), 5000);
    engine.detach().unwrap();
    send_trace_command(&mut target, "q");
}

#[test]
fn pointer_map_is_sorted_verified_targetless_and_quarantinable() {
    let (mut target, pid, _, _) = start_pointer_target();
    let state_root = unique_output_path("pointer_map", "dir");
    let created = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "--state-dir",
        ])
        .arg(&state_root)
        .args(["pointer", "map", "create", "--alignment", "8"])
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "pointer map create failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    let created: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap();
    assert_eq!(created["command"], "pointer.map.create");
    assert_eq!(created["data"]["target"]["pid"], pid);
    assert_eq!(created["data"]["pointer_width"], 8);
    assert_eq!(created["data"]["alignment"], 8);
    assert!(created["data"]["bytes_scanned"].as_u64().unwrap() > 0);
    assert!(created["data"]["entries"].as_u64().unwrap() > 0);
    assert_eq!(created["data"]["checksum_verified"], true);
    let id = created["data"]["id"].as_str().unwrap();
    let directory = state_root.join("pointer-maps").join(id);
    assert!(directory.join("manifest.json").is_file());
    assert!(directory.join("entries.bin").is_file());
    assert!(!std::fs::read_dir(state_root.join("pointer-maps"))
        .unwrap()
        .any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with('.')));

    let listed = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["pointer", "map", "list"])
        .output()
        .unwrap();
    assert!(listed.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["command"], "pointer.map.list");
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
    assert_eq!(listed["data"][0]["id"], id);
    assert_eq!(listed["data"][0]["checksum_verified"], false);

    let shown = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["pointer", "map", "show", id])
        .output()
        .unwrap();
    assert!(shown.status.success());
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["data"]["checksum_verified"], true);

    let data_path = directory.join("entries.bin");
    let original = std::fs::read(&data_path).unwrap();
    let mut corrupt = original.clone();
    corrupt[0] ^= 0x80;
    std::fs::write(&data_path, &corrupt).unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["pointer", "map", "show", id])
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(2));
    assert!(rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("checksum"));
    std::fs::write(&data_path, &original).unwrap();

    let inventory = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["state", "list"])
        .output()
        .unwrap();
    assert!(inventory.status.success());
    let inventory: serde_json::Value = serde_json::from_slice(&inventory.stdout).unwrap();
    assert_eq!(inventory["data"]["entries"][0]["domain"], "pointer_map");
    assert_eq!(inventory["data"]["entries"][0]["ownership"], "released");

    let pruned = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["state", "prune", "--older-than-days", "0", "--apply"])
        .output()
        .unwrap();
    assert!(
        pruned.status.success(),
        "pointer map prune failed: {}",
        String::from_utf8_lossy(&pruned.stderr)
    );
    assert!(!directory.exists());
    assert!(state_root
        .join("pruned/pointer-maps")
        .join(id)
        .join("manifest.json")
        .is_file());

    send_trace_command(&mut target, "q");
    std::fs::remove_dir_all(&state_root).unwrap();
}

#[test]
fn ctrl_break_cancels_pointer_map_without_publishing_partial_state() {
    let (mut target, pid, _, _) = start_pointer_target();
    let state_root = unique_output_path("cancel_pointer_map", "dir");
    let process = start_cancellable_ce(&format!(
        "--process {pid} --state-dir {} pointer map create --alignment 1",
        state_root.display()
    ));
    thread::sleep(Duration::from_millis(200));
    assert_eq!(cancel_cancellable_ce(process), 130);
    let maps = state_root.join("pointer-maps");
    if maps.exists() {
        assert_eq!(std::fs::read_dir(&maps).unwrap().count(), 0);
    }
    send_trace_command(&mut target, "q");
    if state_root.exists() {
        std::fs::remove_dir_all(state_root).unwrap();
    }
}

#[test]
fn ctrl_break_cancels_pointer_traversal_without_publishing_results() {
    let (mut target, pid, _, target_address) = start_pointer_target();
    let state_root = unique_output_path("cancel_pointer_scan", "dir");
    let created = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "--state-dir",
        ])
        .arg(&state_root)
        .args(["pointer", "map", "create", "--alignment", "1"])
        .output()
        .unwrap();
    assert!(created.status.success());
    let created: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap();
    let map_id = created["data"]["id"].as_str().unwrap();
    let process = start_cancellable_ce(&format!(
        "--state-dir {} pointer scan {map_id} {target_address} --depth 8 --max-offset 0x7FFFFFFFFFFFFFFF --negative-offsets --max-nodes 10000000 --max-results 10000000",
        state_root.display()
    ));
    thread::sleep(Duration::from_millis(200));
    assert_eq!(cancel_cancellable_ce(process), 130);
    let scans = state_root.join("pointer-scans");
    if scans.exists() {
        assert_eq!(std::fs::read_dir(&scans).unwrap().count(), 0);
    }
    send_trace_command(&mut target, "q");
    std::fs::remove_dir_all(&state_root).unwrap();
}

#[test]
fn tutorial_step7_assembled_injection_workflow() {
    let (mut target, pid, health, writer) = start_injection_target();
    let health_address = u64::from_str_radix(health.trim_start_matches("0x"), 16).unwrap();
    let writer_address = u64::from_str_radix(writer.trim_start_matches("0x"), 16).unwrap();
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let original = ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap();
    engine.detach().unwrap();
    let expect = original
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let applied = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "patch",
            "inject-asm",
            &writer,
            "add dword ptr [rcx],2",
            "--overwrite",
            "5",
            "--expect",
            &expect,
        ])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "assembled injection failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied["command"], "patch.inject_asm");
    assert_eq!(applied["data"][0]["state"], "applied");
    let patch_id = applied["data"][0]["id"].as_str().unwrap();
    let attached = ce::engine::Engine::new();
    attached.attach_pid(pid).unwrap();
    send_trace_command(&mut target, "c");
    wait_for_target_i32(&attached, health_address, 102);
    let restored = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--process", &pid.to_string(), "patch", "restore", patch_id])
        .output()
        .unwrap();
    assert!(restored.status.success());
    send_trace_command(&mut target, "c");
    wait_for_target_i32(&attached, health_address, 101);
    send_trace_command(&mut target, "q");
}

#[test]
fn tutorial_step7_code_injection_and_restore_workflow() {
    let (mut target, pid, health, writer) = start_injection_target();
    let health_address = u64::from_str_radix(health.trim_start_matches("0x"), 16).unwrap();
    let writer_address = u64::from_str_radix(writer.trim_start_matches("0x"), 16).unwrap();
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let original_entry = ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap();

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
        "code injection failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied["command"], "patch.inject");
    assert_eq!(applied["data"][0]["state"], "applied");
    let patch_id = applied["data"][0]["id"].as_str().unwrap();
    let cave = applied["data"][0]["allocation"]["address"]
        .as_str()
        .unwrap();
    let cave_address = u64::from_str_radix(cave.trim_start_matches("0x"), 16).unwrap();

    send_trace_command(&mut target, "c");
    wait_for_target_i32(&engine, health_address, 102);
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
        "injection restore failed: {}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert!(ce::engine::memory::read_raw(&engine, cave_address as usize, 1).is_err());

    send_trace_command(&mut target, "c");
    wait_for_target_i32(&engine, health_address, 101);
    assert!(target.try_wait().unwrap().is_none());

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
    let script = directory.path().join("step7-code-cave.aa");
    std::fs::write(
        &script,
        format!(
            "[ENABLE]\nalloc(newmem,4096,{writer})\nassert({writer},{expected})\nnewmem:\nadd dword ptr [rcx],1\nadd dword ptr [rcx],1\n{writer}:\njmp newmem\n[DISABLE]\n{writer}:\ndb {restore}\ndealloc(newmem)\n"
        ),
    )
    .unwrap();
    let journal_count = |domain: &str| {
        std::fs::read_dir(ce::state::root().join(domain))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| {
                        entry.path().extension().and_then(|value| value.to_str()) == Some("json")
                    })
                    .count()
            })
            .unwrap_or(0)
    };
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
        "AA code-cave enable failed: {}",
        String::from_utf8_lossy(&enabled.stderr)
    );
    let enabled: serde_json::Value = serde_json::from_slice(&enabled.stdout).unwrap();
    assert_eq!(enabled["data"][0]["kind"], "code_cave");
    let instance_id = enabled["data"][0]["id"].as_str().unwrap();
    let aa_patch_id = enabled["data"][0]["patch_id"].as_str().unwrap();
    let script_journals = journal_count("scripts");
    let patch_journals = journal_count("patches");
    let duplicate = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--process", &pid.to_string(), "script", "enable"])
        .arg(&script)
        .output()
        .unwrap();
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("conflicts with active patch"));
    assert_eq!(journal_count("scripts"), script_journals);
    assert_eq!(journal_count("patches"), patch_journals);

    let overlapping_patch = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "patch",
            "write",
            &format!("0x{:X}", writer_address + 1),
            "90",
        ])
        .output()
        .unwrap();
    assert!(!overlapping_patch.status.success());
    assert!(
        String::from_utf8_lossy(&overlapping_patch.stderr).contains("conflicts with active patch")
    );
    assert_eq!(journal_count("patches"), patch_journals);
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
    let cave_overlap = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "patch",
            "write",
            aa_cave,
            "90",
        ])
        .output()
        .unwrap();
    assert!(!cave_overlap.status.success());
    assert!(String::from_utf8_lossy(&cave_overlap.stderr).contains("conflicts with code cave"));
    assert_eq!(journal_count("patches"), patch_journals);
    send_trace_command(&mut target, "c");
    wait_for_target_i32(&engine, health_address, 103);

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
        "AA code-cave disable failed: {}",
        String::from_utf8_lossy(&disabled.stderr)
    );
    assert!(ce::engine::memory::read_raw(&engine, aa_cave_address as usize, 1).is_err());
    assert_eq!(
        ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap(),
        original_entry
    );
    let journals_before_rejections = journal_count("scripts");
    for (name, pattern, expected_error) in [
        ("missing", "DE AD BE EF 13 37", "did not match"),
        ("ambiguous", "90", "ambiguous"),
    ] {
        let rejected_script = directory.path().join(format!("step7-aob-{name}.aa"));
        std::fs::write(
            &rejected_script,
            format!(
                "[ENABLE]\naobscanmodule(INJECT,ce-scene22.exe,{pattern})\nalloc(newmem,4096,INJECT)\nassert(INJECT,{expected})\nnewmem:\ndb 0x83,0x01,0x02\nINJECT:\njmp newmem\n[DISABLE]\nINJECT:\ndb {restore}\ndealloc(newmem)\n"
            ),
        )
        .unwrap();
        let rejected = Command::new(env!("CARGO_BIN_EXE_ce"))
            .args(["--process", &pid.to_string(), "script", "enable"])
            .arg(&rejected_script)
            .output()
            .unwrap();
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains(expected_error));
        assert_eq!(journal_count("scripts"), journals_before_rejections);
        assert_eq!(
            ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap(),
            original_entry
        );
    }
    send_trace_command(&mut target, "c");
    wait_for_target_i32(&engine, health_address, 102);
    assert!(target.try_wait().unwrap().is_none());

    let aob_script = directory.path().join("step7-aob-code-cave.aa");
    std::fs::write(
        &aob_script,
        format!(
            "[ENABLE]\naobscanmodule(INJECT,ce-scene22.exe,{expected})\nalloc(newmem,4096,INJECT)\nassert(INJECT,{expected})\nnewmem:\ndb 0x83,0x01,0x02\nINJECT:\njmp newmem\nregistersymbol(INJECT)\n[DISABLE]\nunregistersymbol(INJECT)\nINJECT:\ndb {restore}\ndealloc(newmem)\n"
        ),
    )
    .unwrap();
    let owner_fixture_path = ce::state::root()
        .join("scripts")
        .join("symbol-owner-fixture.json");
    let mut owner_fixture: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            ce::state::root()
                .join("scripts")
                .join(format!("{instance_id}.json")),
        )
        .unwrap(),
    )
    .unwrap();
    owner_fixture["id"] = serde_json::json!("symbol-owner-fixture");
    owner_fixture["state"] = serde_json::json!("prepared");
    owner_fixture["patch_id"] = serde_json::Value::Null;
    owner_fixture["resolved_address"] = serde_json::json!(health);
    owner_fixture["registered_symbols"] = serde_json::json!({ "INJECT": health });
    std::fs::write(
        &owner_fixture_path,
        serde_json::to_vec_pretty(&owner_fixture).unwrap(),
    )
    .unwrap();
    let journals_with_owner = journal_count("scripts");
    let symbol_conflict = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--process", &pid.to_string(), "script", "enable"])
        .arg(&aob_script)
        .output()
        .unwrap();
    assert!(!symbol_conflict.status.success());
    assert!(String::from_utf8_lossy(&symbol_conflict.stderr).contains("owned by script"));
    assert_eq!(journal_count("scripts"), journals_with_owner);
    assert_eq!(
        ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap(),
        original_entry
    );
    std::fs::remove_file(owner_fixture_path).unwrap();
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
        "AOB AA code-cave enable failed: {}",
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
            "--output",
            "json",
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
        "registered symbol read failed: {}",
        String::from_utf8_lossy(&symbol_read.stderr)
    );
    let symbol_read: serde_json::Value = serde_json::from_slice(&symbol_read.stdout).unwrap();
    assert_eq!(symbol_read["data"]["address"], writer);
    send_trace_command(&mut target, "c");
    wait_for_target_i32(&engine, health_address, 104);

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
        "AOB AA code-cave disable failed: {}",
        String::from_utf8_lossy(&aob_disabled.stderr)
    );
    assert_eq!(
        ce::engine::memory::read_raw(&engine, writer_address as usize, 5).unwrap(),
        original_entry
    );
    let released_symbol = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "read",
            "INJECT",
            "--type",
            "bytes",
            "--count",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!released_symbol.status.success());
    assert!(String::from_utf8_lossy(&released_symbol.stderr).contains("Unknown symbol"));
    send_trace_command(&mut target, "c");
    wait_for_target_i32(&engine, health_address, 103);
    assert!(target.try_wait().unwrap().is_none());
    engine.detach().unwrap();
    send_trace_command(&mut target, "q");
}

#[test]
fn tutorial_step5_trace_nop_and_restore_workflow() {
    let (mut target, pid, _, health) = start_trace_target();
    let health_address = u64::from_str_radix(health.trim_start_matches("0x"), 16).unwrap();
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();

    let trace = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "writes",
            &health,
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
    thread::sleep(Duration::from_millis(300));
    send_trace_command(&mut target, "a");
    let output = trace.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "write trace failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let trace: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let instruction = trace["data"]["hits"][0]["instruction_address"]
        .as_str()
        .expect("write hit must resolve an instruction")
        .to_string();
    wait_for_target_i32(&engine, health_address, 95);

    let split = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "patch",
            "nop",
            &instruction,
            "--count",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!split.status.success());
    assert!(String::from_utf8_lossy(&split.stderr).contains("instruction"));

    let applied = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "patch",
            "nop",
            &instruction,
            "--instructions",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "instruction NOP failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied["command"], "patch.nop");
    assert_eq!(applied["data"][0]["state"], "applied");
    let patch_id = applied["data"][0]["id"].as_str().unwrap();
    let original = applied["data"][0]["original_bytes"].as_str().unwrap();
    let patched = applied["data"][0]["patched_bytes"].as_str().unwrap();
    assert_eq!(
        original.split_whitespace().count(),
        patched.split_whitespace().count()
    );
    assert!(patched.split_whitespace().all(|byte| byte == "90"));

    send_trace_command(&mut target, "a");
    thread::sleep(Duration::from_millis(200));
    assert_eq!(read_target_i32(&engine, health_address), 95);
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
        "instruction restore failed: {}",
        String::from_utf8_lossy(&restored.stderr)
    );
    send_trace_command(&mut target, "a");
    wait_for_target_i32(&engine, health_address, 90);
    assert!(target.try_wait().unwrap().is_none());
    engine.detach().unwrap();
    send_trace_command(&mut target, "q");
}

#[test]
fn data_trace_timeout_restores_watchpoints() {
    let (mut target, pid, _, health) = start_trace_target();
    let health_value = u64::from_str_radix(health.trim_start_matches("0x"), 16).unwrap();
    let process_backend = WindowsProcessProvider.open(pid).unwrap();
    let protections_before = process_backend.protection_regions(health_value, 4).unwrap();
    for backend in ["hardware", "guard"] {
        let output = Command::new(env!("CARGO_BIN_EXE_ce"))
            .args([
                "--process",
                &pid.to_string(),
                "--output",
                "json",
                "trace",
                "writes",
                &health,
                "--size",
                "4",
                "--backend",
                backend,
                "--timeout",
                "300",
            ])
            .output()
            .expect("failed to run data trace timeout");
        assert!(
            output.status.success(),
            "data trace timeout ({backend}) failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["data"]["backend"], backend);
        assert_eq!(json["data"]["captured_hits"], 0);
        assert_eq!(json["data"]["timed_out"], true);
        assert!(json["data"]["trace_id"].as_str().is_some());

        send_trace_command(&mut target, "a");
        thread::sleep(Duration::from_millis(200));
        assert!(
            target.try_wait().unwrap().is_none(),
            "target crashed after timed-out {backend} cleanup"
        );
        assert_eq!(
            process_backend.protection_regions(health_value, 4).unwrap(),
            protections_before,
            "{backend} timeout changed target page protection"
        );
    }
    send_trace_command(&mut target, "q");
}

#[test]
fn ctrl_break_cancels_data_trace_and_restores_watchpoints() {
    let (mut target, pid, _, health) = start_trace_target();
    for backend in ["hardware", "guard"] {
        let traces_before = persisted_trace_count();
        let process = start_cancellable_ce(&format!(
            "--process {pid} trace writes {health} --size 4 --backend {backend} --count 100 --timeout 30000"
        ));
        thread::sleep(Duration::from_millis(500));
        send_trace_command(&mut target, "a");
        thread::sleep(Duration::from_millis(200));

        assert_eq!(cancel_cancellable_ce(process), 130);
        assert_eq!(persisted_trace_count(), traces_before);
        send_trace_command(&mut target, "a");
        thread::sleep(Duration::from_millis(200));
        assert!(
            target.try_wait().unwrap().is_none(),
            "target crashed after cancelled {backend} cleanup"
        );
    }
    send_trace_command(&mut target, "q");
}

#[test]
fn guard_trace_reports_target_exit_without_cleanup_failure() {
    let (mut target, pid, _, health) = start_trace_target();
    let trace = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "accesses",
            &health,
            "--backend",
            "guard",
            "--count",
            "100",
            "--timeout",
            "10000",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(500));
    target.kill().unwrap();
    let output = trace.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "guard target-exit trace failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["data"]["backend"], "guard");
    assert_eq!(json["data"]["target_exited"], true);
    assert_eq!(json["data"]["timed_out"], false);
    assert!(json["data"]["trace_id"].as_str().is_some());
}

#[test]
fn ctrl_break_cancels_execute_trace_and_restores_breakpoint() {
    let (mut target, pid, address, _) = start_trace_target();
    let traces_before = persisted_trace_count();
    let address_value = u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap();
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let original = ce::engine::memory::read_raw(&engine, address_value as usize, 1).unwrap()[0];

    let process = start_cancellable_ce(&format!(
        "--process {pid} trace execute {address} --timeout 30000"
    ));

    let mut armed = false;
    for _ in 0..50 {
        if ce::engine::memory::read_raw(&engine, address_value as usize, 1)
            .ok()
            .is_some_and(|bytes| bytes == [0xCC])
        {
            armed = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !armed {
        unsafe {
            TerminateProcess(process.hProcess, 99).unwrap();
            let _ = WaitForSingleObject(process.hProcess, 5_000);
            CloseHandle(process.hProcess).unwrap();
        }
        panic!("execute trace did not arm its breakpoint before cancellation");
    }
    assert_eq!(cancel_cancellable_ce(process), 130);
    assert_eq!(persisted_trace_count(), traces_before);
    assert_eq!(
        ce::engine::memory::read_raw(&engine, address_value as usize, 1).unwrap(),
        [original]
    );
    assert!(target.try_wait().unwrap().is_none());
    let stdin = target.stdin.as_mut().expect("trace target stdin is piped");
    writeln!(stdin, "a").unwrap();
    stdin.flush().unwrap();
    thread::sleep(Duration::from_millis(100));
    assert!(target.try_wait().unwrap().is_none());
    engine.detach().unwrap();
}

#[test]
fn completion_generates_nonempty_scripts_for_supported_shells() {
    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["completion", "powershell"])
        .output()
        .expect("failed to generate PowerShell completion");
    assert!(
        output.status.success(),
        "PowerShell completion failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert!(
        output.stdout.len() > 100,
        "PowerShell completion was unexpectedly short"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("ce"),
        "PowerShell completion does not reference ce"
    );
}

#[test]
fn memory_read_write_honor_json_and_raw_output_contracts() {
    let (_target, pid, address) = start_memory_target();
    let pid = pid.to_string();

    let read = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "json",
            "read",
            &address,
            "--type",
            "i32",
        ])
        .output()
        .expect("failed to execute JSON memory read");
    assert!(
        read.status.success(),
        "read failed: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    let read_json: serde_json::Value =
        serde_json::from_slice(&read.stdout).expect("read stdout must be one JSON value");
    assert_eq!(read_json["schema_version"], 1);
    assert_eq!(read_json["command"], "memory.read");
    assert_eq!(read_json["data"]["pid"], pid.parse::<u32>().unwrap());
    assert_eq!(read_json["data"]["address"], address);
    assert_eq!(read_json["data"]["value_type"], "i32");
    assert_eq!(read_json["data"]["bytes_read"], 4);

    let write = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "json",
            "write",
            &address,
            "777",
            "--type",
            "i32",
        ])
        .output()
        .expect("failed to execute JSON memory write");
    assert!(
        write.status.success(),
        "write failed: {}",
        String::from_utf8_lossy(&write.stderr)
    );
    let write_json: serde_json::Value =
        serde_json::from_slice(&write.stdout).expect("write stdout must be one JSON value");
    assert_eq!(write_json["command"], "memory.write");
    assert_eq!(write_json["data"]["value"], "777");
    assert_eq!(write_json["data"]["bytes"], "09 03 00 00");
    assert_eq!(write_json["data"]["bytes_written"], 4);

    let raw = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "raw",
            "read",
            &address,
            "--type",
            "i32",
        ])
        .output()
        .expect("failed to execute raw memory read");
    assert!(raw.status.success());
    assert_eq!(String::from_utf8_lossy(&raw.stdout).trim(), "777");

    let dump = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "raw",
            "dump",
            &address,
            "--count",
            "4",
        ])
        .output()
        .expect("failed to execute raw memory dump");
    assert!(dump.status.success());
    assert_eq!(dump.stdout, 777i32.to_le_bytes());

    let disassembly = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "json",
            "disasm",
            &address,
            "--count",
            "1",
        ])
        .output()
        .expect("failed to execute JSON disassembly");
    assert!(
        disassembly.status.success(),
        "disasm failed: {}",
        String::from_utf8_lossy(&disassembly.stderr)
    );
    let disassembly_json: serde_json::Value =
        serde_json::from_slice(&disassembly.stdout).expect("disasm stdout must be one JSON value");
    assert_eq!(disassembly_json["command"], "memory.disasm");
    assert_eq!(disassembly_json["data"][0]["address"], address);
    assert!(disassembly_json["data"][0]["bytes"].is_array());
}

#[test]
fn scan_json_uses_summary_and_explicit_page_envelopes() {
    let (_target, pid, address) = start_memory_target();
    let pid = pid.to_string();
    let start = usize::from_str_radix(address.trim_start_matches("0x"), 16).unwrap();
    let region = format!("0x{start:X}..0x{:X}", start + 4);

    let write = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "json",
            "write",
            &address,
            "777",
            "--type",
            "i32",
        ])
        .output()
        .expect("failed to seed scan value");
    assert!(write.status.success());

    let scan = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "json",
            "scan",
            "exact",
            "777",
            "--type",
            "i32",
            "--region",
            &region,
        ])
        .output()
        .expect("failed to execute exact scan");
    assert!(
        scan.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let scan_json: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(scan_json["command"], "scan.summary");
    assert_eq!(scan_json["data"]["matches"], 1);
    assert!(scan_json["data"]["scan_id"].is_string());

    let results = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "json",
            "scan",
            "results",
            "--offset",
            "0",
            "--limit",
            "1",
        ])
        .output()
        .expect("failed to read scan result page");
    assert!(
        results.status.success(),
        "scan results failed: {}",
        String::from_utf8_lossy(&results.stderr)
    );
    let results_json: serde_json::Value = serde_json::from_slice(&results.stdout).unwrap();
    assert_eq!(results_json["command"], "scan.results");
    assert_eq!(results_json["data"]["offset"], 0);
    assert_eq!(results_json["data"]["limit"], 1);
    assert_eq!(results_json["data"]["returned"], 1);
    assert_eq!(results_json["data"]["total"], 1);
    assert_eq!(results_json["data"]["has_more"], false);
    assert_eq!(results_json["data"]["next_offset"], serde_json::Value::Null);
    assert_eq!(results_json["data"]["results"][0]["address"], address);
}

#[test]
fn scan_reset_has_stable_json_raw_and_table_success_output() {
    let (_target, pid, address) = start_memory_target();
    let pid = pid.to_string();
    let start = usize::from_str_radix(address.trim_start_matches("0x"), 16).unwrap();
    let region = format!("0x{start:X}..0x{:X}", start + 4);

    let seed_and_reset = |format: &str, state_dir: &std::path::Path| {
        let scan = Command::new(env!("CARGO_BIN_EXE_ce"))
            .args([
                "--process",
                &pid,
                "--output",
                format,
                "--state-dir",
                &state_dir.to_string_lossy(),
                "scan",
                "exact",
                "100",
                "--type",
                "i32",
                "--region",
                &region,
            ])
            .output()
            .expect("failed to seed scan state");
        assert!(
            scan.status.success(),
            "scan seed failed: {}",
            String::from_utf8_lossy(&scan.stderr)
        );

        Command::new(env!("CARGO_BIN_EXE_ce"))
            .args([
                "--process",
                &pid,
                "--output",
                format,
                "--state-dir",
                &state_dir.to_string_lossy(),
                "scan",
                "reset",
            ])
            .output()
            .expect("failed to reset scan state")
    };

    let json = seed_and_reset(
        "json",
        &unique_output_path("scan_reset_json_state", "state"),
    );
    assert!(json.status.success());
    assert!(json.stderr.is_empty());
    let envelope: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("reset stdout must be one JSON value");
    assert_eq!(envelope["schema_version"], 1);
    assert_eq!(envelope["command"], "scan.reset");
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["data"]["reset"], true);
    assert_eq!(envelope["warnings"], serde_json::json!([]));

    let raw = seed_and_reset("raw", &unique_output_path("scan_reset_raw_state", "state"));
    assert!(raw.status.success());
    assert!(raw.stderr.is_empty());
    assert_eq!(String::from_utf8_lossy(&raw.stdout).trim(), "reset");

    let table = seed_and_reset(
        "table",
        &unique_output_path("scan_reset_table_state", "state"),
    );
    assert!(table.status.success());
    assert!(table.stderr.is_empty());
    let table_stdout = String::from_utf8_lossy(&table.stdout);
    assert!(table_stdout.contains("Status"));
    assert!(table_stdout.contains("reset"));
}

#[test]
fn one_shot_freeze_is_finite_and_reports_final_task_state() {
    let (_target, pid, address) = start_memory_target();
    let pid = pid.to_string();
    let freeze = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "json",
            "freeze",
            "start",
            &address,
            "888",
            "--type",
            "i32",
            "--interval",
            "10",
            "--ticks",
            "3",
        ])
        .output()
        .expect("failed to execute finite freeze");
    assert!(
        freeze.status.success(),
        "freeze failed: {}",
        String::from_utf8_lossy(&freeze.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&freeze.stdout).unwrap();
    assert_eq!(json["command"], "freeze.start");
    assert_eq!(json["data"][0]["state"], "completed");
    assert_eq!(json["data"][0]["successful_ticks"], 3);
    assert_eq!(json["data"][0]["value"], "888");

    let missing_ticks = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--process", &pid, "freeze", "start", &address, "999"])
        .output()
        .expect("failed to execute invalid one-shot freeze");
    assert!(!missing_ticks.status.success());
    assert!(
        String::from_utf8_lossy(&missing_ticks.stderr).contains("one-shot freeze requires --ticks")
    );
}

#[test]
fn watch_json_is_jsonl_with_exact_success_count_and_monotonic_sequence() {
    let (_target, pid, address) = start_memory_target();
    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "watch",
            &address,
            "--type",
            "i32",
            "--interval",
            "10",
            "--count",
            "3",
        ])
        .output()
        .expect("failed to execute watch");
    assert!(
        output.status.success(),
        "watch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<_> = stdout
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    for (index, record) in lines.iter().enumerate() {
        assert_eq!(record["schema_version"], 1);
        assert_eq!(record["command"], "watch.snapshot");
        assert_eq!(record["ok"], true);
        assert_eq!(record["data"]["sequence"], (index + 1) as u64);
        assert_eq!(record["data"]["values"][0]["address"], address);
    }
}

#[test]
fn global_table_makes_one_shot_table_freeze_usable() {
    let (_target, pid, address) = start_memory_target();
    let table_path = unique_output_path("one_shot_table", "cecli.json");
    let table = serde_json::json!({
        "version": 1,
        "process_name": null,
        "symbols": {},
        "entries": [{
            "id": 1,
            "parent_id": null,
            "group": false,
            "description": "Health",
            "address": address,
            "value_type": "i32",
            "count": 1,
            "value": "41010000",
            "frozen": false,
            "freeze_interval": 100
        }],
        "scripts": [],
        "metadata": {},
        "next_entry_id": 2
    });
    std::fs::write(&table_path, serde_json::to_vec_pretty(&table).unwrap()).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--table",
            table_path.to_str().unwrap(),
            "--output",
            "json",
            "table",
            "freeze",
            "1",
            "--interval",
            "10",
            "--ticks",
            "2",
        ])
        .output()
        .expect("failed to execute table freeze");
    let _ = std::fs::remove_file(&table_path);
    assert!(
        output.status.success(),
        "table freeze failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["command"], "table.freeze");
    assert_eq!(json["data"][0]["state"], "completed");
    assert_eq!(json["data"][0]["successful_ticks"], 2);
    assert_eq!(json["data"][0]["value"], "321");
}

#[test]
fn patch_journal_restores_across_one_shot_processes() {
    let (_target, pid, address) = start_memory_target();
    let pid = pid.to_string();
    let read_bytes = || {
        let output = Command::new(env!("CARGO_BIN_EXE_ce"))
            .args([
                "--process",
                &pid,
                "--output",
                "json",
                "read",
                &address,
                "--type",
                "bytes",
                "--count",
                "4",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["data"]["bytes"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let original = read_bytes();

    let applied = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "json",
            "patch",
            "write",
            &address,
            "90",
            "90",
            "CC",
            "CC",
        ])
        .output()
        .expect("failed to apply patch");
    assert!(
        applied.status.success(),
        "patch failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied["command"], "patch.write");
    assert_eq!(applied["data"][0]["state"], "applied");
    let patch_id = applied["data"][0]["id"].as_str().unwrap();
    assert_eq!(read_bytes(), "90 90 CC CC");

    let listed = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--process", &pid, "--output", "json", "patch", "list"])
        .output()
        .expect("failed to list patches");
    assert!(listed.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert!(listed["data"].as_array().unwrap().iter().any(|patch| {
        patch["id"] == patch_id
            && patch["state"] == "applied"
            && patch["target_status"] == "current"
    }));

    let restored = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid,
            "--output",
            "json",
            "patch",
            "restore",
            patch_id,
        ])
        .output()
        .expect("failed to restore patch");
    assert!(
        restored.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let restored: serde_json::Value = serde_json::from_slice(&restored.stdout).unwrap();
    assert_eq!(restored["command"], "patch.restore");
    assert_eq!(restored["data"][0]["state"], "restored");
    assert_eq!(read_bytes(), original);
}

#[test]
fn patch_write_expect_rejects_stale_entry_without_mutation() {
    let (_target, pid, address) = start_memory_target();
    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "patch",
            "write",
            &address,
            "90",
            "90",
            "90",
            "90",
            "--expect",
            "DE AD BE EF",
        ])
        .output()
        .expect("failed to execute asserted patch");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Patch assert failed"));

    let read = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "read",
            &address,
            "--type",
            "bytes",
            "--count",
            "4",
        ])
        .output()
        .expect("failed to verify asserted patch");
    assert!(read.status.success());
    let read: serde_json::Value = serde_json::from_slice(&read.stdout).unwrap();
    assert_ne!(read["data"]["bytes"], "90 90 90 90");
}

#[test]
fn corrupt_patch_journal_uses_stable_json_error_contract() {
    let state = tempfile::tempdir().unwrap();
    let patches = state.path().join("patches");
    std::fs::create_dir_all(&patches).unwrap();
    std::fs::write(patches.join("corrupt.json"), b"{").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--state-dir",
            &state.path().to_string_lossy(),
            "--output",
            "json",
            "patch",
            "list",
        ])
        .output()
        .expect("failed to list corrupt patch repository");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["schema_version"], 1);
    assert_eq!(error["command"], "patch");
    assert_eq!(error["ok"], false);
    assert!(error["error"]["message"]
        .as_str()
        .is_some_and(|message| message.contains("Invalid patch journal")));
}

#[test]
fn ctrl_break_cancels_unknown_scan_without_publishing_partial_state() {
    use std::os::windows::ffi::OsStrExt;

    let (_target, pid, _address) = start_memory_target();
    let state = tempfile::tempdir().unwrap();
    let executable = std::path::PathBuf::from(env!("CARGO_BIN_EXE_ce"));
    let application = executable
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let command = format!(
        "\"{}\" --process {pid} --state-dir \"{}\" scan unknown --type u8",
        executable.display(),
        state.path().display()
    );
    let mut command = std::ffi::OsStr::new(&command)
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();

    unsafe {
        // SAFETY: application and command are NUL-terminated and remain alive for CreateProcessW;
        // output structures are writable, and the returned handles are closed below.
        CreateProcessW(
            PCWSTR(application.as_ptr()),
            PWSTR(command.as_mut_ptr()),
            None,
            None,
            false,
            CREATE_NEW_PROCESS_GROUP,
            None,
            PCWSTR::null(),
            &startup,
            &mut process,
        )
        .expect("failed to start cancellable scan process");
        CloseHandle(process.hThread).unwrap();
    }

    thread::sleep(Duration::from_millis(250));
    unsafe {
        // SAFETY: the child PID is also the process-group ID created above.
        GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, process.dwProcessId)
            .expect("failed to send CTRL_BREAK_EVENT");
    }
    let wait = unsafe {
        // SAFETY: process.hProcess remains valid until it is closed below.
        WaitForSingleObject(process.hProcess, 15_000)
    };
    if wait != WAIT_OBJECT_0 {
        unsafe {
            // SAFETY: process.hProcess is a valid owned process handle.
            TerminateProcess(process.hProcess, 99).unwrap();
            let _ = WaitForSingleObject(process.hProcess, 5_000);
            CloseHandle(process.hProcess).unwrap();
        }
        panic!("cancelled scan process did not exit within 15 seconds");
    }
    let mut exit_code = 0;
    unsafe {
        // SAFETY: the process has exited and the handle remains valid for querying and closing.
        GetExitCodeProcess(process.hProcess, &mut exit_code).unwrap();
        CloseHandle(process.hProcess).unwrap();
    }
    assert_eq!(exit_code, 130);

    let scans = state.path().join("scans");
    let active_files = std::fs::read_dir(scans.join("active"))
        .map(|entries| entries.filter_map(Result::ok).count())
        .unwrap_or(0);
    assert_eq!(
        active_files, 0,
        "cancelled first scan published active state"
    );
    let temporary_directories = if scans.exists() {
        walkdir_count_generation_temporaries(&scans)
    } else {
        0
    };
    assert_eq!(
        temporary_directories, 0,
        "cancelled scan left temporary state"
    );
}

fn walkdir_count_generation_temporaries(root: &std::path::Path) -> usize {
    let mut pending = vec![root.to_path_buf()];
    let mut count = 0;
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(".generation.tmp-"))
                {
                    count += 1;
                }
                pending.push(path);
            }
        }
    }
    count
}

#[test]
fn assembler_has_stable_json_and_failure_contracts() {
    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output",
            "json",
            "asm",
            "mov eax, 42",
            "push r8",
            "--bitness",
            "64",
            "--ip",
            "0x1000",
        ])
        .output()
        .expect("failed to execute assembler");
    assert!(
        output.status.success(),
        "asm failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("asm stdout must be one JSON value");
    assert_eq!(json["command"], "asm");
    assert_eq!(json["data"]["origin"], "0x1000");
    assert_eq!(json["data"]["instructions"][0]["address"], "0x1000");
    assert_eq!(
        json["data"]["instructions"][0]["bytes"],
        serde_json::json!([184, 42, 0, 0, 0])
    );
    assert_eq!(
        json["data"]["instructions"][1]["bytes"],
        serde_json::json!([65, 80])
    );

    let failure = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "raw", "asm", "not-an-instruction"])
        .output()
        .expect("failed to execute invalid assembler input");
    assert!(!failure.status.success());
    assert_eq!(failure.status.code(), Some(2));
    assert!(failure.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("Unsupported instruction syntax"));
}

#[test]
fn json_errors_use_stderr_envelope_and_stable_exit_codes() {
    let missing_target = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "read", "0x1000", "--type", "i32"])
        .output()
        .expect("failed to execute targetless read");
    assert_eq!(missing_target.status.code(), Some(3));
    assert!(missing_target.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&missing_target.stderr)
        .expect("JSON error must be one parseable stderr value");
    assert_eq!(error["schema_version"], 1);
    assert_eq!(error["command"], "memory.read");
    assert_eq!(error["ok"], false);
    assert_eq!(error["error"]["code"], 3);
    assert!(error["error"]["message"]
        .as_str()
        .unwrap()
        .contains("No process attached"));

    let missing_process = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--process", "ce-process-that-does-not-exist", "status"])
        .output()
        .expect("failed to execute missing-process status");
    assert_eq!(missing_process.status.code(), Some(5));
    assert!(missing_process.stdout.is_empty());
}

#[test]
fn state_list_is_targetless_read_only_and_has_stable_formats() {
    let state_root = unique_output_path("state_inventory", "dir");
    let patches = state_root.join("patches");
    let scripts = state_root.join("scripts");
    std::fs::create_dir_all(&patches).unwrap();
    std::fs::create_dir_all(&scripts).unwrap();

    let target = serde_json::json!({
        "pid": 4242,
        "creation_time": 123456,
        "normalized_image_path": "c:\\fixtures\\target.exe",
        "is_64bit": true,
        "pointer_width": 8
    });
    let patch_path = patches.join("patch-fixture.json");
    let script_path = scripts.join("script-fixture.json");
    let patch_temporary = patches.join(".orphan-patch.tmp");
    let script_temporary = scripts.join(".orphan-script.tmp");
    std::fs::write(&patch_temporary, b"patch temporary sentinel").unwrap();
    std::fs::write(&script_temporary, b"script temporary sentinel").unwrap();
    std::fs::write(
        &patch_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "id": "patch-fixture",
            "target": target,
            "address_expression": "0x1000",
            "resolved_address": "0x1000",
            "original_bytes": "90",
            "patched_bytes": "CC",
            "protections": [],
            "created_at_unix_ms": 10,
            "updated_at_unix_ms": 30,
            "state": "prepared",
            "last_error": null
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        &script_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "id": "script-fixture",
            "source": "fixture.cea",
            "kind": "single_write",
            "target": {
                "pid": 4242,
                "creation_time": 123456,
                "normalized_image_path": "c:\\fixtures\\target.exe",
                "is_64bit": true,
                "pointer_width": 8
            },
            "address_expression": "0x1000",
            "resolved_address": "0x1000",
            "expected_bytes": [144],
            "replacement_bytes": [204],
            "patch_id": "patch-fixture",
            "state": "enabled",
            "created_at_unix_ms": 20,
            "updated_at_unix_ms": 40,
            "last_error": null
        }))
        .unwrap(),
    )
    .unwrap();
    let patch_before = std::fs::read(&patch_path).unwrap();
    let script_before = std::fs::read(&script_path).unwrap();
    let entries_before = std::fs::read_dir(&state_root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();

    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["state", "list"])
        .output()
        .expect("failed to list state inventory");
    assert!(
        output.status.success(),
        "state list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["command"], "state.list");
    assert_eq!(json["data"]["schema_version"], 1);
    assert_eq!(json["data"]["total"], 2);
    assert_eq!(json["data"]["active"], 1);
    assert_eq!(json["data"]["uncertain"], 1);
    assert_eq!(json["data"]["detached"], 2);
    assert_eq!(json["data"]["entries"][0]["domain"], "patch");
    assert_eq!(json["data"]["entries"][0]["ownership"], "uncertain");
    assert_eq!(json["data"]["entries"][1]["domain"], "script");
    assert_eq!(json["data"]["entries"][1]["ownership"], "active");

    let recovery = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["recover", "list"])
        .output()
        .unwrap();
    assert!(recovery.status.success());
    let recovery: serde_json::Value = serde_json::from_slice(&recovery.stdout).unwrap();
    assert_eq!(recovery["command"], "recover.list");
    assert_eq!(recovery["data"].as_array().unwrap().len(), 1);
    assert_eq!(recovery["data"][0]["action"], "restore_patch");
    assert_eq!(recovery["data"][0]["target_status"], "detached");
    assert_eq!(recovery["data"][0]["applicable"], false);

    let shown = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["recover", "show", "patch", "patch-fixture"])
        .output()
        .unwrap();
    assert!(shown.status.success());
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["command"], "recover.show");
    assert_eq!(shown["data"]["id"], "patch-fixture");
    assert_eq!(std::fs::read(&patch_path).unwrap(), patch_before);
    assert_eq!(std::fs::read(&script_path).unwrap(), script_before);
    assert_eq!(
        std::fs::read(&patch_temporary).unwrap(),
        b"patch temporary sentinel"
    );
    assert_eq!(
        std::fs::read(&script_temporary).unwrap(),
        b"script temporary sentinel"
    );
    assert_eq!(
        std::fs::read_dir(&state_root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>(),
        entries_before
    );

    let empty_root = unique_output_path("empty_state_inventory", "dir");
    for format in ["table", "raw", "json"] {
        let output = Command::new(env!("CARGO_BIN_EXE_ce"))
            .args(["--output", format, "--state-dir"])
            .arg(&empty_root)
            .args(["state", "list"])
            .output()
            .unwrap();
        assert!(output.status.success());
        match format {
            "table" => assert!(String::from_utf8_lossy(&output.stdout).contains("(no results)")),
            "raw" => assert!(output.stdout.is_empty()),
            "json" => {
                let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(json["data"]["total"], 0);
                assert_eq!(json["data"]["entries"], serde_json::json!([]));
            }
            _ => unreachable!(),
        }
    }
    assert!(
        !empty_root.exists(),
        "read-only listing created the state root"
    );

    std::fs::remove_dir_all(&state_root).unwrap();
}

#[test]
fn state_list_rejects_corrupt_journals() {
    let state_root = unique_output_path("corrupt_state_inventory", "dir");
    let patches = state_root.join("patches");
    std::fs::create_dir_all(&patches).unwrap();
    let journal = patches.join("broken.json");
    std::fs::write(&journal, b"{not-json").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["state", "list"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["command"], "state");
    assert!(error["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Invalid patch journal"));
    assert_eq!(std::fs::read(&journal).unwrap(), b"{not-json");

    std::fs::remove_dir_all(&state_root).unwrap();
}

#[test]
fn state_prune_previews_and_quarantines_only_unreferenced_released_journals() {
    let state_root = unique_output_path("state_prune", "dir");
    let patches = state_root.join("patches");
    let scripts = state_root.join("scripts");
    let traces = state_root.join("traces");
    std::fs::create_dir_all(&patches).unwrap();
    std::fs::create_dir_all(&scripts).unwrap();
    std::fs::create_dir_all(&traces).unwrap();
    let target = serde_json::json!({
        "pid": 5151,
        "creation_time": 987654,
        "normalized_image_path": "c:\\fixtures\\prune.exe",
        "is_64bit": true,
        "pointer_width": 8
    });
    let write_patch = |id: &str, state: &str, updated_at: u64| {
        let path = patches.join(format!("{id}.json"));
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1,
                "id": id,
                "target": target.clone(),
                "address_expression": "0x1000",
                "resolved_address": "0x1000",
                "original_bytes": "90",
                "patched_bytes": "CC",
                "protections": [],
                "created_at_unix_ms": 1,
                "updated_at_unix_ms": updated_at,
                "state": state,
                "last_error": null
            }))
            .unwrap(),
        )
        .unwrap();
        path
    };
    let write_script = |id: &str, state: &str, patch_id: &str| {
        let path = scripts.join(format!("{id}.json"));
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1,
                "id": id,
                "source": "fixture.cea",
                "kind": "single_write",
                "target": target.clone(),
                "address_expression": "0x1000",
                "resolved_address": "0x1000",
                "expected_bytes": [144],
                "replacement_bytes": [204],
                "patch_id": patch_id,
                "state": state,
                "created_at_unix_ms": 1,
                "updated_at_unix_ms": 1,
                "last_error": null
            }))
            .unwrap(),
        )
        .unwrap();
        path
    };

    let released_patch = write_patch("patch-released", "restored", 1);
    let blocked_patch = write_patch("patch-blocked", "restored", 1);
    let active_patch = write_patch("patch-active", "applied", 1);
    let recent_patch = write_patch("patch-recent", "restored", u64::MAX);
    let released_script = write_script("script-released", "disabled", "patch-released");
    let retained_script = write_script("script-retained", "enabled", "patch-blocked");
    let trace_path = traces.join("trace-fixture.json");
    std::fs::write(
        &trace_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "id": "trace-fixture",
            "target": target.clone(),
            "completed_at_unix_ms": 1,
            "trace": {
                "kind": "execute",
                "result": {
                    "trace_id": "trace-fixture",
                    "pid": 5151,
                    "address": "0x1000",
                    "requested_hits": 1,
                    "captured_hits": 1,
                    "timed_out": false,
                    "target_exited": false,
                    "duration_ms": 1,
                    "hits": [{
                        "sequence": 1,
                        "elapsed_ms": 1,
                        "thread_id": 7,
                        "instruction_address": "0x1000"
                    }]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let released_patch_bytes = std::fs::read(&released_patch).unwrap();
    let released_script_bytes = std::fs::read(&released_script).unwrap();
    let trace_bytes = std::fs::read(&trace_path).unwrap();

    let inventory = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["state", "list"])
        .output()
        .unwrap();
    assert!(inventory.status.success());
    let inventory: serde_json::Value = serde_json::from_slice(&inventory.stdout).unwrap();
    assert!(inventory["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| {
            entry["domain"] == "trace"
                && entry["id"] == "trace-fixture"
                && entry["ownership"] == "released"
        }));

    let preview = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["state", "prune", "--older-than-days", "0"])
        .output()
        .unwrap();
    assert!(preview.status.success());
    assert!(preview.stderr.is_empty());
    let preview: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(preview["command"], "state.prune.plan");
    assert_eq!(preview["data"]["total"], 3);
    assert_eq!(preview["data"]["blocked_total"], 1);
    assert_eq!(preview["data"]["candidates"][0]["id"], "patch-released");
    assert_eq!(preview["data"]["candidates"][1]["id"], "script-released");
    assert_eq!(preview["data"]["candidates"][2]["id"], "trace-fixture");
    assert_eq!(preview["data"]["blocked"][0]["id"], "patch-blocked");
    assert_eq!(
        preview["data"]["blocked"][0]["referenced_by"],
        serde_json::json!(["script-retained"])
    );
    assert!(!state_root.join("pruned").exists());
    assert_eq!(
        std::fs::read(&released_patch).unwrap(),
        released_patch_bytes
    );
    assert_eq!(
        std::fs::read(&released_script).unwrap(),
        released_script_bytes
    );

    let table = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "table", "--state-dir"])
        .arg(&state_root)
        .args(["state", "prune", "--older-than-days", "0"])
        .output()
        .unwrap();
    assert!(table.status.success());
    let table = String::from_utf8_lossy(&table.stdout);
    assert!(table.contains("candidate"));
    assert!(table.contains("blocked"));
    assert!(table.contains("script-retained"));

    let applied = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["state", "prune", "--older-than-days", "0", "--apply"])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "state prune apply failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied["command"], "state.prune.apply");
    assert_eq!(applied["data"]["total"], 3);
    assert!(!released_patch.exists());
    assert!(!released_script.exists());
    assert_eq!(
        std::fs::read(state_root.join("pruned/patches/patch-released.json")).unwrap(),
        released_patch_bytes
    );
    assert_eq!(
        std::fs::read(state_root.join("pruned/scripts/script-released.json")).unwrap(),
        released_script_bytes
    );
    assert_eq!(
        std::fs::read(state_root.join("pruned/traces/trace-fixture.json")).unwrap(),
        trace_bytes
    );
    assert!(blocked_patch.exists());
    assert!(active_patch.exists());
    assert!(recent_patch.exists());
    assert!(retained_script.exists());

    let repeated = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["state", "prune", "--older-than-days", "0", "--apply"])
        .output()
        .unwrap();
    assert!(repeated.status.success());
    let repeated: serde_json::Value = serde_json::from_slice(&repeated.stdout).unwrap();
    assert_eq!(repeated["data"]["total"], 0);

    std::fs::copy(
        state_root.join("pruned/patches/patch-released.json"),
        &released_patch,
    )
    .unwrap();
    let collision = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&state_root)
        .args(["state", "prune", "--older-than-days", "0", "--apply"])
        .output()
        .unwrap();
    assert_eq!(collision.status.code(), Some(2));
    assert!(collision.stdout.is_empty());
    assert_eq!(
        std::fs::read(&released_patch).unwrap(),
        released_patch_bytes
    );

    std::fs::remove_dir_all(&state_root).unwrap();
}

#[test]
fn trace_store_listing_is_targetless_read_only_and_rejects_corruption() {
    let empty_root = unique_output_path("empty_trace_store", "dir");
    let empty = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&empty_root)
        .args(["trace", "list"])
        .output()
        .unwrap();
    assert!(empty.status.success());
    let empty: serde_json::Value = serde_json::from_slice(&empty.stdout).unwrap();
    assert_eq!(empty["command"], "trace.list");
    assert_eq!(empty["data"]["total"], 0);
    assert_eq!(empty["data"]["traces"], serde_json::json!([]));
    assert!(
        !empty_root.exists(),
        "trace list created an empty state root"
    );

    let trace_root = unique_output_path("trace_store", "dir");
    let traces = trace_root.join("traces");
    std::fs::create_dir_all(&traces).unwrap();
    let temporary = traces.join(".trace-orphan.tmp");
    std::fs::write(&temporary, b"orphan trace temporary").unwrap();
    let listed = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "raw", "--state-dir"])
        .arg(&trace_root)
        .args(["trace", "list"])
        .output()
        .unwrap();
    assert!(listed.status.success());
    assert!(listed.stdout.is_empty());
    assert_eq!(
        std::fs::read(&temporary).unwrap(),
        b"orphan trace temporary"
    );

    let corrupt = traces.join("broken.json");
    std::fs::write(&corrupt, b"{broken").unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "--state-dir"])
        .arg(&trace_root)
        .args(["trace", "list"])
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(2));
    assert!(rejected.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&rejected.stderr).unwrap();
    assert_eq!(error["command"], "trace");
    assert!(error["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Invalid trace session journal"));
    assert_eq!(std::fs::read(&corrupt).unwrap(), b"{broken");

    std::fs::remove_dir_all(&trace_root).unwrap();
}
