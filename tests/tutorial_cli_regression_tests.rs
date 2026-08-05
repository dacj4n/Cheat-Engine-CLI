//! Headless regression gates for upstream Cheat Engine Tutorial Unit6-Unit9.

mod support;

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ce::engine::address::AddressExpression;
use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};

fn start_level(level: u8) -> (ManagedChild, u32, BTreeMap<String, String>) {
    configure_test_state();
    let info_path = unique_output_path(&format!("tutorial_cli_level{level}"), "txt");
    let mut command = Command::new(test_target_exe("ce-tutorial-cli"));
    command
        .arg(&info_path)
        .arg(level.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut target = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start ce-tutorial-cli");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(contents) = std::fs::read_to_string(&info_path) {
            let mut lines = contents.lines();
            if let Some(pid) = lines.next().and_then(|line| line.parse::<u32>().ok()) {
                let fields = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect::<BTreeMap<_, _>>();
                if !fields.is_empty() {
                    return (target, pid, fields);
                }
            }
        }
        if let Some(status) = target.try_wait().unwrap() {
            panic!("ce-tutorial-cli level {level} exited early: {status}");
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("ce-tutorial-cli level {level} did not publish target state");
}

fn start_shared_level() -> (ManagedChild, u32, BTreeMap<String, String>) {
    configure_test_state();
    let info_path = unique_output_path("tutorial_cli_shared", "txt");
    let mut command = Command::new(test_target_exe("ce-tutorial-cli"));
    command
        .arg(&info_path)
        .args(["9", "shared"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut target = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("failed to start ce-tutorial-cli shared step");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(contents) = std::fs::read_to_string(&info_path) {
            let mut lines = contents.lines();
            if let Some(pid) = lines.next().and_then(|line| line.parse::<u32>().ok()) {
                let fields = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect::<BTreeMap<_, _>>();
                if fields.contains_key("player") && fields.contains_key("enemy1") {
                    return (target, pid, fields);
                }
            }
        }
        if let Some(status) = target.try_wait().unwrap() {
            panic!("ce-tutorial-cli shared step exited early: {status}");
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("ce-tutorial-cli shared step did not publish target state");
}

fn send(target: &mut ManagedChild, command: &str) {
    let stdin = target.stdin.as_mut().expect("tutorial stdin is piped");
    writeln!(stdin, "{command}").unwrap();
    stdin.flush().unwrap();
}

fn parse_address(value: &str) -> usize {
    usize::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
}

fn read_i32(engine: &ce::engine::Engine, address: usize) -> i32 {
    let bytes = ce::engine::memory::read_raw(engine, address, 4).unwrap();
    i32::from_le_bytes(bytes.try_into().unwrap())
}

fn read_f32(engine: &ce::engine::Engine, address: usize) -> f32 {
    let bytes = ce::engine::memory::read_raw(engine, address, 4).unwrap();
    f32::from_le_bytes(bytes.try_into().unwrap())
}

fn read_f64(engine: &ce::engine::Engine, address: usize) -> f64 {
    let bytes = ce::engine::memory::read_raw(engine, address, 8).unwrap();
    f64::from_le_bytes(bytes.try_into().unwrap())
}

fn wait_for_i32(engine: &ce::engine::Engine, address: usize, expected: i32) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if read_i32(engine, address) == expected {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "value at 0x{address:X} did not become {expected}; current={}",
        read_i32(engine, address)
    );
}

#[test]
fn tutorial_steps2_to4_unified_cli_values() {
    let (mut unknown, unknown_pid, unknown_fields) = start_level(2);
    let unknown_address = parse_address(unknown_fields.get("health").unwrap());
    let engine = ce::engine::Engine::new();
    engine.attach_pid(unknown_pid).unwrap();
    let initial = read_i32(&engine, unknown_address);
    assert!((100..=999).contains(&initial));
    send(&mut unknown, "+");
    wait_for_i32(&engine, unknown_address, initial + 10);
    engine.detach().unwrap();
    send(&mut unknown, "q");

    let (mut float_target, float_pid, float_fields) = start_level(3);
    let float_address = parse_address(float_fields.get("speed").unwrap());
    let engine = ce::engine::Engine::new();
    engine.attach_pid(float_pid).unwrap();
    assert!((read_f32(&engine, float_address) - 5.5).abs() < f32::EPSILON);
    send(&mut float_target, "+");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && (read_f32(&engine, float_address) - 6.0).abs() > f32::EPSILON
    {
        thread::sleep(Duration::from_millis(20));
    }
    assert!((read_f32(&engine, float_address) - 6.0).abs() < f32::EPSILON);
    engine.detach().unwrap();
    send(&mut float_target, "q");

    let (mut double_target, double_pid, double_fields) = start_level(4);
    let double_address = parse_address(double_fields.get("money").unwrap());
    let engine = ce::engine::Engine::new();
    engine.attach_pid(double_pid).unwrap();
    assert!((read_f64(&engine, double_address) - 1000.25).abs() < f64::EPSILON);
    send(&mut double_target, "+");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline
        && (read_f64(&engine, double_address) - 1050.75).abs() > f64::EPSILON
    {
        thread::sleep(Duration::from_millis(20));
    }
    assert!((read_f64(&engine, double_address) - 1050.75).abs() < f64::EPSILON);
    engine.detach().unwrap();
    send(&mut double_target, "q");
}

#[test]
fn tutorial_step9_shared_cli_alias_exposes_real_writer() {
    let (mut target, pid, fields) = start_shared_level();
    let player = parse_address(fields.get("player").unwrap());
    let enemy = parse_address(fields.get("enemy1").unwrap());
    let health_offset = parse_address(fields.get("health_offset").unwrap());
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    assert_eq!(read_i32(&engine, player + health_offset), 100);
    assert_eq!(read_i32(&engine, enemy + health_offset), 100);
    send(&mut target, "p");
    wait_for_i32(&engine, player + health_offset, 99);
    assert_eq!(read_i32(&engine, enemy + health_offset), 100);
    send(&mut target, "e");
    wait_for_i32(&engine, enemy + health_offset, 99);
    engine.detach().unwrap();
    send(&mut target, "q");
}

fn trace_one_write(target: &mut ManagedChild, pid: u32, address: &str) -> String {
    let trace = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "writes",
            address,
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
    send(target, "c");
    let output = trace.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "tutorial write trace failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["data"]["captured_hits"], 1);
    result["data"]["hits"][0]["instruction_address"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn tutorial_unit6_code_finder_nop_and_restore() {
    let (mut target, pid, fields) = start_level(6);
    let health = fields.get("health").unwrap();
    let health_address = parse_address(health);
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();

    let instruction = trace_one_write(&mut target, pid, health);
    wait_for_i32(&engine, health_address, 200);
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
    assert!(applied.status.success());
    let applied: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    let patch_id = applied["data"][0]["id"].as_str().unwrap();
    send(&mut target, "c");
    thread::sleep(Duration::from_millis(100));
    assert_eq!(read_i32(&engine, health_address), 200);

    let restored = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--process", &pid.to_string(), "patch", "restore", patch_id])
        .output()
        .unwrap();
    assert!(restored.status.success());
    send(&mut target, "c");
    wait_for_i32(&engine, health_address, 202);
    engine.detach().unwrap();
    send(&mut target, "q");
}

#[test]
fn tutorial_unit7_pointer_follows_relocation() {
    let (mut target, pid, fields) = start_level(7);
    let root = fields.get("root").unwrap();
    let initial = parse_address(fields.get("health").unwrap());
    let expression = format!("[{root}]");
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let parsed: AddressExpression = expression.parse().unwrap();
    assert_eq!(parsed.resolve(&engine).unwrap(), initial as u64);

    let trace = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "trace",
            "accesses",
            fields.get("health").unwrap(),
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
    send(&mut target, "c");
    assert!(trace.wait_with_output().unwrap().status.success());

    send(&mut target, "r");
    thread::sleep(Duration::from_millis(100));
    let relocated = parsed.resolve(&engine).unwrap();
    assert_ne!(relocated, initial as u64);
    let freeze = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "freeze",
            "start",
            &expression,
            "5000",
            "--type",
            "i32",
            "--interval",
            "20",
            "--ticks",
            "5",
        ])
        .output()
        .unwrap();
    assert!(freeze.status.success());
    wait_for_i32(&engine, usize::try_from(relocated).unwrap(), 5000);
    engine.detach().unwrap();
    send(&mut target, "q");
}

#[test]
fn tutorial_unit8_code_injection_enable_disable() {
    let (mut target, pid, fields) = start_level(8);
    let health = parse_address(fields.get("health").unwrap());
    let writer = fields.get("writer").unwrap();
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let original = ce::engine::memory::read_raw(&engine, parse_address(writer), 5).unwrap();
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
    let script = directory.path().join("tutorial-unit8.aa");
    std::fs::write(
        &script,
        format!(
            "[ENABLE]\nalloc(newmem,4096,{writer})\nassert({writer},{expected})\nnewmem:\nadd dword ptr [rcx],1\nadd dword ptr [rcx],1\n{writer}:\njmp newmem\n[DISABLE]\n{writer}:\ndb {restore}\ndealloc(newmem)\n"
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
        "tutorial injection failed: {}",
        String::from_utf8_lossy(&enabled.stderr)
    );
    let enabled: serde_json::Value = serde_json::from_slice(&enabled.stdout).unwrap();
    let id = enabled["data"][0]["id"].as_str().unwrap();
    send(&mut target, "c");
    wait_for_i32(&engine, health, 102);
    let disabled = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--process", &pid.to_string(), "script", "disable", id])
        .output()
        .unwrap();
    assert!(disabled.status.success());
    send(&mut target, "c");
    wait_for_i32(&engine, health, 101);
    engine.detach().unwrap();
    send(&mut target, "q");
}

#[test]
fn tutorial_unit9_four_level_pointer_survives_relocation() {
    let (mut target, pid, fields) = start_level(9);
    let root = fields.get("root").unwrap();
    let offset1 = fields.get("offset1").unwrap();
    let offset2 = fields.get("offset2").unwrap();
    let offset3 = fields.get("offset3").unwrap();
    let health_offset = fields.get("health_offset").unwrap();
    let resolved = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "pointer",
            "resolve",
            root,
            "--offsets",
        ])
        .arg(format!("{offset1},{offset2},{offset3},{health_offset}"))
        .output()
        .unwrap();
    assert!(
        resolved.status.success(),
        "pointer resolve failed: {}",
        String::from_utf8_lossy(&resolved.stderr)
    );
    let resolved: serde_json::Value = serde_json::from_slice(&resolved.stdout).unwrap();
    assert_eq!(resolved["command"], "pointer.resolve");
    assert_eq!(resolved["data"]["steps"].as_array().unwrap().len(), 4);
    assert_eq!(
        resolved["data"]["resolved_address"],
        format!("0x{:X}", parse_address(fields.get("health").unwrap()))
    );
    let expression = format!("[[[[{root}]+{offset1}]+{offset2}]+{offset3}]+{health_offset}");
    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let parsed: AddressExpression = expression.parse().unwrap();
    let initial = parsed.resolve(&engine).unwrap();
    assert_eq!(initial, parse_address(fields.get("health").unwrap()) as u64);

    send(&mut target, "r");
    thread::sleep(Duration::from_millis(100));
    let relocated = parsed.resolve(&engine).unwrap();
    assert_ne!(relocated, initial);
    let freeze = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "freeze",
            "start",
            &expression,
            "5000",
            "--type",
            "i32",
            "--interval",
            "20",
            "--ticks",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        freeze.status.success(),
        "four-level freeze failed: {}",
        String::from_utf8_lossy(&freeze.stderr)
    );
    wait_for_i32(&engine, usize::try_from(relocated).unwrap(), 5000);
    engine.detach().unwrap();
    send(&mut target, "q");
}

#[test]
fn tutorial_unit9_pointer_map_traversal_finds_module_root_chain() {
    let (mut target, pid, fields) = start_level(9);
    let map = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &pid.to_string(),
            "--output",
            "json",
            "pointer",
            "map",
            "create",
        ])
        .output()
        .unwrap();
    assert!(
        map.status.success(),
        "pointer map failed: {}",
        String::from_utf8_lossy(&map.stderr)
    );
    let map: serde_json::Value = serde_json::from_slice(&map.stdout).unwrap();
    let map_id = map["data"]["id"].as_str().unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output",
            "json",
            "pointer",
            "scan",
            map_id,
            fields.get("health").unwrap(),
            "--depth",
            "4",
            "--max-offset",
            "64",
            "--max-nodes",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("max-nodes"));
    let state_root = std::path::PathBuf::from(std::env::var_os("CE_STATE_DIR").unwrap());
    let scans_root = state_root.join("pointer-scans");
    assert!(!scans_root.exists() || std::fs::read_dir(&scans_root).unwrap().next().is_none());
    let module = test_target_exe("ce-tutorial-cli")
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let scan = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output",
            "json",
            "pointer",
            "scan",
            map_id,
            fields.get("health").unwrap(),
            "--depth",
            "4",
            "--max-offset",
            "64",
            "--module",
            &module,
        ])
        .output()
        .unwrap();
    assert!(
        scan.status.success(),
        "pointer traversal failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let scan: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert!(scan["data"]["entries"].as_u64().unwrap() > 0);
    assert_eq!(scan["data"]["checksum_verified"], true);
    let scan_id = scan["data"]["id"].as_str().unwrap().to_string();
    let results = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output", "json", "pointer", "results", &scan_id, "--limit", "10000",
        ])
        .output()
        .unwrap();
    assert!(results.status.success());
    let results: serde_json::Value = serde_json::from_slice(&results.stdout).unwrap();
    let expected = ["offset1", "offset2", "offset3", "health_offset"]
        .map(|name| parse_address(fields.get(name).unwrap()) as i64);
    assert!(results["data"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|path| {
            path["offsets"].as_array().is_some_and(|offsets| {
                offsets
                    .iter()
                    .map(|value| value.as_i64().unwrap())
                    .eq(expected.iter().copied())
            })
        }));
    let second_page = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output", "json", "pointer", "results", &scan_id, "--offset", "0", "--limit", "1",
        ])
        .output()
        .unwrap();
    assert!(second_page.status.success());
    let second_page: serde_json::Value = serde_json::from_slice(&second_page.stdout).unwrap();
    assert_eq!(second_page["data"]["returned"], 1);
    assert_eq!(second_page["data"]["limit"], 1);
    let status = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "pointer", "status", &scan_id])
        .output()
        .unwrap();
    assert!(status.status.success());
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["data"]["checksum_verified"], true);
    let scan_count = std::fs::read_dir(&scans_root).unwrap().count();
    let wrong_image = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &std::process::id().to_string(),
            "--output",
            "json",
            "pointer",
            "rescan",
            &scan_id,
            "0x1000",
        ])
        .output()
        .unwrap();
    assert_eq!(wrong_image.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&wrong_image.stderr).contains("image differs"));
    assert_eq!(std::fs::read_dir(&scans_root).unwrap().count(), scan_count);
    let data_path = scans_root.join(&scan_id).join("results.bin");
    let original = std::fs::read(&data_path).unwrap();
    let mut corrupt = original.clone();
    corrupt[0] ^= 0x80;
    std::fs::write(&data_path, &corrupt).unwrap();
    let corrupt_status = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "pointer", "status", &scan_id])
        .output()
        .unwrap();
    assert_eq!(corrupt_status.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&corrupt_status.stderr).contains("checksum"));
    std::fs::write(&data_path, &original).unwrap();
    send(&mut target, "q");
    target.wait().unwrap();

    let (mut target, second_pid, second_fields) = start_level(9);
    assert_ne!(second_pid, pid);
    let rescanned = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &second_pid.to_string(),
            "--output",
            "json",
            "pointer",
            "rescan",
            &scan_id,
            second_fields.get("health").unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rescanned.status.success(),
        "cross-lifetime pointer rescan failed: {}",
        String::from_utf8_lossy(&rescanned.stderr)
    );
    let rescanned: serde_json::Value = serde_json::from_slice(&rescanned.stdout).unwrap();
    assert_eq!(rescanned["data"]["parent_scan_id"], scan_id);
    assert_eq!(rescanned["data"]["origin_target"]["pid"], pid);
    assert_eq!(rescanned["data"]["source_target"]["pid"], second_pid);
    assert_eq!(rescanned["data"]["rescan_generation"], 1);
    assert!(rescanned["data"]["entries"].as_u64().unwrap() > 0);
    let second_scan_id = rescanned["data"]["id"].as_str().unwrap().to_string();
    let second_results = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output",
            "json",
            "pointer",
            "results",
            &second_scan_id,
            "--limit",
            "10000",
        ])
        .output()
        .unwrap();
    assert!(second_results.status.success());
    let second_results: serde_json::Value = serde_json::from_slice(&second_results.stdout).unwrap();
    assert!(second_results["data"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .all(|path| path["survival_count"] == 2 && path["validation_count"] == 2));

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
    let expression: AddressExpression = expression.parse().unwrap();
    let before_relocation = expression.resolve(&engine).unwrap();
    send(&mut target, "r");
    thread::sleep(Duration::from_millis(100));
    let after_relocation = expression.resolve(&engine).unwrap();
    assert_ne!(after_relocation, before_relocation);
    engine.detach().unwrap();
    let rescanned_again = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--process",
            &second_pid.to_string(),
            "--output",
            "json",
            "pointer",
            "rescan",
            &second_scan_id,
            &format!("0x{after_relocation:X}"),
        ])
        .output()
        .unwrap();
    assert!(rescanned_again.status.success());
    let rescanned_again: serde_json::Value =
        serde_json::from_slice(&rescanned_again.stdout).unwrap();
    assert_eq!(rescanned_again["data"]["rescan_generation"], 2);
    assert_eq!(rescanned_again["data"]["source_target"]["pid"], second_pid);
    let latest_scan_id = rescanned_again["data"]["id"].as_str().unwrap().to_string();
    let compared = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output",
            "json",
            "pointer",
            "compare",
            &scan_id,
            &second_scan_id,
            &latest_scan_id,
            "--limit",
            "10000",
        ])
        .output()
        .unwrap();
    assert!(
        compared.status.success(),
        "pointer comparison failed: {}",
        String::from_utf8_lossy(&compared.stderr)
    );
    let compared: serde_json::Value = serde_json::from_slice(&compared.stdout).unwrap();
    assert!(compared["data"]["total"].as_u64().unwrap() > 0);
    assert_eq!(compared["data"]["minimum_presence"], 3);
    assert!(compared["data"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .all(|path| path["presence_count"] == 3 && path["stability_basis_points"] == 10000));
    let inventory = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args(["--output", "json", "state", "list"])
        .output()
        .unwrap();
    assert!(inventory.status.success());
    let inventory: serde_json::Value = serde_json::from_slice(&inventory.stdout).unwrap();
    assert!(inventory["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["domain"] == "pointer_scan" && entry["id"] == latest_scan_id));
    let pruned = Command::new(env!("CARGO_BIN_EXE_ce"))
        .args([
            "--output",
            "json",
            "state",
            "prune",
            "--older-than-days",
            "0",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(pruned.status.success());
    assert!(state_root
        .join("pruned/pointer-scans")
        .join(&latest_scan_id)
        .join("manifest.json")
        .is_file());
    send(&mut target, "q");
}
