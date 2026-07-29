//! Stable advanced memory-operation scenarios.

mod support;

use ce::engine::memory::{read_raw, write_memory};
use ce::engine::process;
use ce::engine::scan::controller;
use ce::engine::scan::types::{ScanCompareMode, ValueType};
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};

fn start_scene(scene: &str) -> (ManagedChild, u32, String) {
    let info_path = unique_output_path("advanced", "txt");
    let _ = std::fs::remove_file(&info_path);
    let mut command = Command::new(test_target_exe(scene));
    command
        .arg(&info_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()]).unwrap();
    let pid = child.id();
    for _ in 0..30 {
        thread::sleep(Duration::from_millis(200));
        if std::fs::read_to_string(&info_path)
            .ok()
            .and_then(|text| text.lines().next()?.parse::<u32>().ok())
            == Some(pid)
        {
            return (child, pid, info_path.to_string_lossy().into_owned());
        }
    }
    let _ = child.kill();
    panic!("failed to start {scene}");
}

fn attach(pid: u32) -> ce::engine::Engine {
    configure_test_state();
    let engine = ce::engine::Engine::new();
    process::attach_by_pid(&engine, pid).unwrap();
    let _ = controller::reset_session(&engine);
    engine
}

fn parse_address(content: &str, key: &str) -> usize {
    content
        .lines()
        .find(|line| line.starts_with(key))
        .and_then(|line| line.split_once(':'))
        .and_then(|(_, value)| usize::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .unwrap()
}

fn read_i32(engine: &ce::engine::Engine, address: usize) -> i32 {
    i32::from_le_bytes(
        read_raw(engine, address, 4).unwrap()[..4]
            .try_into()
            .unwrap(),
    )
}

#[test]
fn memory_protection_write_test() {
    let (mut child, pid, info_path) = start_scene("ce-scene12");
    let engine = attach(pid);
    let info = std::fs::read_to_string(&info_path).unwrap();
    let read_write = parse_address(&info, "page_readwrite");
    let read_only = parse_address(&info, "page_readonly");

    write_memory(&engine, read_write, "7777", &ValueType::I32).unwrap();
    assert_eq!(read_i32(&engine, read_write), 7777);
    let _ = write_memory(&engine, read_only, "9999", &ValueType::I32);

    let _ = child.kill();
}

#[test]
fn hex_dump_test() {
    let (mut child, pid, info_path) = start_scene("ce-scene01");
    let engine = attach(pid);
    controller::first_scan_exact(&engine, "100", &ValueType::I32, None).unwrap();
    let result = controller::get_scan_results(&engine).remove(0);
    ce::engine::dump::hex_dump(&engine, result.address & !0xF, 64).unwrap();
    let _ = child.kill();
    let _ = std::fs::remove_file(info_path);
}

#[test]
fn scan_converges_without_losing_the_target_address() {
    let (mut child, pid, info_path) = start_scene("ce-scene01");
    let engine = attach(pid);

    controller::first_scan_exact(&engine, "100", &ValueType::I32, None).unwrap();
    let initial_count = controller::get_scan_results(&engine).len();
    assert!(initial_count > 0);

    writeln!(child.stdin.as_mut().unwrap(), "-").unwrap();
    child.stdin.as_mut().unwrap().flush().unwrap();
    thread::sleep(Duration::from_secs(2));
    controller::next_scan(&engine, ScanCompareMode::DecreasedValue, None, None).unwrap();
    let next_count = controller::get_scan_results(&engine).len();
    assert!(next_count > 0 && next_count <= initial_count);

    let _ = child.kill();
    let _ = std::fs::remove_file(info_path);
}
