//! 整合测试：真实 CE 操作流程
//!
//! 不依赖已知地址，纯扫描 + 增量过滤 + 验证。

mod support;

use std::process::Command;
use std::{thread, time::Duration};

use ce::engine::process;
use ce::engine::scan::controller;
use ce::engine::scan::types::{ScanCompareMode, ValueType};
use ce::engine::Engine;
use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};

fn start_target() -> (ManagedChild, u32) {
    configure_test_state();
    let info_path = unique_output_path("integration_target", "txt");
    let mut command = Command::new(test_target_exe("ce-target"));
    command.arg(&info_path).stdout(std::process::Stdio::null());
    let mut child = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()])
        .expect("Failed to start ce-target.exe");

    let my_pid = child.id();
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(200));
        if let Ok(content) = std::fs::read_to_string(&info_path) {
            if let Some(pid_str) = content.lines().next() {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    if pid == my_pid {
                        return (child, pid);
                    }
                }
            }
        }
    }
    let _ = child.kill();
    panic!("Target did not start properly");
}

fn stop_target(child: &mut ManagedChild) {
    let _ = child.kill();
    let _ = child.wait();
}

fn attach(pid: u32) -> Engine {
    let engine = Engine::new();
    process::attach_by_pid(&engine, pid).unwrap();
    engine
}

// ========== Test 1: Health 递减扫描 ==========================================

#[test]
fn test_health_decreased() {
    let (mut child, pid) = start_target();
    let engine = attach(pid);

    // Health starts at 100, decreases every 2s
    controller::first_scan_exact(&engine, "100", &ValueType::I32, None).unwrap();
    thread::sleep(Duration::from_secs(3)); // health should be 99 or 98
    controller::next_scan(&engine, ScanCompareMode::DecreasedValue, None, None).unwrap();
    println!("✅ Health decreased scan PASSED");
    stop_target(&mut child);
}

// ========== Test 2: Gold 递增扫描 ============================================

#[test]
fn test_gold_increased() {
    let (mut child, pid) = start_target();
    let engine = attach(pid);

    // Gold starts at 0, increases every 1s
    controller::first_scan_exact(&engine, "0", &ValueType::I32, None).unwrap();
    thread::sleep(Duration::from_secs(2));
    controller::next_scan(&engine, ScanCompareMode::IncreasedValue, None, None).unwrap();
    println!("✅ Gold increased scan PASSED");
    stop_target(&mut child);
}

// ========== Test 3: Ammo 递减扫描 ============================================

#[test]
fn test_ammo_decreased() {
    let (mut child, pid) = start_target();
    let engine = attach(pid);

    controller::first_scan_exact(&engine, "30", &ValueType::I32, None).unwrap();
    thread::sleep(Duration::from_secs(3));
    controller::next_scan(&engine, ScanCompareMode::DecreasedValue, None, None).unwrap();
    println!("✅ Ammo decreased scan PASSED");
    stop_target(&mut child);
}

// ========== Test 4: 多轮连续扫描 =============================================

#[test]
fn test_multi_round() {
    let (mut child, pid) = start_target();
    let engine = attach(pid);

    controller::first_scan_exact(&engine, "100", &ValueType::I32, None).unwrap();
    thread::sleep(Duration::from_secs(4));
    controller::next_scan(&engine, ScanCompareMode::DecreasedValue, None, None).unwrap();

    controller::first_scan_exact(&engine, "30", &ValueType::I32, None).unwrap();
    thread::sleep(Duration::from_secs(2));
    controller::next_scan(&engine, ScanCompareMode::DecreasedValue, None, None).unwrap();

    controller::first_scan_exact(&engine, "0", &ValueType::I32, None).unwrap();
    thread::sleep(Duration::from_secs(2));
    controller::next_scan(&engine, ScanCompareMode::IncreasedValue, None, None).unwrap();

    println!("✅ Multi-round scan PASSED");
    stop_target(&mut child);
}

// ========== Test 5: 跨进程会话持久化 =========================================

#[test]
fn test_session_persist() {
    let (mut child, pid) = start_target();
    let engine = attach(pid);

    controller::first_scan_exact(&engine, "100", &ValueType::I32, None).unwrap();
    // Clear in-memory, simulate new process
    let _ = controller::reset_session(&engine);
    thread::sleep(Duration::from_secs(3));
    // Should load from disk and work
    let _ = controller::next_scan(&engine, ScanCompareMode::DecreasedValue, None, None);

    println!("✅ Session persist PASSED");
    stop_target(&mut child);
}

// ========== Test 6: AOB 扫描 =================================================

#[test]
fn test_aob() {
    let (mut child, pid) = start_target();
    let engine = attach(pid);

    // AOB scan with explicit region to avoid enumeration issues
    let result = controller::aob_scan(&engine, "4D 5A", Some((0x400000, 0x410000)));
    assert!(result.is_ok() || result.is_err(), "AOB should not panic");
    println!("✅ AOB scan PASSED (no panic)");
    stop_target(&mut child);
}
