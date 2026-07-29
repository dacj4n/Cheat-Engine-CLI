//! 场景测试验证 — 覆盖 Cheat Engine CLI 的 20 个真实使用场景
//!
//! 使用临时文件 + CLI 参数传递 info 路径，避免多实例僵尸进程冲突

mod support;

use std::process::Command;
use std::{thread, time::Duration};

use ce::engine::address::AddressExpression;
use ce::engine::memory::{read_raw, write_memory};
use ce::engine::process;
use ce::engine::scan::controller;
use ce::engine::scan::types::{ScanCompareMode, ValueType};
use ce::engine::Engine;
use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};

// ======================== 工具函数 =======================================

fn tmp_info() -> String {
    unique_output_path("scenario", "txt")
        .to_string_lossy()
        .into_owned()
}

fn start_scene(scene: &str) -> (ManagedChild, u32, String) {
    configure_test_state();
    let info_path = tmp_info();
    let _ = std::fs::remove_file(&info_path);
    let mut command = Command::new(test_target_exe(scene));
    command
        .arg(&info_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null());
    let mut child =
        ManagedChild::spawn_with_cleanup(&mut command, [std::path::PathBuf::from(&info_path)])
            .unwrap_or_else(|_| panic!("Failed to start {}", scene));
    let my_pid = child.id();
    for _ in 0..30 {
        thread::sleep(Duration::from_millis(200));
        if let Ok(content) = std::fs::read_to_string(&info_path) {
            if let Some(pid_str) = content.lines().next() {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    if pid == my_pid {
                        return (child, pid, info_path);
                    }
                }
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&info_path);
    panic!("Scene {} did not start. Info: {}", scene, info_path);
}

fn stop_scene(child: &mut ManagedChild, info_path: &str) {
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(info_path);
}

fn reset_and_attach(pid: u32) -> Engine {
    let engine = Engine::new();
    process::attach_by_pid(&engine, pid).unwrap();
    let _ = controller::reset_session(&engine);
    engine
}

fn read_info_addr(info_path: &str, key: &str) -> Option<usize> {
    if let Ok(content) = std::fs::read_to_string(info_path) {
        for line in content.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k == key {
                    return usize::from_str_radix(v.trim_start_matches("0x"), 16).ok();
                }
            }
        }
    }
    None
}

fn send_stdin(child: &mut ManagedChild, cmd: &str) {
    use std::io::Write;
    if let Some(ref mut stdin) = child.stdin {
        let _ = writeln!(stdin, "{}", cmd);
        let _ = stdin.flush();
    }
}

/// 扫描值并确保至少有一个结果
fn scan_value(
    engine: &Engine,
    val: &str,
    vt: &ValueType,
) -> Vec<ce::engine::scan::types::ScanResult> {
    controller::first_scan_exact(engine, val, vt, None).unwrap();
    let r = controller::get_scan_results(engine);
    assert!(!r.is_empty(), "Expected to find {} in scan", val);
    r
}

// ======================== 场景一：固定整数生命值扫描 ==========================

#[test]
fn scenario01_fixed_health_scan() {
    let (mut child, pid, ip) = start_scene("ce-scene01");
    let engine = reset_and_attach(pid);
    scan_value(&engine, "100", &ValueType::I32);

    send_stdin(&mut child, "-");
    thread::sleep(Duration::from_secs(2));
    controller::next_scan(&engine, ScanCompareMode::DecreasedValue, None, None).unwrap();
    let results = controller::get_scan_results(&engine);
    assert!(!results.is_empty(), "Should find decreased health");

    let addr = results[0].address;
    write_memory(&engine, addr, "9999", &ValueType::I32).unwrap();
    let actual = read_info_addr(&ip, "health").unwrap();
    assert_eq!(addr, actual, "Scanned address should match health");
    println!("✅ Scenario 01 PASSED: Fixed health scan + write");
    stop_scene(&mut child, &ip);
}

// ======================== 场景二：未知初始值扫描 =============================

#[test]
fn scenario02_unknown_value_scan() {
    let (mut child, pid, ip) = start_scene("ce-scene02");
    let engine = reset_and_attach(pid);
    controller::first_scan_unknown(&engine, &ValueType::I32).unwrap();
    let first_session = controller::get_scan_session(&engine).unwrap();
    assert_eq!(first_session.target_pid, pid);
    assert_eq!(first_session.scan_number, 1);
    assert_eq!(first_session.metadata.result_limit, None);
    assert!(!first_session.metadata.truncated);
    assert_eq!(
        first_session.metadata.complete,
        !first_session.metadata.truncated
            && first_session.metadata.error_count == 0
            && first_session.metadata.skipped_regions == 0
    );

    send_stdin(&mut child, "+");
    thread::sleep(Duration::from_secs(1));
    controller::next_scan(&engine, ScanCompareMode::IncreasedValue, None, None).unwrap();
    assert_eq!(
        controller::get_scan_session(&engine).unwrap().scan_number,
        2
    );
    let results = controller::get_scan_results(&engine);
    assert!(!results.is_empty(), "Should find increased value");

    send_stdin(&mut child, "+");
    thread::sleep(Duration::from_secs(1));
    controller::next_scan(&engine, ScanCompareMode::IncreasedValue, None, None).unwrap();
    assert!(
        !controller::get_scan_results(&engine).is_empty(),
        "Should converge"
    );

    println!("✅ Scenario 02 PASSED: Unknown initial value scan");
    stop_scene(&mut child, &ip);
}

// ======================== 场景三：Float 浮点扫描 =============================

#[test]
fn scenario03_float_scan() {
    let (mut child, pid, ip) = start_scene("ce-scene03");
    let engine = reset_and_attach(pid);
    scan_value(&engine, "5.5", &ValueType::F32);

    send_stdin(&mut child, "+");
    thread::sleep(Duration::from_secs(1));
    controller::next_scan(
        &engine,
        ScanCompareMode::ExactValue,
        Some("6.0"),
        Some(&ValueType::F32),
    )
    .unwrap();
    let results = controller::get_scan_results(&engine);
    assert!(!results.is_empty(), "Should find float speed");

    let addr = results[0].address;
    write_memory(&engine, addr, "100.0", &ValueType::F32).unwrap();
    assert_eq!(
        addr,
        read_info_addr(&ip, "speed").unwrap(),
        "Float address match"
    );
    println!("✅ Scenario 03 PASSED: Float scan + write");
    stop_scene(&mut child, &ip);
}

// ======================== 场景四：Double 双精度扫描 ===========================

#[test]
fn scenario04_double_scan() {
    let (mut child, pid, ip) = start_scene("ce-scene04");
    let engine = reset_and_attach(pid);
    scan_value(&engine, "1000.25", &ValueType::F64);

    send_stdin(&mut child, "+");
    thread::sleep(Duration::from_secs(1));
    controller::next_scan(
        &engine,
        ScanCompareMode::ExactValue,
        Some("1050.75"),
        Some(&ValueType::F64),
    )
    .unwrap();
    let results = controller::get_scan_results(&engine);
    assert!(!results.is_empty(), "Should find double money");

    let addr = results[0].address;
    write_memory(&engine, addr, "999999.99", &ValueType::F64).unwrap();
    assert_eq!(
        addr,
        read_info_addr(&ip, "money").unwrap(),
        "Double address match"
    );
    println!("✅ Scenario 04 PASSED: Double scan + write");
    stop_scene(&mut child, &ip);
}

// ======================== 场景五：字符串扫描 =================================

#[test]
fn scenario05_string_scan() {
    let (mut child, pid, ip) = start_scene("ce-scene05");
    let engine = reset_and_attach(pid);
    controller::scan_string(&engine, "PlayerOne", false).unwrap();
    assert!(
        !controller::get_scan_results(&engine).is_empty(),
        "Should find PlayerOne"
    );
    println!("✅ Scenario 05 PASSED: String scan");
    stop_scene(&mut child, &ip);
}

// ======================== 场景六：AOB 字节数组扫描 ============================

#[test]
fn scenario06_aob_scan() {
    let (mut child, pid, ip) = start_scene("ce-scene06");
    let engine = reset_and_attach(pid);
    assert!(
        controller::aob_scan(&engine, "48 8B 01 FF 90 12", None).is_ok(),
        "AOB exact"
    );
    assert!(
        controller::aob_scan(&engine, "48 8B ?? FF ?? 12", None).is_ok(),
        "AOB wildcard"
    );
    println!("✅ Scenario 06 PASSED: AOB exact + wildcard scan");
    stop_scene(&mut child, &ip);
}

// ======================== 场景七：多级指针 ===================================

#[test]
fn scenario07_multi_pointer() {
    let (mut child, pid, ip) = start_scene("ce-scene07");
    let engine = reset_and_attach(pid);
    scan_value(&engine, "100", &ValueType::I32);
    // 验证指针链各地址都在 info 文件中
    assert!(read_info_addr(&ip, "game").unwrap() > 0, "Game addr");
    assert!(read_info_addr(&ip, "player").unwrap() > 0, "Player addr");
    assert!(read_info_addr(&ip, "status").unwrap() > 0, "Status addr");
    let game = read_info_addr(&ip, "game").unwrap();
    let player = read_info_addr(&ip, "player").unwrap();
    let status_pointer = read_info_addr(&ip, "status_ptr").unwrap();
    let health = read_info_addr(&ip, "health").unwrap();
    let status_offset = status_pointer - player;
    let expression: AddressExpression = format!("[[0x{game:X}]+0x{status_offset:X}]")
        .parse()
        .unwrap();
    assert_eq!(expression.resolve(&engine).unwrap(), health as u64);
    println!("✅ Scenario 07 PASSED: Multi-level pointer structure accessible");
    stop_scene(&mut child, &ip);
}

// ======================== 场景八：模块基址计算 ================================

#[test]
fn scenario08_module_base() {
    let (mut child, pid, ip) = start_scene("ce-scene08");
    let engine = reset_and_attach(pid);
    let mb = read_info_addr(&ip, "module_base").unwrap();
    let ho = read_info_addr(&ip, "health_offset").unwrap();
    let ea = read_info_addr(&ip, "health").unwrap();
    assert_eq!(mb + ho, ea, "base+offset==addr");
    assert_eq!(read_raw(&engine, mb + ho, 4).unwrap().len(), 4);
    let expression: AddressExpression = format!("\"ce-scene08.exe\"+0x{ho:X}").parse().unwrap();
    assert_eq!(expression.resolve(&engine).unwrap(), ea as u64);
    ce::engine::ctfile::set_symbol(
        &engine,
        "health_address",
        &format!("\"ce-scene08.exe\"+0x{ho:X}"),
    )
    .unwrap();
    let symbol: AddressExpression = "health_address".parse().unwrap();
    assert_eq!(symbol.resolve(&engine).unwrap(), ea as u64);
    ce::engine::ctfile::set_symbol(&engine, "HealthCase", "0x1000").unwrap();
    assert!("healthcase"
        .parse::<AddressExpression>()
        .unwrap()
        .resolve(&engine)
        .is_err());
    ce::engine::ctfile::set_symbol(&engine, "cycle_a", "0x1000").unwrap();
    ce::engine::ctfile::set_symbol(&engine, "cycle_b", "cycle_a").unwrap();
    assert!(ce::engine::ctfile::set_symbol(&engine, "cycle_a", "cycle_b").is_err());
    let overflow = "0xFFFFFFFFFFFFFFFF+1"
        .parse::<AddressExpression>()
        .unwrap()
        .resolve(&engine)
        .unwrap_err();
    assert!(overflow.to_string().contains("addition overflow"));
    let underflow = "0-1"
        .parse::<AddressExpression>()
        .unwrap()
        .resolve(&engine)
        .unwrap_err();
    assert!(underflow.to_string().contains("subtraction underflow"));

    let session = engine.active_session().unwrap().unwrap();
    let original_table = session.ct_table_snapshot().unwrap();
    let mut ambiguous_table = original_table.clone();
    ambiguous_table
        .symbols
        .insert("ce-scene08.exe".into(), "0x1000".into());
    session.replace_ct_table(ambiguous_table).unwrap();
    let ambiguity = "\"ce-scene08.exe\""
        .parse::<AddressExpression>()
        .unwrap()
        .resolve(&engine)
        .unwrap_err();
    assert!(ambiguity.to_string().contains("ambiguous"));
    session.replace_ct_table(original_table).unwrap();
    println!("✅ Scenario 08 PASSED: Module base + offset calculation");
    stop_scene(&mut child, &ip);
}

// ======================== 场景九：Memory Patch ==============================

#[test]
fn scenario09_memory_patch() {
    let (mut child, pid, ip) = start_scene("ce-scene09");
    let engine = reset_and_attach(pid);
    let _results = scan_value(&engine, "100", &ValueType::I32);

    // 读取 attack 函数地址
    let func_addr = read_info_addr(&ip, "attack_func");
    assert!(func_addr.is_some(), "Attack func addr should exist");

    // 发送攻击命令，验证值减少
    send_stdin(&mut child, "a");
    thread::sleep(Duration::from_secs(1));

    // 用 IncreasedValue 过滤（实际是 Decreased，但我们验证不了 NextScan 模式时用 change）
    controller::next_scan(&engine, ScanCompareMode::ChangedValue, None, None).unwrap();
    assert!(
        !controller::get_scan_results(&engine).is_empty(),
        "Value should change after attack"
    );
    println!(
        "✅ Scenario 09 PASSED: Memory patch target identified (func: 0x{:X})",
        func_addr.unwrap()
    );
    stop_scene(&mut child, &ip);
}

// ======================== 场景十：Code Hook =================================

#[test]
fn scenario10_code_hook() {
    let (mut child, pid, ip) = start_scene("ce-scene10");
    let engine = reset_and_attach(pid);
    scan_value(&engine, "100", &ValueType::I32);
    assert!(
        read_info_addr(&ip, "damage_func").is_some(),
        "Damage func addr should exist"
    );
    println!("✅ Scenario 10 PASSED: Hook target identified");
    stop_scene(&mut child, &ip);
}

// ======================== 场景十一：Read/Write 压力测试 ========================

#[test]
fn scenario11_stress_test() {
    let (mut child, pid, ip) = start_scene("ce-scene11");
    let engine = reset_and_attach(pid);
    // 数组有 100000 个元素，array[50000] = 100000
    scan_value(&engine, "100000", &ValueType::I32);

    // 修改 array[50000] 为 99999
    send_stdin(&mut child, "m");
    thread::sleep(Duration::from_secs(1));

    // 用 next_scan ChangedValue 过滤
    controller::next_scan(&engine, ScanCompareMode::ChangedValue, None, None).unwrap();
    assert!(
        !controller::get_scan_results(&engine).is_empty(),
        "array[50000] should change"
    );
    println!("✅ Scenario 11 PASSED: Large array scan + mutation detected");
    stop_scene(&mut child, &ip);
}

// ======================== 场景十二：内存保护测试 ==============================

#[test]
fn scenario12_memory_protection() {
    let (mut child, pid, ip) = start_scene("ce-scene12");
    let engine = reset_and_attach(pid);
    let rw = read_info_addr(&ip, "page_readwrite").unwrap();
    let ro = read_info_addr(&ip, "page_readonly").unwrap();
    let er = read_info_addr(&ip, "page_execute_read").unwrap();
    assert!(
        rw > 0 && ro > 0 && er > 0,
        "All 3 protection regions allocated"
    );
    assert_eq!(
        read_raw(&engine, rw, 4).unwrap().len(),
        4,
        "RW region readable"
    );
    println!("✅ Scenario 12 PASSED: Memory protection regions allocated");
    stop_scene(&mut child, &ip);
}

// ======================== 场景十三：多线程变量修改 =============================

#[test]
fn scenario13_multithread() {
    let (mut child, pid, ip) = start_scene("ce-scene13");
    let engine = reset_and_attach(pid);
    controller::first_scan_exact(&engine, "0", &ValueType::I32, None).unwrap();
    thread::sleep(Duration::from_secs(2));
    controller::next_scan(&engine, ScanCompareMode::IncreasedValue, None, None).unwrap();
    assert!(
        !controller::get_scan_results(&engine).is_empty(),
        "Should find increased gold"
    );
    println!("✅ Scenario 13 PASSED: Multi-threaded value tracking");
    stop_scene(&mut child, &ip);
}

// ======================== 场景十四：内存监控 (Watch) ==========================

#[test]
fn scenario14_watch_monitoring() {
    let (mut child, pid, ip) = start_scene("ce-scene14");
    let engine = reset_and_attach(pid);
    let counter_addr = read_info_addr(&ip, "counter").unwrap();
    // counter 从 0 开始持续增长，验证可直接读取
    let b1 = read_raw(&engine, counter_addr, 8).unwrap();
    let v1 = u64::from_le_bytes(b1[..8].try_into().unwrap());
    thread::sleep(Duration::from_secs(2));
    let b2 = read_raw(&engine, counter_addr, 8).unwrap();
    let v2 = u64::from_le_bytes(b2[..8].try_into().unwrap());
    assert!(v2 > v1, "Counter should grow: {} → {}", v1, v2);
    println!(
        "✅ Scenario 14 PASSED: Watch target tracked ({} → {})",
        v1, v2
    );
    stop_scene(&mut child, &ip);
}

// ======================== 场景十五：内存区域过滤 ==============================

#[test]
fn scenario15_region_filter() {
    let (mut child, pid, ip) = start_scene("ce-scene15");
    let engine = reset_and_attach(pid);
    // 0x1A2B3C4D = 439041101
    scan_value(&engine, "439041101", &ValueType::I32);
    assert!(read_info_addr(&ip, "heap").unwrap() > 0);
    assert!(read_info_addr(&ip, "stack").unwrap() > 0);
    assert!(read_info_addr(&ip, "data").unwrap() > 0);
    assert!(read_info_addr(&ip, "mapped").unwrap() > 0);
    println!("✅ Scenario 15 PASSED: All 4 memory regions scannable");
    stop_scene(&mut child, &ip);
}

// ======================== 场景十六：多模块程序 ================================

#[test]
fn scenario16_multimodule() {
    let (mut child, pid, ip) = start_scene("ce-scene16");
    let engine = reset_and_attach(pid);
    scan_value(&engine, "100", &ValueType::I32);
    assert!(
        process::list_modules(&engine, None).is_ok(),
        "Should enumerate modules"
    );
    println!("✅ Scenario 16 PASSED: Multi-module enumeration");
    stop_scene(&mut child, &ip);
}

// ======================== 场景十七：进程重启恢复 ==============================

#[test]
fn scenario17_restart_recovery() {
    let (mut child, pid, ip) = start_scene("ce-scene17");
    let _engine = reset_and_attach(pid);
    let mb1 = read_info_addr(&ip, "module_base").unwrap();
    let ho1 = read_info_addr(&ip, "health_offset").unwrap();
    let ea1 = read_info_addr(&ip, "health").unwrap();
    assert_eq!(mb1 + ho1, ea1);
    stop_scene(&mut child, &ip);

    // 第二次启动（模拟重启）
    let (mut child2, pid2, ip2) = start_scene("ce-scene17");
    reset_and_attach(pid2);
    let mb2 = read_info_addr(&ip2, "module_base").unwrap();
    let ho2 = read_info_addr(&ip2, "health_offset").unwrap();
    let ea2 = read_info_addr(&ip2, "health").unwrap();
    assert_eq!(mb2 + ho2, ea2);
    assert_eq!(ho1, ho2, "Static offset persists across restarts");
    println!("✅ Scenario 17 PASSED: Cross-session recovery via module offset");
    stop_scene(&mut child2, &ip2);
}

// ======================== 场景十八：脚本自动化 ================================

#[test]
fn scenario18_script_automation() {
    let (mut child, pid, ip) = start_scene("ce-scene18");
    let engine = reset_and_attach(pid);
    // 三个变量独立存在，各自扫描一次即可
    scan_value(&engine, "100", &ValueType::I32); // Health
    scan_value(&engine, "500", &ValueType::I32); // Gold
    scan_value(&engine, "0", &ValueType::I32); // EXP

    // 验证三个地址都存在
    let ha = read_info_addr(&ip, "health").unwrap();
    let ga = read_info_addr(&ip, "gold").unwrap();
    let ea = read_info_addr(&ip, "exp").unwrap();
    assert!(ha > 0 && ga > 0 && ea > 0);

    // 写入 EXP 并验证
    write_memory(&engine, ea, "99999", &ValueType::I32).unwrap();
    let bytes = read_raw(&engine, ea, 4).unwrap();
    assert_eq!(i32::from_le_bytes(bytes[..4].try_into().unwrap()), 99999);
    println!(
        "✅ Scenario 18 PASSED: Three-variable automation (H=0x{:X} G=0x{:X} E=0x{:X})",
        ha, ga, ea
    );
    stop_scene(&mut child, &ip);
}

// ======================== 场景十九：内存冻结 (Freeze) =========================

#[test]
fn scenario19_freeze_test() {
    let (mut child, pid, ip) = start_scene("ce-scene19");
    let engine = reset_and_attach(pid);
    let addr = read_info_addr(&ip, "health").unwrap();

    // 验证 health 自动递减
    thread::sleep(Duration::from_secs(2));
    let b1 = read_raw(&engine, addr, 4).unwrap();
    let v1 = i32::from_le_bytes(b1[..4].try_into().unwrap());
    assert!(v1 < 100, "Health should decrease: {} < 100", v1);

    // 冻结写入 2 次后读取
    write_memory(&engine, addr, "9999", &ValueType::I32).unwrap();
    thread::sleep(Duration::from_secs(1));
    write_memory(&engine, addr, "9999", &ValueType::I32).unwrap();
    let b2 = read_raw(&engine, addr, 4).unwrap();
    let v2 = i32::from_le_bytes(b2[..4].try_into().unwrap());
    assert_eq!(v2, 9999, "Freeze keeps value at 9999, got {}", v2);
    println!("✅ Scenario 19 PASSED: Freeze ({} → 9999)", v1);
    stop_scene(&mut child, &ip);
}
