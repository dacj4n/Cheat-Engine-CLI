//! 新增功能灰度测试 — 所有测试直接运行，不过滤输出

mod support;

use ce::engine::memory::read_raw;
use ce::engine::process;
use ce::engine::scan::controller;
use ce::engine::scan::types::{ScanCompareMode, ValueType};
use ce::engine::Engine;
use std::process::Command;
use std::{thread, time::Duration};
use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};

// ──── helpers ────

fn tmp() -> String {
    unique_output_path("graybox", "txt")
        .to_string_lossy()
        .into_owned()
}
fn start(scene: &str) -> (ManagedChild, u32, String) {
    configure_test_state();
    let ip = tmp();
    let _ = std::fs::remove_file(&ip);
    let mut command = Command::new(test_target_exe(scene));
    command
        .arg(&ip)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null());
    let mut c =
        ManagedChild::spawn_with_cleanup(&mut command, [std::path::PathBuf::from(&ip)]).unwrap();
    let pid = c.id();
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(200));
        if let Ok(s) = std::fs::read_to_string(&ip) {
            if let Some(ps) = s.lines().next() {
                if let Ok(p) = ps.parse::<u32>() {
                    if p == pid {
                        return (c, pid, ip);
                    }
                }
            }
        }
    }
    let _ = c.kill();
    let _ = c.wait();
    let _ = std::fs::remove_file(&ip);
    panic!("{} did not start", scene);
}
fn stop(c: &mut ManagedChild, ip: &str) {
    let _ = c.kill();
    let _ = c.wait();
    let _ = std::fs::remove_file(ip);
}
fn att(pid: u32) -> Engine {
    let engine = Engine::new();
    process::attach_by_pid(&engine, pid).unwrap();
    let _ = controller::reset_session(&engine);
    engine
}
fn ri(engine: &Engine, addr: usize) -> i32 {
    i32::from_le_bytes(read_raw(engine, addr, 4).unwrap()[..4].try_into().unwrap())
}
fn si(c: &mut ManagedChild, cmd: &str) {
    use std::io::Write;
    if let Some(ref mut s) = c.stdin {
        let _ = writeln!(s, "{}", cmd);
        let _ = s.flush();
    }
}
fn pa(content: &str, key: &str) -> usize {
    content
        .lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, v)| usize::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        .unwrap()
}

// ──── Round 1: Value Between ──────────────────────────────────────

#[test]
fn gray01_value_between_health() {
    println!("=== gray01: ValueBetween i32 ===");
    println!("  → start scene01");
    let (mut c, pid, ip) = start("ce-scene01");
    println!("  → attach");
    let engine = att(pid);
    println!("  → first_scan exact=100");
    controller::first_scan_exact(&engine, "100", &ValueType::I32, None).unwrap();
    println!("  → send '-'");
    si(&mut c, "-");
    thread::sleep(Duration::from_secs(1));
    println!("  → next_scan between 80..100");
    controller::next_scan(
        &engine,
        ScanCompareMode::ValueBetween,
        Some("80..100"),
        Some(&ValueType::I32),
    )
    .unwrap();
    let r = controller::get_scan_results(&engine);
    assert!(!r.is_empty(), "no results");
    assert!(ri(&engine, r[0].address) >= 80 && ri(&engine, r[0].address) < 100);
    assert!(r[0].address == pa(&std::fs::read_to_string(&ip).unwrap(), "health"));
    println!("✅ gray01 PASS");
    stop(&mut c, &ip);
}

#[test]
fn gray02_value_between_float() {
    println!("=== gray02: ValueBetween f32 ===");
    let (mut c, pid, ip) = start("ce-scene03");
    let engine = att(pid);
    println!("  → first_scan 5.5");
    controller::first_scan_exact(&engine, "5.5", &ValueType::F32, None).unwrap();
    println!("  → send +");
    si(&mut c, "+");
    thread::sleep(Duration::from_secs(1));
    println!("  → next_scan between 5.5..6.5");
    controller::next_scan(
        &engine,
        ScanCompareMode::ValueBetween,
        Some("5.5..6.5"),
        Some(&ValueType::F32),
    )
    .unwrap();
    let r = controller::get_scan_results(&engine);
    assert!(!r.is_empty(), "no results");
    let addr = r[0].address;
    let b = read_raw(&engine, addr, 4).unwrap();
    let v = f32::from_le_bytes(b[..4].try_into().unwrap());
    assert!((5.5..6.5).contains(&v), "value {v} not in range");
    println!("✅ gray02 PASS");
    stop(&mut c, &ip);
}

#[test]
fn gray04_increased_by_float() {
    println!("=== gray04: IncreasedBy f64 50.5 ===");
    let (mut c, pid, ip) = start("ce-scene04");
    let engine = att(pid);
    println!("  → first_scan 1000.25");
    controller::first_scan_exact(&engine, "1000.25", &ValueType::F64, None).unwrap();
    println!("  → send +");
    si(&mut c, "+");
    thread::sleep(Duration::from_secs(1));
    println!("  → next_scan IncreasedBy 50.5");
    controller::next_scan(
        &engine,
        ScanCompareMode::IncreasedValueBy,
        Some("50.5"),
        Some(&ValueType::F64),
    )
    .unwrap();
    let r = controller::get_scan_results(&engine);
    assert!(!r.is_empty(), "no results");
    let addr = r[0].address;
    let b = read_raw(&engine, addr, 8).unwrap();
    let v = f64::from_le_bytes(b[..8].try_into().unwrap());
    assert!((v - 1050.75).abs() < 0.01, "expected 1050.75, got {v}");
    println!("✅ gray04 PASS");
    stop(&mut c, &ip);
}

// ──── Round 2: Increased/Decreased By ─────────────────────────────

#[test]
fn gray03_decreased_by_n() {
    println!("=== gray03: DecreasedBy 10 ===");
    println!("  → start");
    let (mut c, pid, ip) = start("ce-scene01");
    println!("  → attach");
    let engine = att(pid);
    println!("  → first_scan 100");
    controller::first_scan_exact(&engine, "100", &ValueType::I32, None).unwrap();
    println!("  → send -");
    si(&mut c, "-");
    thread::sleep(Duration::from_secs(1));
    println!("  → next_scan DecreasedBy 10");
    controller::next_scan(
        &engine,
        ScanCompareMode::DecreasedValueBy,
        Some("10"),
        Some(&ValueType::I32),
    )
    .unwrap();
    assert!(
        !controller::get_scan_results(&engine).is_empty()
            && ri(&engine, controller::get_scan_results(&engine)[0].address) == 90
    );
    println!("  → verify IncBy10 does NOT match");
    si(&mut c, "-");
    thread::sleep(Duration::from_secs(1));
    controller::next_scan(
        &engine,
        ScanCompareMode::IncreasedValueBy,
        Some("10"),
        Some(&ValueType::I32),
    )
    .unwrap();
    assert!(controller::get_scan_results(&engine).is_empty());
    println!("✅ gray03 PASS");
    stop(&mut c, &ip);
}

// ──── Round 3: Batch Read ─────────────────────────────────────────

#[test]
fn gray05_batch_read() {
    println!("=== gray05: BatchRead 100K array ===");
    let t0 = std::time::Instant::now();
    let (mut c, pid, ip) = start("ce-scene11");
    let engine = att(pid);
    println!("  → first_scan 100000");
    controller::first_scan_exact(&engine, "100000", &ValueType::I32, None).unwrap();
    println!("  → send m");
    si(&mut c, "m");
    thread::sleep(Duration::from_secs(1));
    println!("  → next_scan Changed");
    controller::next_scan(&engine, ScanCompareMode::ChangedValue, None, None).unwrap();
    assert!(
        controller::get_scan_results(&engine).len() == 1,
        "should find 1 changed"
    );
    println!("  done in {}ms", t0.elapsed().as_millis());
    println!("✅ gray05 PASS");
    stop(&mut c, &ip);
}

#[test]
fn gray06_multi_page() {
    println!("=== gray06: Multi-page batch read ===");
    let (mut c, pid, ip) = start("ce-scene01");
    let engine = att(pid);
    println!("  → first_scan 100");
    controller::first_scan_exact(&engine, "100", &ValueType::I32, None).unwrap();
    let n1 = controller::get_scan_results(&engine).len();
    println!("  → send -");
    si(&mut c, "-");
    thread::sleep(Duration::from_secs(1));
    println!("  → next_scan Decreased");
    controller::next_scan(&engine, ScanCompareMode::DecreasedValue, None, None).unwrap();
    let n2 = controller::get_scan_results(&engine).len();
    assert!(n2 > 0 && n2 < n1, "{} -> {} results", n1, n2);
    println!("✅ gray06 PASS");
    stop(&mut c, &ip);
}

// ──── Round 4: Module Filter ──────────────────────────────────────

#[test]
fn gray07_module_filter() {
    println!("=== gray07: Module filter ===");
    let (mut c, pid, ip) = start("ce-scene08");
    let engine = att(pid);
    let content = std::fs::read_to_string(&ip).unwrap();
    let mb = pa(&content, "module_base");
    let ho = pa(&content, "health_offset");
    println!("  → list modules");
    let modules = process::list_modules_raw(&engine).unwrap();
    let m = modules
        .iter()
        .find(|(n, _, _)| n.to_lowercase().contains("ce-scene08"))
        .unwrap();
    println!("  → scan in module 0x{:X}..0x{:X}", m.1, m.1 + m.2);
    controller::first_scan_exact(&engine, "100", &ValueType::I32, Some((m.1, m.1 + m.2))).unwrap();
    assert!(controller::get_scan_results(&engine)
        .iter()
        .any(|s| s.address == mb + ho));
    println!("✅ gray07 PASS");
    stop(&mut c, &ip);
}

#[test]
fn gray08_module_raw() {
    println!("=== gray08: Module region scan ===");
    let (mut c, pid, ip) = start("ce-scene01");
    let engine = att(pid);
    let modules = process::list_modules_raw(&engine).unwrap();
    let m = modules
        .iter()
        .find(|(n, _, _)| n.to_lowercase().contains("ce-scene01"))
        .unwrap();
    controller::first_scan_exact(&engine, "100", &ValueType::I32, Some((m.1, m.1 + m.2))).unwrap();
    assert!(!controller::get_scan_results(&engine).is_empty());
    println!("✅ gray08 PASS");
    stop(&mut c, &ip);
}
