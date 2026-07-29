//! 场景六：Byte Array (AOB) 扫描
//! 程序中定义固定字节数组，支持 Pattern Scan 和 Wildcard 搜索

#[path = "common.rs"]
mod common;

use std::{process, thread, time::Duration};

#[no_mangle]
pub extern "C" fn scene06_signature() -> *const u8 {
    static SIGNATURE: [u8; 6] = [0x48, 0x8B, 0x01, 0xFF, 0x90, 0x12];
    SIGNATURE.as_ptr()
}

fn main() {
    let sig_ptr = scene06_signature();
    let sig_addr = sig_ptr as usize;

    let data_sig: *mut [u8; 6] = Box::leak(Box::new([0x48u8, 0x8B, 0x01, 0xFF, 0x90, 0x12]));
    let data_addr = data_sig as usize;

    common::write_info_args(&[("code_sig", sig_addr), ("data_sig", data_addr)]);
    println!("=== Scene 06: AOB (Array of Bytes) Scan ===");
    println!("PID: {}", process::id());
    println!(
        "Code signature addr: 0x{:X} (bytes: 48 8B 01 FF 90 12)",
        sig_addr
    );
    println!("Data signature addr: 0x{:X}", data_addr);
    println!("Test patterns:");
    println!("  Exact: 48 8B 01 FF 90 12");
    println!("  Wildcard: 48 8B ?? FF ?? 12");
    println!("Press Enter repeatedly to tick, q to quit");
    println!("===========================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => match line.trim() {
                    "q" => {
                        r.store(false, std::sync::atomic::Ordering::Relaxed);
                        break;
                    }
                    _ => {
                        println!("[tick] AOB target still running, addr=0x{:X}", sig_addr);
                    }
                },
                Err(_) => break,
            }
        }
    });

    while running.load(std::sync::atomic::Ordering::Relaxed) {
        thread::sleep(Duration::from_secs(2));
        println!("[tick] Signature is at 0x{:X}", sig_addr);
    }
    println!("Scene 06 exited.");
}
