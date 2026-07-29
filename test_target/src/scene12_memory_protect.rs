//! 场景十二：内存保护测试
//! VirtualAlloc 创建不同保护属性的内存区域

#[path = "common.rs"]
mod common;

use std::{process, thread, time::Duration};
use windows::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ,
    PAGE_READONLY, PAGE_READWRITE,
};

fn main() {
    unsafe {
        let ro = VirtualAlloc(None, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        let rw = VirtualAlloc(None, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        let er = VirtualAlloc(None, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ);

        let rw_val: *mut i32 = rw as *mut i32;
        if !rw_val.is_null() {
            *rw_val = 999;
        }

        let ro_addr = ro as usize;
        let rw_addr = rw as usize;
        let er_addr = er as usize;

        common::write_info_args(&[
            ("page_readonly", ro_addr),
            ("page_readwrite", rw_addr),
            ("page_execute_read", er_addr),
        ]);

        println!("=== Scene 12: Memory Protection Test ===");
        println!("PID: {}", process::id());
        println!("PAGE_READONLY:      0x{:X}", ro_addr);
        println!("PAGE_READWRITE:     0x{:X}", rw_addr);
        println!("PAGE_EXECUTE_READ:  0x{:X}", er_addr);
        if !rw_val.is_null() {
            println!("RW value: {}", *rw_val);
        }
        println!("Commands: s show, q quit");
        println!("=================================================");

        let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let r = running.clone();

        let rw_ptr = rw_val as usize;
        let ro_ptr = ro_addr;
        let er_ptr = er_addr;

        thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            while r.load(std::sync::atomic::Ordering::Relaxed) {
                line.clear();
                match stdin.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => match line.trim() {
                        "s" => {
                            println!("RO:0x{:X} RW:0x{:X} ER:0x{:X}", ro_ptr, rw_ptr, er_ptr);
                            if rw_ptr != 0 {
                                println!("  RW value = {}", *(rw_ptr as *const i32));
                            }
                        }
                        "q" => {
                            r.store(false, std::sync::atomic::Ordering::Relaxed);
                            break;
                        }
                        _ => {}
                    },
                    Err(_) => break,
                }
            }
        });

        let mut tick = 0;
        while running.load(std::sync::atomic::Ordering::Relaxed) {
            thread::sleep(Duration::from_secs(2));
            tick += 1;
            if !rw_val.is_null() {
                *rw_val += 1;
            }
            let val = if rw_val.is_null() { 0 } else { *rw_val };
            println!(
                "[tick {}] RO:0x{:X} RW:0x{:X}(val={}) ER:0x{:X}",
                tick, ro_addr, rw_addr, val, er_addr
            );
        }

        let _ = VirtualFree(ro, 0, MEM_RELEASE);
        let _ = VirtualFree(rw, 0, MEM_RELEASE);
        let _ = VirtualFree(er, 0, MEM_RELEASE);
    }
    println!("Scene 12 exited.");
}
