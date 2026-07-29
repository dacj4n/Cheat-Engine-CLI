//! 场景十四：内存监控 (Watch)
//! 变量持续增长，Watch 地址实时输出变化日志

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

fn main() {
    let counter: *mut u64 = Box::leak(Box::new(0u64));
    let addr = counter as usize;
    let c_ptr = counter as usize;

    common::write_info_args(&[("counter", addr)]);

    println!("=== Scene 14: Memory Watch ===");
    println!("PID: {}", process::id());
    println!("Counter address: 0x{:X}", addr);
    println!("Counter grows by 1 every 500ms");
    println!("Commands: s show, q quit");
    println!("=============================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let counter = c_ptr as *mut u64;
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => unsafe {
                    match line.trim() {
                        "s" => println!("Counter: {}", *counter),
                        "q" => {
                            r.store(false, std::sync::atomic::Ordering::Relaxed);
                            break;
                        }
                        _ => {}
                    }
                },
                Err(_) => break,
            }
        }
    });

    while running.load(std::sync::atomic::Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(500));
        unsafe {
            *counter += 1;
            if *counter % 4 == 0 {
                println!("[tick] Counter={}", *counter);
            }
        }
    }
    println!("Scene 14 exited.");
}
