//! 场景十九：内存冻结 (Freeze)
//! 生命值每秒自动减一

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

fn main() {
    let health: *mut i32 = Box::leak(Box::new(100i32));
    let addr = health as usize;
    let h_ptr = health as usize;

    common::write_info_args(&[("health", addr)]);

    println!("=== Scene 19: Memory Freeze ===");
    println!("PID: {}", process::id());
    println!("Health address: 0x{:X}", addr);
    println!("Health starts at 100, decreases by 1 every second");
    println!("Use `ce freeze <addr> 100 -t i32` to freeze it");
    println!("Commands: s show, q quit");
    println!("=================================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let health = h_ptr as *mut i32;
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => unsafe {
                    match line.trim() {
                        "s" => println!("Health: {}", *health),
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
        thread::sleep(Duration::from_secs(1));
        unsafe {
            *health = (*health - 1).max(0);
            println!("[tick] Health={}", *health);
        }
    }
    println!("Scene 19 exited.");
}
