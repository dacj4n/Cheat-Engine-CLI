//! 场景一：固定整数生命值扫描
//! Health=100，按 +/- 修改，地址稳定（堆分配 leak）

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

fn main() {
    let health: *mut i32 = Box::leak(Box::new(100i32));
    let addr = health as usize;
    let h_ptr = health as usize;

    common::write_info_args(&[("health", addr)]);

    println!("=== Scene 01: Fixed Integer Health ===");
    println!("PID: {}", process::id());
    println!("Health address: 0x{:X}", addr);
    println!("Commands: + increase by 10, - decrease by 10, q quit");
    println!("======================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    let input_thread = {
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
                            "+" => {
                                *health += 10;
                                println!("Health: {}", *health);
                            }
                            "-" => {
                                *health = (*health - 10).max(0);
                                println!("Health: {}", *health);
                            }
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
        })
    };

    while running.load(std::sync::atomic::Ordering::Relaxed) {
        thread::sleep(Duration::from_secs(1));
        unsafe {
            println!("[tick] Health={}", *health);
        }
    }
    let _ = input_thread.join();
    println!("Scene 01 exited.");
}
