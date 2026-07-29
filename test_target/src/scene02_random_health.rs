//! 场景二：未知初始值扫描
//! Health 随机初始化，每次启动不同

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

fn main() {
    let rand_val: i32 = {
        use std::time::{SystemTime, UNIX_EPOCH};
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        (seed % 900 + 100) as i32
    };
    let health: *mut i32 = Box::leak(Box::new(rand_val));
    let addr = health as usize;
    let h_ptr = health as usize;

    common::write_info_args(&[("health", addr)]);

    println!("=== Scene 02: Unknown Initial Value ===");
    println!("PID: {}", process::id());
    println!("Health address: 0x{:X}", addr);
    unsafe {
        println!("Initial Health: {} (random, unknown to scanner)", *health);
    }
    println!("Commands: + increase, - decrease, same (keep value), q quit");
    println!("=========================================");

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
                        "+" => {
                            *health += 10;
                            println!("Health: {} (increased)", *health);
                        }
                        "-" => {
                            *health = (*health - 10).max(0);
                            println!("Health: {} (decreased)", *health);
                        }
                        "same" => {
                            println!("Health: {} (unchanged)", *health);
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
    });

    while running.load(std::sync::atomic::Ordering::Relaxed) {
        thread::sleep(Duration::from_secs(1));
        unsafe {
            println!("[tick] Health={}", *health);
        }
    }
    println!("Scene 02 exited.");
}
