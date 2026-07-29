//! 场景三：Float 浮点扫描
//! Speed=5.5f，按键增减 0.5

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

fn main() {
    let speed: *mut f32 = Box::leak(Box::new(5.5f32));
    let addr = speed as usize;
    let s_ptr = speed as usize;

    common::write_info_args(&[("speed", addr)]);

    println!("=== Scene 03: Float Speed Scan ===");
    println!("PID: {}", process::id());
    println!("Speed address: 0x{:X}", addr);
    unsafe {
        println!("Initial Speed: {:.1}", *speed);
    }
    println!("Commands: + increase 0.5, - decrease 0.5, q quit");
    println!("===================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let speed = s_ptr as *mut f32;
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => unsafe {
                    match line.trim() {
                        "+" => {
                            *speed += 0.5;
                            println!("Speed: {:.1} (increased)", *speed);
                        }
                        "-" => {
                            *speed = (*speed - 0.5).max(0.0);
                            println!("Speed: {:.1} (decreased)", *speed);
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
            println!("[tick] Speed={:.1}", *speed);
        }
    }
    println!("Scene 03 exited.");
}
