//! 场景十八：脚本自动化
//! 生命值、金币、经验值三个变量

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

fn main() {
    let health: *mut i32 = Box::leak(Box::new(100i32));
    let gold: *mut i32 = Box::leak(Box::new(500i32));
    let exp: *mut i32 = Box::leak(Box::new(0i32));

    let h_addr = health as usize;
    let g_addr = gold as usize;
    let e_addr = exp as usize;
    let h_ptr = health as usize;
    let g_ptr = gold as usize;
    let e_ptr = exp as usize;

    common::write_info_args(&[("health", h_addr), ("gold", g_addr), ("exp", e_addr)]);

    println!("=== Scene 18: Script Automation ===");
    println!("PID: {}", process::id());
    unsafe {
        println!("Health: 0x{:X} = {}", h_addr, *health);
        println!("Gold:   0x{:X} = {}", g_addr, *gold);
        println!("EXP:    0x{:X} = {}", e_addr, *exp);
    }
    println!("Use script: Attach -> Scan -> Write -> Watch -> Detach");
    println!("Commands: s show, q quit");
    println!("=====================================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let health = h_ptr as *mut i32;
        let gold = g_ptr as *mut i32;
        let exp = e_ptr as *mut i32;
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => unsafe {
                    match line.trim() {
                        "s" => println!("H={} G={} E={}", *health, *gold, *exp),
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

    let mut tick = 0;
    while running.load(std::sync::atomic::Ordering::Relaxed) {
        thread::sleep(Duration::from_secs(1));
        tick += 1;
        unsafe {
            if tick % 2 == 0 {
                *health = (*health - 1).max(0);
            }
            if tick % 3 == 0 {
                *gold += 5;
            }
            if tick % 4 == 0 {
                *exp += 10;
            }
            println!("[tick] H={} G={} E={}", *health, *gold, *exp);
        }
    }
    println!("Scene 18 exited.");
}
