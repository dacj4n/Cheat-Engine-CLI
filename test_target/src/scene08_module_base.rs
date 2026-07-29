//! 场景八：模块基址计算
//! Static 变量位于 image 的 .data 段

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};
use windows::Win32::System::LibraryLoader::GetModuleHandleA;

static mut HEALTH: i32 = 100;

fn main() {
    let health_addr = std::ptr::addr_of!(HEALTH) as usize;

    let module_base = unsafe { GetModuleHandleA(None).unwrap_or_default().0 as usize };
    let health_offset = health_addr - module_base;

    common::write_info_args(&[
        ("health", health_addr),
        ("module_base", module_base),
        ("health_offset", health_offset),
    ]);

    println!("=== Scene 08: Module Base + Offset ===");
    println!("PID: {}", process::id());
    println!("Module base: 0x{:X}", module_base);
    println!(
        "Health addr: 0x{:X} (offset: +0x{:X})",
        health_addr, health_offset
    );
    let health = unsafe { HEALTH };
    println!("Health: {}", health);
    println!("Commands: + increase 10, - decrease 10, q quit");
    println!("===============================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => unsafe {
                    match line.trim() {
                        "+" => {
                            HEALTH += 10;
                            let health = HEALTH;
                            println!("Health: {}", health);
                        }
                        "-" => {
                            HEALTH = (HEALTH - 10).max(0);
                            let health = HEALTH;
                            println!("Health: {}", health);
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
        let health = unsafe { HEALTH };
        println!("[tick] Health={}", health);
    }
    println!("Scene 08 exited.");
}
