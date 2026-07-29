//! 场景九：Memory Patch
//! 函数 `attack()` 执行 health -= 10

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

#[no_mangle]
pub fn attack(health: &mut i32) -> (i32, i32) {
    let before = *health;
    *health -= 10;
    if *health < 0 {
        *health = 0;
    }
    (before, *health)
}

#[no_mangle]
pub extern "C" fn get_attack_addr() -> usize {
    attack as *const () as usize
}

fn main() {
    let health: *mut i32 = Box::leak(Box::new(100i32));
    let addr = health as usize;
    let h_ptr = health as usize;
    let func_addr = get_attack_addr();

    common::write_info_args(&[("health", addr), ("attack_func", func_addr)]);

    println!("=== Scene 09: Memory Patch (NOP attack) ===");
    println!("PID: {}", process::id());
    println!("Health address: 0x{:X}", addr);
    println!("attack() address: 0x{:X}", func_addr);
    println!("Commands: a attack, s show health, q quit");
    println!("============================================");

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
                        "a" => {
                            let (before, after) = attack(&mut *health);
                            println!("Attack! Health: {} -> {}", before, after);
                        }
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
        thread::sleep(Duration::from_secs(2));
        unsafe {
            println!("[tick] Health={}, attack() at 0x{:X}", *health, func_addr);
        }
    }
    println!("Scene 09 exited.");
}
