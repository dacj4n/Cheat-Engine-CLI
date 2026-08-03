//! 场景二十：代码访问追踪 (Find out what accesses this address)
//! 每次攻击读取生命值并写回结果

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{process, thread, time::Duration};

static ATTACK_COUNT: AtomicU32 = AtomicU32::new(0);

#[no_mangle]
#[inline(never)]
pub extern "C" fn process_attack(health: &mut i32, damage: i32) {
    ATTACK_COUNT.fetch_add(1, Ordering::SeqCst);
    let current = *health;
    let new_val = current - damage;
    *health = new_val.max(0);
}

#[no_mangle]
pub extern "C" fn get_attack_func_addr() -> usize {
    process_attack as *const () as usize
}

fn main() {
    let health: *mut i32 = Box::leak(Box::new(100i32));
    let addr = health as usize;
    let h_ptr = health as usize;
    let func_addr = get_attack_func_addr();

    common::write_info_args(&[("health", addr), ("attack_func", func_addr)]);

    println!("=== Scene 20: Code Access Trace ===");
    println!("PID: {}", process::id());
    println!("Health address: 0x{:X}", addr);
    println!("process_attack() address: 0x{:X}", func_addr);
    println!("Each attack: reads health, subtracts damage, writes back");
    println!("Use hardware breakpoint or INT3 to trap access");
    println!("Commands: a attack (5 dmg), s show, q quit");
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
                        "a" => {
                            process_attack(&mut *health, 5);
                            println!(
                                "Attack! Health={}, total_attacks={}",
                                *health,
                                ATTACK_COUNT.load(Ordering::SeqCst)
                            );
                        }
                        "s" => println!(
                            "Health={}, AttackCount={}",
                            *health,
                            ATTACK_COUNT.load(Ordering::SeqCst)
                        ),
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
            println!(
                "[tick] Health={}, AttackCalls={}",
                *health,
                ATTACK_COUNT.load(Ordering::SeqCst)
            );
        }
    }
    println!("Scene 20 exited.");
}
