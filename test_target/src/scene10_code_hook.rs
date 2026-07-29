//! 场景十：代码注入 (Hook)
//! Damage() 函数，Hook 后记录调用次数

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{process, thread, time::Duration};

static DAMAGE_COUNT: AtomicU32 = AtomicU32::new(0);

#[no_mangle]
pub extern "C" fn damage(target: &mut i32, amount: i32) -> i32 {
    DAMAGE_COUNT.fetch_add(1, Ordering::SeqCst);
    *target = (*target - amount).max(0);
    *target
}

#[no_mangle]
pub extern "C" fn get_damage_addr() -> usize {
    damage as *const () as usize
}

fn main() {
    let health: *mut i32 = Box::leak(Box::new(100i32));
    let addr = health as usize;
    let h_ptr = health as usize;
    let func_addr = get_damage_addr();

    common::write_info_args(&[("health", addr), ("damage_func", func_addr)]);

    println!("=== Scene 10: Code Injection (Hook) ===");
    println!("PID: {}", process::id());
    println!("Health address: 0x{:X}", addr);
    println!("damage() address: 0x{:X}", func_addr);
    println!("Call count: {}", DAMAGE_COUNT.load(Ordering::SeqCst));
    println!("Commands: d deal 10 damage, s show status, q quit");
    println!("==================================================");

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
                        "d" => {
                            let before = *health;
                            damage(&mut *health, 10);
                            println!(
                                "Damage! {} -> {}, count={}",
                                before,
                                *health,
                                DAMAGE_COUNT.load(Ordering::SeqCst)
                            );
                        }
                        "s" => println!(
                            "Health={}, DamageCalls={}",
                            *health,
                            DAMAGE_COUNT.load(Ordering::SeqCst)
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
                "[tick] Health={}, DamageCount={}",
                *health,
                DAMAGE_COUNT.load(Ordering::SeqCst)
            );
        }
    }
    println!("Scene 10 exited.");
}
