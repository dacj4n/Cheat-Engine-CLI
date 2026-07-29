//! 场景四：Double 双精度扫描
//! Money=1000.25（double），按键增减

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

fn main() {
    let money: *mut f64 = Box::leak(Box::new(1000.25f64));
    let addr = money as usize;
    let m_ptr = money as usize;

    common::write_info_args(&[("money", addr)]);

    println!("=== Scene 04: Double Money Scan ===");
    println!("PID: {}", process::id());
    println!("Money address: 0x{:X}", addr);
    unsafe {
        println!("Initial Money: {:.2}", *money);
    }
    println!("Commands: + increase 50.5, - decrease 50.5, q quit");
    println!("=====================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let money = m_ptr as *mut f64;
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => unsafe {
                    match line.trim() {
                        "+" => {
                            *money += 50.5;
                            println!("Money: {:.2} (increased)", *money);
                        }
                        "-" => {
                            *money = (*money - 50.5).max(0.0);
                            println!("Money: {:.2} (decreased)", *money);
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
            println!("[tick] Money={:.2}", *money);
        }
    }
    println!("Scene 04 exited.");
}
