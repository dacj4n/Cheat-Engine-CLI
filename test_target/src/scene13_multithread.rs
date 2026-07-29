//! 场景十三：多线程变量修改
//! 多个线程同时修改金币

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::sync::atomic::{AtomicI32, Ordering};
use std::{process, thread, time::Duration};

fn main() {
    let gold: *const AtomicI32 = Box::leak(Box::new(AtomicI32::new(0)));
    let addr = gold as usize;
    let g_ptr = gold as usize;

    common::write_info_args(&[("gold", addr)]);

    println!("=== Scene 13: Multi-Threaded Gold ===");
    println!("PID: {}", process::id());
    println!("Gold address: 0x{:X}", addr);
    unsafe {
        println!("Initial Gold: {}", (*gold).load(Ordering::SeqCst));
    }

    for i in 0..3 {
        let g = g_ptr;
        thread::spawn(move || {
            let gold = g as *const AtomicI32;
            loop {
                thread::sleep(Duration::from_millis(100 + i * 50));
                unsafe {
                    (*gold).fetch_add(1, Ordering::SeqCst);
                }
            }
        });
    }

    {
        let g = g_ptr;
        thread::spawn(move || {
            let gold = g as *const AtomicI32;
            loop {
                thread::sleep(Duration::from_millis(500));
                unsafe {
                    let v = (*gold).load(Ordering::SeqCst);
                    if v > 0 {
                        (*gold).fetch_sub(1, Ordering::SeqCst);
                    }
                }
            }
        });
    }

    println!("Gold is being modified by 4 threads simultaneously");
    println!("Commands: s show, q quit");
    println!("==================================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let gold = g_ptr as *const AtomicI32;
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => unsafe {
                    match line.trim() {
                        "s" => println!("Gold: {}", (*gold).load(Ordering::SeqCst)),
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
            println!("[tick] Gold={}", (*gold).load(Ordering::SeqCst));
        }
    }
    println!("Scene 13 exited.");
}
