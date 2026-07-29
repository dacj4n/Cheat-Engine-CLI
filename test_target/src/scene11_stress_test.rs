//! 场景十一：Read/Write 压力测试
//! 创建 100,000 个连续 i32 数组（~400KB）

#[path = "common.rs"]
mod common;

use std::{process, thread, time::Duration};

const ARRAY_SIZE: usize = 100_000;

fn main() {
    let array: *mut [i32; ARRAY_SIZE] = Box::leak(Box::new([0i32; ARRAY_SIZE]));
    let addr = array as usize;
    let a_ptr = array as usize;
    unsafe {
        for i in 0..ARRAY_SIZE {
            (*array)[i] = (i * 2) as i32;
        }
    }

    common::write_info_args(&[("array_addr", addr), ("array_len", ARRAY_SIZE)]);

    println!("=== Scene 11: Read/Write Stress Test ===");
    println!("PID: {}", process::id());
    println!("Array: {} i32 elements", ARRAY_SIZE);
    println!("Array address: 0x{:X}", addr);
    unsafe {
        println!(
            "Known values: array[0]={}, array[1000]={}, array[99999]={}",
            (*array)[0],
            (*array)[1000],
            (*array)[ARRAY_SIZE - 1]
        );
    }
    println!("Commands: m modify array[50000], s show stats, q quit");
    println!("=======================================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let array = a_ptr as *mut [i32; ARRAY_SIZE];
        let stdin = std::io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => unsafe {
                    match line.trim() {
                        "m" => {
                            (*array)[50000] = 99999;
                            println!("Modified array[50000] = {}", (*array)[50000]);
                        }
                        "s" => println!(
                            "array[0]={}, array[50000]={}, array[99999]={}",
                            (*array)[0],
                            (*array)[50000],
                            (*array)[ARRAY_SIZE - 1]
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
        thread::sleep(Duration::from_secs(3));
        println!("[tick] Array at 0x{:X}, size={} elements", addr, ARRAY_SIZE);
    }
    println!("Scene 11 exited.");
}
