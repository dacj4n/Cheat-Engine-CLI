//! 场景五：字符串扫描
//! Name="PlayerOne" 保存在堆中，支持修改名称

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

fn main() {
    let name: *mut String = Box::leak(Box::new(String::from("PlayerOne")));
    let name_ptr_addr = unsafe { (*name).as_ptr() } as usize;
    let name_ptr = name as usize;

    let wide_name: Vec<u16> = "PlayerOne".encode_utf16().collect();
    let wide: *mut Vec<u16> = Box::leak(Box::new(wide_name));
    let wide_ptr_addr = unsafe { (*wide).as_ptr() } as usize;
    let wide_ptr = wide as usize;

    common::write_info_args(&[("name_utf8", name_ptr_addr), ("name_utf16", wide_ptr_addr)]);

    println!("=== Scene 05: String Name Scan ===");
    println!("PID: {}", process::id());
    println!("UTF-8 Name addr: 0x{:X}", name_ptr_addr);
    println!("UTF-16 Name addr: 0x{:X}", wide_ptr_addr);
    unsafe {
        println!("Current Name: {}", *name);
    }
    println!("Commands: <new_name> set name, q quit");
    println!("====================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let name: *mut String = name_ptr as *mut String;
        let wide: *mut Vec<u16> = wide_ptr as *mut Vec<u16>;
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line.trim().to_string();
                    match trimmed.as_str() {
                        "q" => {
                            r.store(false, std::sync::atomic::Ordering::Relaxed);
                            break;
                        }
                        "" => {}
                        _ => unsafe {
                            let s = &mut *name;
                            let w = &mut *wide;
                            let bytes = trimmed.as_bytes();
                            let max_len = s.len().min(bytes.len());
                            let ptr = s.as_mut_ptr();
                            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, max_len);
                            for i in max_len..s.len() {
                                *ptr.add(i) = b' ';
                            }
                            let wide_chars: Vec<u16> = trimmed.encode_utf16().collect();
                            let wmax = w.len().min(wide_chars.len());
                            let wptr = w.as_mut_ptr();
                            std::ptr::copy_nonoverlapping(wide_chars.as_ptr(), wptr, wmax);
                            println!("Name updated to: {}", trimmed);
                        },
                    }
                }
                Err(_) => break,
            }
        }
    });

    while running.load(std::sync::atomic::Ordering::Relaxed) {
        thread::sleep(Duration::from_secs(1));
        unsafe {
            println!("[tick] Name={}", *name);
        }
    }
    println!("Scene 05 exited.");
}
