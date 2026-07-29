//! 场景十六：多模块程序
//! 主程序加载多个 DLL，每个 DLL 含同名变量

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};
use windows::core::PCSTR;
use windows::Win32::System::LibraryLoader::LoadLibraryA;

fn main() {
    let health: *mut i32 = Box::leak(Box::new(100i32));
    let addr = health as usize;
    let h_ptr = health as usize;

    let dll_a_name = b"ce_test_dll_a.dll\0";
    let dll_b_name = b"ce_test_dll_b.dll\0";
    let dll_a = unsafe { LoadLibraryA(PCSTR::from_raw(dll_a_name.as_ptr())) };
    let dll_b = unsafe { LoadLibraryA(PCSTR::from_raw(dll_b_name.as_ptr())) };

    common::write_info_args(&[
        ("main_health", addr),
        ("dll_a_loaded", if dll_a.is_ok() { 1 } else { 0 }),
        ("dll_b_loaded", if dll_b.is_ok() { 1 } else { 0 }),
    ]);

    println!("=== Scene 16: Multi-Module ===");
    println!("PID: {}", process::id());
    println!("Main Health: 0x{:X}", addr);
    println!("DLL A loaded: {}", dll_a.is_ok());
    println!("DLL B loaded: {}", dll_b.is_ok());
    if let Ok(hmod) = dll_a {
        println!("DLL A base: 0x{:X}", hmod.0 as usize);
    }
    if let Ok(hmod) = dll_b {
        println!("DLL B base: 0x{:X}", hmod.0 as usize);
    }

    println!("Commands: s show modules, q quit");
    println!("===================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();
    let dll_a_ok = dll_a.is_ok();
    let dll_b_ok = dll_b.is_ok();

    thread::spawn(move || {
        let health = h_ptr as *mut i32;
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => match line.trim() {
                    "s" => unsafe {
                        println!(
                            "Main Health={}, DLLs: A={}, B={}",
                            *health, dll_a_ok, dll_b_ok
                        );
                    },
                    "q" => {
                        r.store(false, std::sync::atomic::Ordering::Relaxed);
                        break;
                    }
                    _ => {}
                },
                Err(_) => break,
            }
        }
    });

    while running.load(std::sync::atomic::Ordering::Relaxed) {
        thread::sleep(Duration::from_secs(2));
        unsafe {
            println!(
                "[tick] Health={}, DLL A: {}, DLL B: {}",
                *health, dll_a_ok, dll_b_ok
            );
        }
    }
    println!("Scene 16 exited.");
}
