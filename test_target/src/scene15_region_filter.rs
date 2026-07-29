//! 场景十五：内存搜索范围过滤
//! 变量分别位于 Heap、Stack、.data、Mapped Memory

#[path = "common.rs"]
mod common;

use std::{process, thread, time::Duration};
use windows::Win32::System::Memory::{VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE};

static mut DATA_VAR: i32 = 0x7A11;

fn main() {
    unsafe {
        let heap_val: *mut i32 = Box::leak(Box::new(0x1A2B3C4Di32));
        let heap_addr = heap_val as usize;

        let stack_val: i32 = 0x5EAF;
        let stack_addr = std::ptr::addr_of!(stack_val) as usize;

        DATA_VAR = 0x7A11;
        let data_addr = std::ptr::addr_of!(DATA_VAR) as usize;

        let mapped = VirtualAlloc(None, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        let mapped_val: *mut i32 = mapped as *mut i32;
        let mapped_addr = mapped as usize;
        if !mapped_val.is_null() {
            *mapped_val = 0x99AABBCCu32 as i32;
        }

        common::write_info_args(&[
            ("heap", heap_addr),
            ("stack", stack_addr),
            ("data", data_addr),
            ("mapped", mapped_addr),
        ]);

        println!("=== Scene 15: Memory Region Filter ===");
        println!("PID: {}", process::id());
        println!("Heap var:   0x{:X} = 0x{:X}", heap_addr, *heap_val);
        println!("Stack var:  0x{:X} = 0x{:X}", stack_addr, stack_val);
        let data_value = DATA_VAR;
        println!(".data var:  0x{:X} = 0x{:X}", data_addr, data_value);
        println!(
            "Mapped var: 0x{:X} = 0x{:X}",
            mapped_addr,
            if mapped_val.is_null() { 0 } else { *mapped_val }
        );
        println!("Commands: s show, q quit");
        println!("========================================");

        let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let r = running.clone();

        thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            while r.load(std::sync::atomic::Ordering::Relaxed) {
                line.clear();
                match stdin.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => match line.trim() {
                        "s" => println!(
                            "Heap:0x{:X} Stack:0x{:X} Data:0x{:X} Mapped:0x{:X}",
                            heap_addr, stack_addr, data_addr, mapped_addr
                        ),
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
            println!("[tick] All variables alive");
        }
    }
    println!("Scene 15 exited.");
}
