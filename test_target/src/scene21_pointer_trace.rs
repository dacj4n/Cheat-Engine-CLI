//! Scene 21: Tutorial Step 6 equivalent (trace an access, find a pointer, survive relocation).

#[path = "common.rs"]
mod common;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::{process, thread, time::Duration};

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static NEXT_VALUE: AtomicUsize = AtomicUsize::new(200);

#[no_mangle]
#[inline(never)]
pub extern "C" fn change_current_value() {
    let address = CURRENT.load(Ordering::SeqCst);
    let next = NEXT_VALUE.fetch_add(1, Ordering::SeqCst) as i32;
    unsafe {
        // SAFETY: CURRENT always points to a leaked i32 for the process lifetime.
        *(address as *mut i32) = next;
    }
}

fn relocate() -> usize {
    let address = Box::leak(Box::new(123i32)) as *mut i32 as usize;
    CURRENT.store(address, Ordering::SeqCst);
    address
}

fn main() {
    let initial = Box::leak(Box::new(100i32)) as *mut i32 as usize;
    CURRENT.store(initial, Ordering::SeqCst);
    let pointer_slot = std::ptr::addr_of!(CURRENT) as usize;
    common::write_info_args(&[
        ("pointer_slot", pointer_slot),
        ("initial_value", initial),
        ("change_func", change_current_value as *const () as usize),
    ]);

    println!("=== Scene 21: Pointer Trace and Relocation ===");
    println!("PID: {}", process::id());
    println!("Pointer slot: 0x{pointer_slot:X}");
    println!("Commands: c change value, r relocate value, s show, q quit");

    let running = std::sync::Arc::new(AtomicBool::new(true));
    let worker_running = running.clone();
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut line = String::new();
        while worker_running.load(Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => match line.trim() {
                    "c" => {
                        change_current_value();
                        let address = CURRENT.load(Ordering::SeqCst);
                        println!("Changed 0x{address:X} to {}", unsafe {
                            *(address as *const i32)
                        });
                    }
                    "r" => {
                        let address = relocate();
                        println!("Relocated to 0x{address:X}");
                    }
                    "s" => {
                        let address = CURRENT.load(Ordering::SeqCst);
                        println!("Current 0x{address:X} = {}", unsafe {
                            *(address as *const i32)
                        });
                    }
                    "q" => {
                        worker_running.store(false, Ordering::Relaxed);
                        break;
                    }
                    _ => {}
                },
                Err(_) => break,
            }
        }
    });

    while running.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(250));
    }
}
