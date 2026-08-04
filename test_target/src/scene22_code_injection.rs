use std::io::{self, BufRead};
use std::sync::atomic::{AtomicI32, Ordering};

#[path = "common.rs"]
mod common;

static HEALTH: AtomicI32 = AtomicI32::new(100);

#[cfg(target_arch = "x86_64")]
std::arch::global_asm!(
    ".globl change_health",
    "change_health:",
    "sub dword ptr [rcx], 1",
    "nop",
    "nop",
    "ret",
);

unsafe extern "C" {
    fn change_health(value: *mut AtomicI32);
}

fn main() {
    common::write_info_args(&[
        ("health", std::ptr::addr_of!(HEALTH) as usize),
        ("writer", change_health as *const () as usize),
    ]);
    println!("pid={}", std::process::id());
    println!("health=0x{:X}", std::ptr::addr_of!(HEALTH) as usize);
    println!("writer=0x{:X}", change_health as *const () as usize);
    println!("ready");

    for line in io::stdin().lock().lines() {
        match line.as_deref().unwrap_or_default().trim() {
            "c" => {
                unsafe { change_health(std::ptr::addr_of!(HEALTH).cast_mut()) };
                println!("value={}", HEALTH.load(Ordering::SeqCst));
            }
            "q" => break,
            _ => println!("unknown"),
        }
    }
}
