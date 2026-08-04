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

#[cfg(target_arch = "x86")]
std::arch::global_asm!(
    ".globl _change_health",
    "_change_health:",
    "mov ecx, dword ptr [esp + 4]",
    ".globl _health_writer",
    "_health_writer:",
    "sub dword ptr [ecx], 1",
    "nop",
    "nop",
    "ret",
);

unsafe extern "C" {
    fn change_health(value: *mut AtomicI32);

    #[cfg(target_arch = "x86")]
    fn health_writer();
}

#[cfg(target_arch = "x86_64")]
fn writer_address() -> usize {
    change_health as *const () as usize
}

#[cfg(target_arch = "x86")]
fn writer_address() -> usize {
    health_writer as *const () as usize
}

fn main() {
    common::write_info_args(&[
        ("health", std::ptr::addr_of!(HEALTH) as usize),
        ("writer", writer_address()),
    ]);
    println!("pid={}", std::process::id());
    println!("health=0x{:X}", std::ptr::addr_of!(HEALTH) as usize);
    println!("writer=0x{:X}", writer_address());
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
