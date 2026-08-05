//! Headless adaptation of upstream Cheat Engine Tutorial Steps 2-9.
//!
//! The original GUI buttons are represented by one-letter stdin commands so
//! the public CLI can exercise the same real-process state transitions.

#[path = "common.rs"]
mod common;

use std::io::{self, BufRead};
use std::mem::offset_of;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

static LEVEL7_CURRENT: AtomicUsize = AtomicUsize::new(0);
static LEVEL8_HEALTH: AtomicI32 = AtomicI32::new(100);
static LEVEL9_ROOT: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct SharedActor {
    team: u32,
    health: i32,
    speed: f32,
    flags: u32,
    name: [u8; 16],
}

static mut SHARED_PLAYER: SharedActor = SharedActor {
    team: 1,
    health: 100,
    speed: 1.5,
    flags: 0x10,
    name: *b"player\0\0\0\0\0\0\0\0\0\0",
};
static mut SHARED_ENEMY_ONE: SharedActor = SharedActor {
    team: 2,
    health: 100,
    speed: 1.5,
    flags: 0x20,
    name: *b"enemy-one\0\0\0\0\0\0\0",
};
static mut SHARED_ENEMY_TWO: SharedActor = SharedActor {
    team: 2,
    health: 100,
    speed: 1.5,
    flags: 0x20,
    name: *b"enemy-two\0\0\0\0\0\0\0",
};

#[cfg(target_arch = "x86_64")]
std::arch::global_asm!(
    ".globl tutorial6_write",
    "tutorial6_write:",
    "mov dword ptr [rcx], edx",
    "ret",
    ".globl tutorial7_write",
    "tutorial7_write:",
    "mov dword ptr [rcx], edx",
    "ret",
    ".globl tutorial8_change",
    "tutorial8_change:",
    "sub dword ptr [rcx], 1",
    "nop",
    "nop",
    "ret",
);

#[cfg(target_arch = "x86")]
std::arch::global_asm!(
    ".globl _tutorial6_write",
    "_tutorial6_write:",
    "mov eax, dword ptr [esp + 4]",
    "mov edx, dword ptr [esp + 8]",
    ".globl _tutorial6_writer",
    "_tutorial6_writer:",
    "mov dword ptr [eax], edx",
    "ret",
    ".globl _tutorial7_write",
    "_tutorial7_write:",
    "mov eax, dword ptr [esp + 4]",
    "mov edx, dword ptr [esp + 8]",
    "mov dword ptr [eax], edx",
    "ret",
    ".globl _tutorial8_change",
    "_tutorial8_change:",
    "mov ecx, dword ptr [esp + 4]",
    ".globl _tutorial8_writer",
    "_tutorial8_writer:",
    "sub dword ptr [ecx], 1",
    "nop",
    "nop",
    "ret",
);

#[cfg(target_arch = "x86_64")]
std::arch::global_asm!(
    ".globl tutorial_shared_damage",
    "tutorial_shared_damage:",
    "sub dword ptr [rcx+4], 1",
    "nop",
    "nop",
    "ret",
);

#[cfg(target_arch = "x86")]
std::arch::global_asm!(
    ".globl _tutorial_shared_damage",
    "_tutorial_shared_damage:",
    "mov ecx, dword ptr [esp + 4]",
    "sub dword ptr [ecx+4], 1",
    "nop",
    "nop",
    "ret",
);

unsafe extern "C" {
    fn tutorial6_write(address: *mut i32, value: i32);
    fn tutorial7_write(address: *mut i32, value: i32);
    fn tutorial8_change(address: *mut AtomicI32);
    fn tutorial_shared_damage(actor: *mut SharedActor);

    #[cfg(target_arch = "x86")]
    fn tutorial6_writer();
    #[cfg(target_arch = "x86")]
    fn tutorial8_writer();
}

#[cfg(target_arch = "x86_64")]
fn level6_writer() -> usize {
    tutorial6_write as *const () as usize
}

#[cfg(target_arch = "x86")]
fn level6_writer() -> usize {
    tutorial6_writer as *const () as usize
}

#[cfg(target_arch = "x86_64")]
fn level8_writer() -> usize {
    tutorial8_change as *const () as usize
}

fn shared_writer() -> usize {
    tutorial_shared_damage as *const () as usize
}

#[cfg(target_arch = "x86")]
fn level8_writer() -> usize {
    tutorial8_writer as *const () as usize
}

#[repr(C)]
struct Level9One {
    noise: [i32; 3],
    next: *mut Level9Two,
    tail: [i32; 3],
}

#[repr(C)]
struct Level9Two {
    noise: [i32; 5],
    next: *mut Level9Three,
    tail: i32,
}

#[repr(C)]
struct Level9Three {
    next: *mut Level9Four,
    noise: [i32; 6],
}

#[repr(C)]
struct Level9Four {
    noise: [i32; 6],
    health: i32,
}

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    let level = args
        .get(2)
        .and_then(|value| value.parse::<u8>().ok())
        .unwrap_or(0);
    if level == 9 && args.get(3).is_some_and(|value| value == "shared") {
        run_step9_shared_code();
        return;
    }
    match level {
        2 => run_step2_unknown_integer(),
        3 => run_step3_float(),
        4 => run_step4_double(),
        5 => run_level6(),
        6 => run_level6(),
        7 => run_level7(),
        8 => run_level8(),
        9 => run_level9(),
        _ => {
            eprintln!(
                "usage: ce-tutorial-cli INFO_FILE 2|3|4|5|6|7|8|9 [shared-for-step9]"
            );
            std::process::exit(2);
        }
    }
}

fn commands(mut callback: impl FnMut(&str) -> bool) {
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if !callback(line.trim()) {
            break;
        }
    }
}

fn run_step2_unknown_integer() {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| (duration.as_nanos() % 900 + 100) as i32)
        .unwrap_or(417);
    let health = Box::leak(Box::new(seed));
    common::write_info_args(&[("health", health as *mut i32 as usize)]);
    println!("Tutorial Step 2 / unknown initial value ready");
    commands(|command| match command {
        "+" => {
            *health += 10;
            println!("value={} increased", *health);
            true
        }
        "-" => {
            *health = (*health - 10).max(0);
            println!("value={} decreased", *health);
            true
        }
        "same" => {
            println!("value={} unchanged", *health);
            true
        }
        "q" => false,
        _ => true,
    });
}

fn run_step3_float() {
    let speed = Box::leak(Box::new(5.5_f32));
    common::write_info_args(&[("speed", speed as *mut f32 as usize)]);
    println!("Tutorial Step 3 / float value ready");
    commands(|command| match command {
        "+" => {
            *speed += 0.5;
            println!("value={:.1} increased", *speed);
            true
        }
        "-" => {
            *speed = (*speed - 0.5).max(0.0);
            println!("value={:.1} decreased", *speed);
            true
        }
        "q" => false,
        _ => true,
    });
}

fn run_step4_double() {
    let money = Box::leak(Box::new(1000.25_f64));
    common::write_info_args(&[("money", money as *mut f64 as usize)]);
    println!("Tutorial Step 4 / double value ready");
    commands(|command| match command {
        "+" => {
            *money += 50.5;
            println!("value={:.2} increased", *money);
            true
        }
        "-" => {
            *money = (*money - 50.5).max(0.0);
            println!("value={:.2} decreased", *money);
            true
        }
        "q" => false,
        _ => true,
    });
}

fn run_level6() {
    let health = Box::leak(Box::new(100i32));
    common::write_info_args(&[
        ("health", health as *mut i32 as usize),
        ("writer", level6_writer()),
    ]);
    let mut next = 200;
    println!("Tutorial Unit6 / Step 5 ready");
    commands(|command| match command {
        "c" => {
            let previous = *health;
            unsafe { tutorial6_write(health, next) };
            next += 1;
            println!("value={} unchanged={}", *health, *health == previous);
            true
        }
        "q" => false,
        _ => true,
    });
}

fn relocate_level7(value: i32) -> usize {
    let address = Box::leak(Box::new(value)) as *mut i32 as usize;
    LEVEL7_CURRENT.store(address, Ordering::SeqCst);
    address
}

fn run_level7() {
    let initial = relocate_level7(100);
    common::write_info_args(&[
        ("root", std::ptr::addr_of!(LEVEL7_CURRENT) as usize),
        ("health", initial),
    ]);
    let mut next = 300;
    println!("Tutorial Unit7 / Step 6 ready");
    commands(|command| match command {
        "c" => {
            let address = LEVEL7_CURRENT.load(Ordering::SeqCst);
            unsafe { tutorial7_write(address as *mut i32, next) };
            next += 1;
            println!("value={}", unsafe { *(address as *const i32) });
            true
        }
        "r" => {
            let address = relocate_level7(400);
            println!("relocated=0x{address:X}");
            thread::sleep(Duration::from_secs(3));
            println!("passed={}", unsafe { *(address as *const i32) == 5000 });
            true
        }
        "q" => false,
        _ => true,
    });
}

fn run_level8() {
    common::write_info_args(&[
        ("health", std::ptr::addr_of!(LEVEL8_HEALTH) as usize),
        ("writer", level8_writer()),
    ]);
    println!("Tutorial Unit8 / Step 7 ready");
    commands(|command| match command {
        "c" => {
            let previous = LEVEL8_HEALTH.load(Ordering::SeqCst);
            unsafe { tutorial8_change(std::ptr::addr_of!(LEVEL8_HEALTH).cast_mut()) };
            let current = LEVEL8_HEALTH.load(Ordering::SeqCst);
            println!("value={current} increased_by_two={}", current == previous + 2);
            true
        }
        "q" => false,
        _ => true,
    });
}

fn relocate_level9(seed: i32) -> usize {
    let level4 = Box::leak(Box::new(Level9Four {
        noise: [seed; 6],
        health: seed + 100,
    }));
    let level3 = Box::leak(Box::new(Level9Three {
        next: level4,
        noise: [seed + 1; 6],
    }));
    let level2 = Box::leak(Box::new(Level9Two {
        noise: [seed + 2; 5],
        next: level3,
        tail: seed + 3,
    }));
    let level1 = Box::leak(Box::new(Level9One {
        noise: [seed + 4; 3],
        next: level2,
        tail: [seed + 5; 3],
    }));
    LEVEL9_ROOT.store(level1 as *mut Level9One as usize, Ordering::SeqCst);
    level4 as *mut Level9Four as usize + offset_of!(Level9Four, health)
}

fn run_level9() {
    let health = relocate_level9(1000);
    common::write_info_args(&[
        ("root", std::ptr::addr_of!(LEVEL9_ROOT) as usize),
        ("offset1", offset_of!(Level9One, next)),
        ("offset2", offset_of!(Level9Two, next)),
        ("offset3", offset_of!(Level9Three, next)),
        ("health_offset", offset_of!(Level9Four, health)),
        ("health", health),
    ]);
    let mut seed = 2000;
    println!("Tutorial Unit9 / Step 8 ready");
    commands(|command| match command {
        "c" => {
            let address = current_level9_health();
            unsafe { *(address as *mut i32) = seed + 100 };
            seed += 1;
            println!("value={}", unsafe { *(address as *const i32) });
            true
        }
        "r" => {
            let address = relocate_level9(seed);
            seed += 1;
            println!("relocated=0x{address:X}");
            thread::sleep(Duration::from_secs(3));
            println!("passed={}", unsafe { *(address as *const i32) == 5000 });
            true
        }
        "q" => false,
        _ => true,
    });
}

fn current_level9_health() -> usize {
    unsafe {
        let level1 = LEVEL9_ROOT.load(Ordering::SeqCst) as *const Level9One;
        let level2 = (*level1).next;
        let level3 = (*level2).next;
        let level4 = (*level3).next;
        std::ptr::addr_of!((*level4).health) as usize
    }
}

fn run_step9_shared_code() {
    let player = std::ptr::addr_of_mut!(SHARED_PLAYER);
    let enemy_one = std::ptr::addr_of_mut!(SHARED_ENEMY_ONE);
    let enemy_two = std::ptr::addr_of_mut!(SHARED_ENEMY_TWO);
    common::write_info_args(&[
        ("player", player as usize),
        ("enemy1", enemy_one as usize),
        ("enemy2", enemy_two as usize),
        ("team_offset", std::mem::offset_of!(SharedActor, team)),
        ("health_offset", std::mem::offset_of!(SharedActor, health)),
        ("speed_offset", std::mem::offset_of!(SharedActor, speed)),
        ("flags_offset", std::mem::offset_of!(SharedActor, flags)),
        ("name_offset", std::mem::offset_of!(SharedActor, name)),
        ("actor_size", std::mem::size_of::<SharedActor>()),
        ("writer", shared_writer()),
    ]);
    println!("Tutorial Step 9 / Shared Code ready");
    commands(|command| match command {
        "p" => unsafe {
            tutorial_shared_damage(player);
            println!("player_health={}", (*player).health);
            true
        },
        "e" => unsafe {
            tutorial_shared_damage(enemy_one);
            tutorial_shared_damage(enemy_two);
            println!(
                "enemy_health={},{}",
                (*enemy_one).health,
                (*enemy_two).health
            );
            true
        },
        "q" => false,
        _ => true,
    });
}
