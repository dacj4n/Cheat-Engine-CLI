//! 场景七：多级指针 (3级)
//! Game -> Player* -> Status* -> Health

#[path = "common.rs"]
mod common;

use std::io::{self};
use std::{process, thread, time::Duration};

#[repr(C)]
struct Status {
    health: i32,
}
#[repr(C)]
struct Player {
    name: String,
    status: *mut Status,
}
#[repr(C)]
struct Game {
    player: *mut Player,
}

fn main() {
    let status: *mut Status = Box::leak(Box::new(Status { health: 100 }));
    let player: *mut Player = Box::leak(Box::new(Player {
        name: String::from("Hero"),
        status,
    }));
    let game: *mut Game = Box::leak(Box::new(Game { player }));

    let game_addr = game as usize;
    let player_ptr_addr = unsafe { std::ptr::addr_of!((*game).player) } as usize;
    let player_addr = player as usize;
    let status_ptr_addr = unsafe { std::ptr::addr_of!((*player).status) } as usize;
    let status_addr = status as usize;
    let health_addr = unsafe { std::ptr::addr_of!((*status).health) } as usize;
    let s_ptr = status as usize;

    common::write_info_args(&[
        ("game", game_addr),
        ("player_ptr", player_ptr_addr),
        ("player", player_addr),
        ("status_ptr", status_ptr_addr),
        ("status", status_addr),
        ("health", health_addr),
    ]);

    println!("=== Scene 07: Multi-Level Pointer (3 levels) ===");
    println!("PID: {}", process::id());
    println!(
        "Pointer chain: Game(0x{:X}) -> Player(0x{:X}) -> Status(0x{:X}) -> Health(0x{:X})",
        game_addr, player_addr, status_addr, health_addr
    );
    println!(
        "Pointer addrs: player_ptr=0x{:X}, status_ptr=0x{:X}",
        player_ptr_addr, status_ptr_addr
    );
    unsafe {
        println!("Health current: {}", (*status).health);
    }
    println!("Commands: + increase 10, - decrease 10, q quit");
    println!("==================================================");

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();

    thread::spawn(move || {
        let status = s_ptr as *mut Status;
        let stdin = io::stdin();
        let mut line = String::new();
        while r.load(std::sync::atomic::Ordering::Relaxed) {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => unsafe {
                    match line.trim() {
                        "+" => {
                            (*status).health += 10;
                            println!("Health: {}", (*status).health);
                        }
                        "-" => {
                            (*status).health = ((*status).health - 10).max(0);
                            println!("Health: {}", (*status).health);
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
            println!("[tick] Health={}", (*status).health);
        }
    }
    println!("Scene 07 exited.");
}
