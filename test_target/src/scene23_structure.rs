use std::io::{self, BufRead};

#[path = "common.rs"]
mod common;

#[repr(C)]
struct Actor {
    team: u32,
    health: i32,
    speed: f32,
    flags: u32,
    name: [u8; 16],
}

static mut PLAYER: Actor = Actor {
    team: 1,
    health: 100,
    speed: 1.5,
    flags: 0x10,
    name: *b"player\0\0\0\0\0\0\0\0\0\0",
};
static mut ENEMY_ONE: Actor = Actor {
    team: 2,
    health: 100,
    speed: 1.5,
    flags: 0x20,
    name: *b"enemy-one\0\0\0\0\0\0\0",
};
static mut ENEMY_TWO: Actor = Actor {
    team: 2,
    health: 100,
    speed: 1.5,
    flags: 0x20,
    name: *b"enemy-two\0\0\0\0\0\0\0",
};

fn main() {
    let player = std::ptr::addr_of_mut!(PLAYER);
    let enemy_one = std::ptr::addr_of_mut!(ENEMY_ONE);
    let enemy_two = std::ptr::addr_of_mut!(ENEMY_TWO);
    common::write_info_args(&[
        ("player", player as usize),
        ("enemy1", enemy_one as usize),
        ("enemy2", enemy_two as usize),
        ("team_offset", std::mem::offset_of!(Actor, team)),
        ("health_offset", std::mem::offset_of!(Actor, health)),
        ("speed_offset", std::mem::offset_of!(Actor, speed)),
        ("flags_offset", std::mem::offset_of!(Actor, flags)),
        ("name_offset", std::mem::offset_of!(Actor, name)),
        ("actor_size", std::mem::size_of::<Actor>()),
    ]);
    println!("pid={}", std::process::id());
    println!("player=0x{:X}", player as usize);
    println!("enemy1=0x{:X}", enemy_one as usize);
    println!("enemy2=0x{:X}", enemy_two as usize);
    println!("ready");

    for line in io::stdin().lock().lines() {
        match line.as_deref().unwrap_or_default().trim() {
            "p" => unsafe {
                (*player).health -= 7;
                println!("player_health={}", (*player).health);
            },
            "e" => unsafe {
                (*enemy_one).health -= 3;
                (*enemy_two).health -= 5;
                println!("enemy_health={},{}", (*enemy_one).health, (*enemy_two).health);
            },
            "q" => break,
            _ => println!("unknown"),
        }
    }
}
