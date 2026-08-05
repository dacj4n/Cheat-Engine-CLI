//! Four-player headless gameplay target for the official Tutorial Step 9 shape.
//!
//! The upstream level has two players on each team, floating-point health,
//! shared hit code, and an autoplay loop. This target exposes those same
//! state transitions without pretending to be the upstream GUI executable.

use std::io::{self, BufRead};

#[path = "common.rs"]
mod common;

#[repr(C)]
struct GamePlayer {
    team: i32,
    health: f32,
    bogus: u32,
    unrelated: i32,
    name: [u8; 64],
    teammate: *mut GamePlayer,
    waste: [u8; 256],
}

static mut PLAYER_ONE: GamePlayer = GamePlayer {
    team: 1,
    health: 100.0,
    bogus: 0x1234_0001,
    unrelated: 17,
    name: [0; 64],
    teammate: std::ptr::null_mut(),
    waste: [0; 256],
};
static mut PLAYER_TWO: GamePlayer = GamePlayer {
    team: 1,
    health: 100.0,
    bogus: 0x1234_0001,
    unrelated: 17,
    name: [0; 64],
    teammate: std::ptr::null_mut(),
    waste: [0; 256],
};
static mut ENEMY_ONE: GamePlayer = GamePlayer {
    team: 2,
    health: 500.0,
    bogus: 0x1234_0002,
    unrelated: 34,
    name: [0; 64],
    teammate: std::ptr::null_mut(),
    waste: [0; 256],
};
static mut ENEMY_TWO: GamePlayer = GamePlayer {
    team: 2,
    health: 500.0,
    bogus: 0x1234_0002,
    unrelated: 34,
    name: [0; 64],
    teammate: std::ptr::null_mut(),
    waste: [0; 256],
};

unsafe fn configure_player(target: *mut GamePlayer, name: &[u8]) {
    let target = &mut *target;
    let length = name.len().min(target.name.len() - 1);
    target.name[..length].copy_from_slice(&name[..length]);
}

#[no_mangle]
unsafe extern "C" fn tutorial_game_hit(target: *mut GamePlayer, damage: i32) {
    if target.is_null() {
        return;
    }
    let target = &mut *target;
    target.health = (target.health - damage as f32).max(0.0);
    target.unrelated = target.unrelated.wrapping_add(1);
}

fn reset_players() {
    unsafe {
        PLAYER_ONE.health = 100.0;
        PLAYER_TWO.health = 100.0;
        ENEMY_ONE.health = 500.0;
        ENEMY_TWO.health = 500.0;
        PLAYER_ONE.unrelated = 17;
        PLAYER_TWO.unrelated = 17;
        ENEMY_ONE.unrelated = 34;
        ENEMY_TWO.unrelated = 34;
    }
}

fn print_state() {
    unsafe {
        let player_one_health = std::ptr::addr_of!(PLAYER_ONE.health).read();
        let player_two_health = std::ptr::addr_of!(PLAYER_TWO.health).read();
        let enemy_one_health = std::ptr::addr_of!(ENEMY_ONE.health).read();
        let enemy_two_health = std::ptr::addr_of!(ENEMY_TWO.health).read();
        println!(
            "health={:.1},{:.1},{:.1},{:.1}",
            player_one_health, player_two_health, enemy_one_health, enemy_two_health
        );
    }
}

fn main() {
    let player_one = std::ptr::addr_of_mut!(PLAYER_ONE);
    let player_two = std::ptr::addr_of_mut!(PLAYER_TWO);
    let enemy_one = std::ptr::addr_of_mut!(ENEMY_ONE);
    let enemy_two = std::ptr::addr_of_mut!(ENEMY_TWO);
    unsafe {
        configure_player(player_one, b"Dave");
        configure_player(player_two, b"Eric");
        configure_player(enemy_one, b"HAL");
        configure_player(enemy_two, b"KITT");
        (*player_one).teammate = player_two;
        (*player_two).teammate = player_one;
        (*enemy_one).teammate = enemy_two;
        (*enemy_two).teammate = enemy_one;
    }
    common::write_info_args(&[
        ("player1", player_one as usize),
        ("player2", player_two as usize),
        ("enemy1", enemy_one as usize),
        ("enemy2", enemy_two as usize),
        ("team_offset", std::mem::offset_of!(GamePlayer, team)),
        ("health_offset", std::mem::offset_of!(GamePlayer, health)),
        ("name_offset", std::mem::offset_of!(GamePlayer, name)),
        ("teammate_offset", std::mem::offset_of!(GamePlayer, teammate)),
        ("player_size", std::mem::size_of::<GamePlayer>()),
        ("writer", tutorial_game_hit as *const () as usize),
    ]);
    println!("Tutorial Step 9 gameplay target ready");
    println!("commands: tick | p1 | p2 | e1 | e2 | reset | q");
    print_state();

    for line in io::stdin().lock().lines() {
        match line.as_deref().unwrap_or_default().trim() {
            "tick" => unsafe {
                tutorial_game_hit(player_one, 3);
                tutorial_game_hit(player_two, 4);
                tutorial_game_hit(enemy_one, 1);
                tutorial_game_hit(enemy_two, 1);
                print_state();
            },
            "p1" => unsafe {
                tutorial_game_hit(player_one, 3);
                print_state();
            },
            "p2" => unsafe {
                tutorial_game_hit(player_two, 3);
                print_state();
            },
            "e1" => unsafe {
                tutorial_game_hit(enemy_one, 1);
                print_state();
            },
            "e2" => unsafe {
                tutorial_game_hit(enemy_two, 1);
                print_state();
            },
            "reset" => {
                reset_players();
                print_state();
            }
            "q" => break,
            _ => println!("unknown command"),
        }
    }
}
