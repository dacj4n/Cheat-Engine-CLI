//! Regression gate for the four-player float-health Tutorial Step 9 target.

mod support;

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use support::{configure_test_state, test_target_exe, unique_output_path, ManagedChild};

fn start_game() -> (ManagedChild, u32, BTreeMap<String, String>) {
    configure_test_state();
    let info_path = unique_output_path("tutorial_game", "txt");
    let mut command = Command::new(test_target_exe("ce-tutorial-game"));
    command
        .arg(&info_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut target = ManagedChild::spawn_with_cleanup(&mut command, [info_path.clone()]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&info_path) {
            let mut lines = text.lines();
            if let Some(pid) = lines.next().and_then(|line| line.parse::<u32>().ok()) {
                let fields = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect::<BTreeMap<_, _>>();
                if fields.contains_key("player1") && fields.contains_key("enemy2") {
                    return (target, pid, fields);
                }
            }
        }
        if let Some(status) = target.try_wait().unwrap() {
            panic!("tutorial game target exited early: {status}");
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("tutorial game target did not publish state");
}

fn send(target: &mut ManagedChild, command: &str) {
    let stdin = target.stdin.as_mut().unwrap();
    writeln!(stdin, "{command}").unwrap();
    stdin.flush().unwrap();
}

fn parse_address(value: &str) -> usize {
    usize::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
}

fn read_f32(engine: &ce::engine::Engine, address: usize) -> f32 {
    let bytes = ce::engine::memory::read_raw(engine, address, 4).unwrap();
    f32::from_le_bytes(bytes.try_into().unwrap())
}

#[test]
fn four_players_float_health_and_autoplay_tick_are_real_process_state() {
    let (mut target, pid, fields) = start_game();
    let player_one = parse_address(fields.get("player1").unwrap());
    let player_two = parse_address(fields.get("player2").unwrap());
    let enemy_one = parse_address(fields.get("enemy1").unwrap());
    let enemy_two = parse_address(fields.get("enemy2").unwrap());
    let health_offset = parse_address(fields.get("health_offset").unwrap());
    assert!(fields.contains_key("writer"));

    let engine = ce::engine::Engine::new();
    engine.attach_pid(pid).unwrap();
    let addresses = [player_one, player_two, enemy_one, enemy_two];
    let initial = addresses.map(|address| read_f32(&engine, address + health_offset));
    assert_eq!(initial, [100.0, 100.0, 500.0, 500.0]);

    send(&mut target, "tick");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let current = addresses.map(|address| read_f32(&engine, address + health_offset));
        if current == [97.0, 96.0, 499.0, 499.0] {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let after_tick = addresses.map(|address| read_f32(&engine, address + health_offset));
    assert_eq!(after_tick, [97.0, 96.0, 499.0, 499.0]);

    send(&mut target, "reset");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let current = addresses.map(|address| read_f32(&engine, address + health_offset));
        if current == initial {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        addresses.map(|address| read_f32(&engine, address + health_offset)),
        initial
    );
    engine.detach().unwrap();
    send(&mut target, "q");
}
