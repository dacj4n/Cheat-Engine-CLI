use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicI32, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

#[repr(C, align(64))]
struct ValidationState {
    health: AtomicI32,
    ammo: AtomicI32,
    score: AtomicI64,
    speed_bits: AtomicU32,
    counter: AtomicI32,
    health_pointer: AtomicUsize,
    marker: [u8; 16],
    text: [u8; 64],
}

fn hex_address<T>(value: *const T) -> String {
    format!("0x{:X}", value as usize)
}

fn escape_json(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() {
    let mut arguments = env::args_os().skip(1);
    let info_path = arguments
        .next()
        .expect("usage: ce-validation-target.exe INFO_PATH STOP_FILE");
    let stop_path = arguments
        .next()
        .expect("usage: ce-validation-target.exe INFO_PATH STOP_FILE");

    let pid = process::id();
    let mut state = Box::new(ValidationState {
        health: AtomicI32::new(1337),
        ammo: AtomicI32::new(42),
        score: AtomicI64::new(9_876_543_210),
        speed_bits: AtomicU32::new(3.5_f32.to_bits()),
        counter: AtomicI32::new(0),
        health_pointer: AtomicUsize::new(0),
        marker: [0; 16],
        text: [0; 64],
    });

    let seed = (pid as u8).wrapping_mul(17).wrapping_add(0x53);
    for (index, byte) in state.marker.iter_mut().enumerate() {
        *byte = seed
            .wrapping_add((index as u8).wrapping_mul(37))
            .rotate_left((index % 7) as u32);
    }

    let text = format!("CECLI_E2E_PID_{pid}_READY");
    state.text[..text.len()].copy_from_slice(text.as_bytes());

    let state = Box::leak(state);
    let health_address = &state.health as *const AtomicI32 as usize;
    state.health_pointer.store(health_address, Ordering::SeqCst);

    let marker_hex = state
        .marker
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let state_start = state as *const ValidationState as usize;
    let state_end = state_start + std::mem::size_of::<ValidationState>();

    let json = format!(
        concat!(
            "{{\n",
            "  \"pid\": {pid},\n",
            "  \"state_start\": \"{state_start}\",\n",
            "  \"state_end\": \"{state_end}\",\n",
            "  \"health\": \"{health}\",\n",
            "  \"ammo\": \"{ammo}\",\n",
            "  \"score\": \"{score}\",\n",
            "  \"speed\": \"{speed}\",\n",
            "  \"counter\": \"{counter}\",\n",
            "  \"health_pointer\": \"{health_pointer}\",\n",
            "  \"marker\": \"{marker}\",\n",
            "  \"marker_hex\": \"{marker_hex}\",\n",
            "  \"text\": \"{text_address}\",\n",
            "  \"text_value\": \"{text_value}\"\n",
            "}}\n"
        ),
        pid = pid,
        state_start = hex_address(state_start as *const u8),
        state_end = hex_address(state_end as *const u8),
        health = hex_address(&state.health),
        ammo = hex_address(&state.ammo),
        score = hex_address(&state.score),
        speed = hex_address(&state.speed_bits),
        counter = hex_address(&state.counter),
        health_pointer = hex_address(&state.health_pointer),
        marker = hex_address(state.marker.as_ptr()),
        marker_hex = marker_hex,
        text_address = hex_address(state.text.as_ptr()),
        text_value = escape_json(&text),
    );

    if let Some(parent) = Path::new(&info_path).parent() {
        fs::create_dir_all(parent).expect("failed to create info directory");
    }
    let mut info = fs::File::create(&info_path).expect("failed to create info file");
    info.write_all(json.as_bytes())
        .expect("failed to write info file");
    info.sync_all().expect("failed to flush info file");

    while !Path::new(&stop_path).exists() {
        state.counter.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(25));
    }
}
