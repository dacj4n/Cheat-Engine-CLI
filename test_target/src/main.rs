//! CE 测试目标 — 堆分配，地址稳定

use std::fs;
use std::{process, thread, time::Duration};

fn main() {
    // 堆分配 Box + leak，地址不随栈变化
    let health = Box::new(100i32);
    let ammo = Box::new(30i32);
    let gold = Box::new(0i32);
    let exp = Box::new(1i32);

    let addr_h = health.as_ref() as *const i32 as usize;
    let addr_a = ammo.as_ref() as *const i32 as usize;
    let addr_g = gold.as_ref() as *const i32 as usize;
    let addr_e = exp.as_ref() as *const i32 as usize;

    let info_path = std::env::args().nth(1).unwrap_or_else(|| {
        std::env::temp_dir()
            .join(format!("ce_target_info_{}.txt", process::id()))
            .display()
            .to_string()
    });

    let _ = fs::write(
        info_path,
        format!(
            "{}\n{},{},{},{}\n0x{:X},0x{:X},0x{:X},0x{:X}",
            process::id(),
            *health,
            *ammo,
            *gold,
            *exp,
            addr_h,
            addr_a,
            addr_g,
            addr_e,
        ),
    );

    let health_mut = Box::leak(health);
    let ammo_mut = Box::leak(ammo);
    let gold_mut = Box::leak(gold);
    let exp_mut = Box::leak(exp);

    let mut tick: u32 = 0;
    loop {
        thread::sleep(Duration::from_millis(500));
        tick += 1;
        if tick % 4 == 0 {
            *health_mut = (*health_mut - 1).max(0);
        }
        if tick % 2 == 0 {
            *ammo_mut = (*ammo_mut - 1).max(0);
        }
        if tick % 2 == 0 {
            *gold_mut += 1;
        }
        if tick % 6 == 0 {
            *exp_mut += 5;
        }
    }
}
