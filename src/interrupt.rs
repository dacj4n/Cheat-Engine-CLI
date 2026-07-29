//! Process-wide Ctrl+C generation tracking without background helper threads.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use anyhow::{Context, Result};
use windows::Win32::Foundation::BOOL;
use windows::Win32::System::Console::{SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT};

static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();
static GENERATION: AtomicU64 = AtomicU64::new(0);

pub fn install() -> Result<()> {
    INSTALLED
        .get_or_init(|| {
            // SAFETY: `console_handler` has the required static system ABI and only performs
            // lock-free atomic operations permitted from the console control callback.
            unsafe { SetConsoleCtrlHandler(Some(console_handler), true) }
                .context("Failed to install Ctrl+C handler")
                .map_err(|error| format!("{error:#}"))
        })
        .clone()
        .map_err(anyhow::Error::msg)
}

pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

pub fn requested_since(baseline: u64) -> bool {
    generation() != baseline
}

#[cfg(test)]
pub(crate) fn simulate_interrupt() {
    GENERATION.fetch_add(1, Ordering::AcqRel);
}

unsafe extern "system" fn console_handler(control_type: u32) -> BOOL {
    if matches!(control_type, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        GENERATION.fetch_add(1, Ordering::AcqRel);
        return BOOL(1);
    }
    BOOL(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_detects_only_new_interrupts() {
        let baseline = generation();
        GENERATION.fetch_add(1, Ordering::AcqRel);
        assert!(requested_since(baseline));
        assert!(!requested_since(generation()));
    }
}
