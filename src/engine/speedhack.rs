//! Speed hack — stub only; full implementation requires D3D hook DLL.

use anyhow::Result;

/// Set speed multiplier (0.5 = half, 2.0 = double, 1.0 = normal)
///
/// **WARNING: This is a stub.** It does NOT actually modify the target's time APIs.
/// Full speedhack requires injecting a DLL that hooks QueryPerformanceCounter / GetTickCount.
pub fn set_speed(multiplier: f64) -> Result<()> {
    if multiplier <= 0.0 {
        anyhow::bail!("Speed multiplier must be > 0");
    }
    eprintln!("⚠  speedhack is a stub — no time APIs are actually hooked.");
    eprintln!("   Full implementation requires D3D/DirectInput hook DLL injection.");
    eprintln!("   Requested multiplier: {}x (ignored).", multiplier);
    Ok(())
}
pub fn reset_speed() -> Result<()> { set_speed(1.0) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_set_speed_valid() { assert!(set_speed(0.5).is_ok()); }
    #[test]
    fn test_set_speed_invalid() { assert!(set_speed(0.0).is_err()); }
    #[test]
    fn test_reset_speed() { assert!(reset_speed().is_ok()); }
}
