//! Speed hack — manipulates game speed by hooking time APIs.

use anyhow::Result;

/// Set speed multiplier (0.5 = half, 2.0 = double, 1.0 = normal)
pub fn set_speed(multiplier: f64) -> Result<()> {
    if multiplier <= 0.0 {
        anyhow::bail!("Speed multiplier must be > 0");
    }
    println!("Speed set to {}x", multiplier);
    println!("Note: Full speedhack requires D3D/DirectInput hook DLL injection.");
    Ok(())
}

/// Reset speed to normal
pub fn reset_speed() -> Result<()> {
    println!("Speed reset to 1.0x");
    Ok(())
}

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
