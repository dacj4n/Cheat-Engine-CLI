//! Paths for CLI-owned persistent state.

use std::path::{Path, PathBuf};

pub const STATE_DIR_ENV: &str = "CE_STATE_DIR";

pub fn root() -> PathBuf {
    std::env::var_os(STATE_DIR_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(|path| PathBuf::from(path).join("ce-cli")))
        .unwrap_or_else(|| PathBuf::from(".ce-cli"))
}

pub fn configure(path: &Path) {
    std::env::set_var(STATE_DIR_ENV, path);
}
