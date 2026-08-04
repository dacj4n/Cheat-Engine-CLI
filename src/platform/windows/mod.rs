//! Windows local process backend.

mod backend;
mod debug_loop;
mod file;
mod hardware_watchpoint;
mod software_breakpoint;
mod thread;

pub use backend::{process_exists, WindowsProcessProvider};
pub use file::atomic_replace;
