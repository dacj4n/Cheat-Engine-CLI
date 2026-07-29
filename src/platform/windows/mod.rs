//! Windows local process backend.

mod backend;
mod file;

pub use backend::{process_exists, WindowsProcessProvider};
pub use file::atomic_replace;
