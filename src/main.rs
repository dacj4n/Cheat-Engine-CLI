//! Cheat Engine CLI - `ce`
//!
//! A pure command-line memory modification tool inspired by Cheat Engine.
//!
//! Usage:
//!   ce ps                              # List processes
//!   ce --process 1234 status           # Inspect one target
//!   ce --process 1234 read 0x7FFE0000 --type i32
//!   ce repl 1234                       # Start a stateful session

fn main() {
    env_logger::init();
    std::process::exit(ce::cli::run());
}
