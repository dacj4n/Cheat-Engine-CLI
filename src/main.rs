//! Cheat Engine CLI - `ce`
//!
//! A pure command-line memory modification tool inspired by Cheat Engine.
//!
//! Usage:
//!   ce list                    # List all processes
//!   ce attach 1234             # Attach to PID 1234
//!   ce read 0x7FFE0000 i32     # Read i32 from address
//!   ce scan exact 42 i32       # First scan for exact value
//!   ce --interactive           # Enter REPL mode

use anyhow::Result;

fn main() -> Result<()> {
    env_logger::init();

    // Parse CLI or enter REPL
    ce::cli::run()
}
