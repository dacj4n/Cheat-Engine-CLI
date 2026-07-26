//! Auto Assembler engine — parse and execute CE-style AA scripts.
//!
//! Usage:
//! ```text
//! ce exec script.aa          # execute AA script file
//! ce exec -e "[ENABLE]\naobscan(hook, 48 8B) ...\[DISABLE]\n..."
//! ```

pub mod ast;
pub mod executor;
pub mod parser;

pub use executor::execute_script;
pub use parser::parse;
