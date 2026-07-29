//! CLI module: command parsing, routing, and REPL.

mod app;
mod completion;
mod handler;
mod repl;

pub use crate::output::OutputFormat;
pub use handler::run;
