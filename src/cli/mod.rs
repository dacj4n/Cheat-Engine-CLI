//! CLI module: command parsing, routing, and REPL.

mod app;
mod handler;
mod repl;

pub use crate::output::OutputFormat;
pub use handler::run;
