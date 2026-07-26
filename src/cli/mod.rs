//! CLI module: command parsing, routing, and REPL.

mod app;
mod handler;
mod repl;

pub use handler::run;

/// Global output format option
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Json,
    Table,
    Raw,
}
