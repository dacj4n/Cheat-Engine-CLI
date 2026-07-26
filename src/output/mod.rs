//! Unified output formatting: JSON, Table, Raw.

pub mod json;
pub mod raw;
pub mod table;

use serde::Serialize;

/// Output format enum
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Json,
    Table,
    Raw,
}

impl OutputFormat {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "json" => OutputFormat::Json,
            "raw" => OutputFormat::Raw,
            _ => OutputFormat::Table,
        }
    }
}

/// Format and print a list of serializable items
pub fn print_results<T: Serialize>(
    format: OutputFormat,
    results: &[T],
    headers: &[&str],
    key_fn: impl Fn(&T) -> Vec<String>,
) {
    match format {
        OutputFormat::Json => json::print_json(results),
        OutputFormat::Table => table::print_table(results, headers, key_fn),
        OutputFormat::Raw => raw::print_raw(results, key_fn),
    }
}

/// Print a single message line
pub fn print_message(format: OutputFormat, message: &str) {
    match format {
        OutputFormat::Json => println!("{{\"message\": {:?}}}", message),
        _ => println!("{}", message),
    }
}

/// Print an error message
pub fn print_error(format: OutputFormat, error: &str) {
    match format {
        OutputFormat::Json => {
            println!("{{\"error\": {:?}}}", error)
        }
        _ => {
            eprintln!("Error: {}", error)
        }
    }
}
