//! Unified output formatting: JSON, Table, Raw.

pub mod json;
pub mod raw;
pub mod table;

use serde::Serialize;
use std::str::FromStr;

pub const OUTPUT_SCHEMA_VERSION: u32 = 1;

/// Output format enum
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Json,
    Table,
    Raw,
}

impl OutputFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Table => "table",
            Self::Raw => "raw",
        }
    }
}

impl FromStr for OutputFormat {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "table" => Ok(Self::Table),
            "raw" => Ok(Self::Raw),
            _ => Err(format!(
                "invalid output format '{value}'; expected json, table, or raw"
            )),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CommandResult<T> {
    pub schema_version: u32,
    pub command: &'static str,
    pub ok: bool,
    pub data: T,
    pub warnings: Vec<String>,
}

impl<T> CommandResult<T> {
    pub fn new(command: &'static str, data: T) -> Self {
        Self {
            schema_version: OUTPUT_SCHEMA_VERSION,
            command,
            ok: true,
            data,
            warnings: Vec::new(),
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
        OutputFormat::Json => {
            if let Err(error) = json::print_json(results) {
                eprintln!("JSON serialization error: {error}");
            }
        }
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

pub fn print_command_result<T: Serialize>(command: &'static str, data: T) -> anyhow::Result<()> {
    json::print_json(&CommandResult::new(command, data))
}

#[derive(Debug, Serialize)]
struct ErrorDetail<'a> {
    code: i32,
    message: &'a str,
}

#[derive(Debug, Serialize)]
struct ErrorResult<'a> {
    schema_version: u32,
    command: &'a str,
    ok: bool,
    error: ErrorDetail<'a>,
    warnings: Vec<String>,
}

/// Print one command error to stderr. Error output must never contaminate stdout.
pub fn print_error(format: OutputFormat, command: &str, code: i32, error: &str) {
    match format {
        OutputFormat::Json => {
            let result = ErrorResult {
                schema_version: OUTPUT_SCHEMA_VERSION,
                command,
                ok: false,
                error: ErrorDetail {
                    code,
                    message: error,
                },
                warnings: Vec::new(),
            };
            match serde_json::to_string_pretty(&result) {
                Ok(json) => eprintln!("{json}"),
                Err(serialization_error) => {
                    eprintln!("Error {code}: {error} (could not serialize JSON error: {serialization_error})")
                }
            }
        }
        _ => {
            eprintln!("Error {code}: {error}")
        }
    }
}
