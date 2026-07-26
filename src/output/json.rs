//! JSON formatted output.

use serde::Serialize;

/// Print results as JSON
pub fn print_json<T: Serialize>(results: &[T]) {
    match serde_json::to_string_pretty(results) {
        Ok(json) => println!("{}", json),
        Err(e) => eprintln!("JSON serialization error: {}", e),
    }
}
