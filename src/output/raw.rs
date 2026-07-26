//! Raw value output — one line per item.

use serde::Serialize;

/// Print results as raw values (one per line)
pub fn print_raw<T: Serialize>(
    results: &[T],
    key_fn: impl Fn(&T) -> Vec<String>,
) {
    for item in results {
        let values = key_fn(item);
        // Join fields with tab, or just print first value
        if values.len() == 1 {
            println!("{}", values[0]);
        } else {
            println!("{}", values.join("\t"));
        }
    }
}
