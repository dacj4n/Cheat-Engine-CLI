//! Table formatted output using comfy-table.

use comfy_table::Table;

/// Print results as a formatted table
pub fn print_table<T>(
    results: &[T],
    headers: &[&str],
    key_fn: impl Fn(&T) -> Vec<String>,
) {
    let mut table = Table::new();
    table.set_header(headers.to_vec());

    for item in results {
        table.add_row(key_fn(item));
    }

    println!("{}", table);

    if results.is_empty() {
        println!("(no results)");
    } else {
        println!("Total: {} results", results.len());
    }
}
