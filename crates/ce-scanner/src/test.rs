//! Standalone scanner test — runs the scan engine in-process for diagnostics.
//!
//! Usage: scanner-test  [diagnostic|exact|unknown] [value] [type]

use std::env;
use std::time::Instant;

mod scan;
mod protocol;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("diagnostic");

    match mode {
        "diagnostic" => diagnostic(),
        "exact" => {
            let def_val = "100".to_string();
            let def_typ = "i32".to_string();
            let value = args.get(2).unwrap_or(&def_val);
            let vtype = args.get(3).unwrap_or(&def_typ);
            test_exact(value, vtype);
        }
        "unknown" => {
            let def_typ = "i32".to_string();
            let vtype = args.get(2).unwrap_or(&def_typ);
            test_unknown(vtype);
        }
        _ => println!("Usage: scanner-test [diagnostic|exact|unknown] [value] [type]"),
    }
}

fn diagnostic() {
    println!("=== Scanner Engine Diagnostic ===");
    println!("PID: {}", std::process::id());

    let t0 = Instant::now();
    let regions = scan::enumerate_regions();
    let elapsed = t0.elapsed();

    println!("Regions found: {} in {:.2}ms", regions.len(), elapsed.as_secs_f64() * 1000.0);

    let total_size: usize = regions.iter().map(|(s, e)| e - s).sum();
    println!("Total scannable: {:.2} MB", total_size as f64 / 1024.0 / 1024.0);

    if !regions.is_empty() {
        let first = regions[0];
        let last = regions[regions.len() - 1];
        println!("First: 0x{:016X} - 0x{:016X} ({} KB)", first.0, first.1, (first.1 - first.0) / 1024);
        println!("Last:  0x{:016X} - 0x{:016X} ({} KB)", last.0, last.1, (last.1 - last.0) / 1024);

        println!("\nSample regions:");
        for (i, &(s, e)) in regions.iter().take(10).enumerate() {
            println!("  [{}] 0x{:016X} - 0x{:016X} ({} KB)", i, s, e, (e - s) / 1024);
        }
    }
}

fn test_exact(value: &str, vtype: &str) {
    println!("=== Exact Scan Test ===");
    println!("Value: {}, Type: {}", value, vtype);

    let t0 = Instant::now();
    match scan::scan_exact_inprocess(value, vtype) {
        Ok(results) => {
            let elapsed = t0.elapsed();
            println!("Found: {} results in {:.2}ms", results.len(), elapsed.as_secs_f64() * 1000.0);
            for r in results.iter().take(20) {
                let hex = r.value.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
                println!("  0x{:016X} | {}", r.address, hex);
            }
        }
        Err(e) => eprintln!("Error: {}", e),
    }
}

fn test_unknown(vtype: &str) {
    println!("=== Unknown Scan Test ===");

    let t0 = Instant::now();
    match scan::scan_unknown_inprocess(vtype) {
        Ok(results) => {
            let elapsed = t0.elapsed();
            println!("Captured: {} results in {:.2}ms", results.len(), elapsed.as_secs_f64() * 1000.0);
            if !results.is_empty() {
                let hex0 = results[0].value.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
                println!("First: 0x{:016X} | {}", results[0].address, hex0);
                let last = results.len() - 1;
                let hexL = results[last].value.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");
                println!("Last:  0x{:016X} | {}", results[last].address, hexL);
            }
        }
        Err(e) => eprintln!("Error: {}", e),
    }
}
