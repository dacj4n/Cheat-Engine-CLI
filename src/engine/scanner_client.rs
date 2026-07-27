//! Scanner client — communicates with ce_scanner.dll via named pipe.
//!
//! After injecting ce_scanner.dll, the DLL starts a pipe server at
//! \\.\pipe\ce-scanner-{PID}. This client connects and sends JSON commands.

use std::io::{BufRead, BufReader};

use anyhow::{Context, Result};
use comfy_table::Table;

use crate::engine::{process, scan::types::{ScanResult, ValueType}};

/// Check if scanner is available for the current attached PID
fn scanner_available() -> Option<u32> {
    process::get_attached()
        .map(|a| a.pid)
        .or_else(process::load_session_pid)
}

/// Send a command to the scanner DLL and get response
pub fn scanner_send(json: &str) -> Result<String> {
    let pid = scanner_available()
        .context("No process attached")?;

    let pipe_path = format!(r"\\.\pipe\ce-scanner-{}", pid);

    // Use Windows CreateFileA for reliable pipe connection
    use windows::Win32::Storage::FileSystem::{
        CreateFileA, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};

    let c_path = std::ffi::CString::new(&*pipe_path)?;

    // Try connecting with retries (timeout after 5 seconds)
    let handle: HANDLE;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        unsafe {
            let h = CreateFileA(
                windows::core::PCSTR(c_path.as_ptr() as *const u8),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            );
            match h {
                Ok(fh) if !fh.is_invalid() => { handle = fh; break; }
                _ => {
                    let err = windows::Win32::Foundation::GetLastError();
                    if err.0 == 2 && std::time::Instant::now() < deadline {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        continue;
                    }
                    anyhow::bail!("Failed to open pipe: error {} (timeout after 5s)", err.0);
                }
            }
        }
    }

    // Send command
    unsafe {
        use windows::Win32::Storage::FileSystem::WriteFile;
        let data = format!("{}\n", json);
        let mut written = 0u32;
        WriteFile(handle, Some(data.as_bytes()), Some(&mut written), None)
            .context("WriteFile to pipe failed")?;
    }

    // Read response
    let reader = PipeReader { handle };
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    buf_reader.read_line(&mut line).context("ReadFile from pipe failed")?;

    let _ = unsafe { CloseHandle(handle) };
    Ok(line.trim().to_string())
}

struct PipeReader { handle: HANDLE }

impl std::io::Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use windows::Win32::Storage::FileSystem::ReadFile;
        let mut bytes_read = 0u32;
        match unsafe { ReadFile(self.handle, Some(buf), Some(&mut bytes_read), None) } {
            Ok(()) if bytes_read > 0 => Ok(bytes_read as usize),
            _ => Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "pipe closed")),
        }
    }
}

/// Run exact scan through scanner DLL
pub fn remote_scan_exact(value: &str, vtype: &ValueType) -> Result<Vec<ScanResult>> {
    let cmd = serde_json::json!({
        "cmd": "scan_exact",
        "value": value,
        "type": vtype.to_string().to_lowercase()
    });

    let resp = scanner_send(&cmd.to_string())?;
    parse_response(&resp)
}

/// Run unknown scan through scanner DLL
pub fn remote_scan_unknown(vtype: &ValueType) -> Result<Vec<ScanResult>> {
    let cmd = serde_json::json!({
        "cmd": "scan_unknown",
        "type": vtype.to_string().to_lowercase()
    });

    let resp = scanner_send(&cmd.to_string())?;
    parse_response(&resp)
}

/// Run next scan through scanner DLL with previous results
pub fn remote_scan_next(
    prev_results: &[ScanResult],
    mode: &str,
    vtype: &ValueType,
) -> Result<Vec<ScanResult>> {
    // Serialize previous results for the scanner DLL
    let prev_json: Vec<serde_json::Value> = prev_results.iter().map(|r| {
        serde_json::json!({
            "address": r.address,
            "value": r.raw_bytes.iter().map(|b| *b as u64).collect::<Vec<u64>>(),
        })
    }).collect();

    let cmd = serde_json::json!({
        "cmd": "scan_next",
        "mode": mode,
        "type": vtype.to_string().to_lowercase(),
        "prev": prev_json,
    });

    let resp = scanner_send(&cmd.to_string())?;
    parse_response(&resp)
}

/// Run AOB scan through scanner DLL
pub fn remote_scan_aob(pattern: &str) -> Result<Vec<ScanResult>> {
    let cmd = serde_json::json!({
        "cmd": "scan_aob",
        "pattern": pattern,
    });

    let resp = scanner_send(&cmd.to_string())?;
    parse_response(&resp)
}

/// Display remote scan results in table
pub fn display_remote_results(results: &[ScanResult], vtype: &ValueType, scan_num: usize) -> Result<()> {
    if results.is_empty() {
        println!("No results found (scanner DLL).");
        return Ok(());
    }

    let limit = results.len().min(100);
    let mut table = Table::new();
    table.set_header(vec!["Scan#", "Address", "Raw Bytes", "Type"]);

    for r in &results[..limit] {
        let hex = r.raw_bytes.iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>().join(" ");
        table.add_row(vec![
            scan_num.to_string(),
            format!("0x{:X}", r.address),
            hex,
            vtype.to_string(),
        ]);
    }

    println!("{}", table);
    if results.len() > limit {
        println!("... and {} more results", results.len() - limit);
    }
    println!("Total: {} results (via injected scanner DLL)", results.len());
    Ok(())
}

fn parse_response(json: &str) -> Result<Vec<ScanResult>> {
    let resp: serde_json::Value = serde_json::from_str(json)
        .context(format!("Invalid JSON from scanner: {}", &json[..json.len().min(200)]))?;

    // Check for error
    if resp["status"] == "error" {
        let msg = resp["message"].as_str().unwrap_or("unknown");
        anyhow::bail!("Scanner error: {}", msg);
    }

    // Check for ok status
    if resp["status"] == "ok" {
        let msg = resp["message"].as_str().unwrap_or("");
        eprintln!("[scanner] {}", msg);
        return Ok(vec![]);
    }

    let mut results = Vec::new();
    if resp["status"] == "result" {
        let count = resp["count"].as_u64().unwrap_or(0);
        if count > 0 {
            if let Some(arr) = resp["results"].as_array() {
                for item in arr {
                    let address = item["address"].as_u64().unwrap_or(0) as usize;
                    let raw_bytes = item["value"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|v| v.as_u64().map(|x| x as u8)).collect())
                        .unwrap_or_default();
                    results.push(ScanResult::new(address, raw_bytes, ValueType::I32));
                }
            }
        }
    } else {
        anyhow::bail!("Unknown scanner response: {}", &json[..json.len().min(200)]);
    }

    Ok(results)
}

use windows::Win32::Foundation::HANDLE;
