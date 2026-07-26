//! CE Scanner DLL — injected into target process for native-speed memory scanning.
//!
//! Architecture:
//!   ce.exe injects ce_scanner.dll → DLL creates named pipe server →
//!   ce.exe sends JSON commands → scanner scans direct memory → returns JSON results

mod scan;
mod protocol;

use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::Storage::FileSystem::{FlushFileBuffers, WriteFile, ReadFile};
use windows::Win32::Foundation::{CloseHandle, HANDLE, ERROR_PIPE_BUSY};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeA,
    PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{CreateThread, THREAD_CREATION_FLAGS};
use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;

use protocol::{Command, Response};

static RUNNING: AtomicBool = AtomicBool::new(true);

/// Pipe server thread entry — used with CreateThread (no Rust runtime dependency)
extern "system" fn pipe_thread_entry(_param: *mut std::ffi::c_void) -> u32 {
    if let Err(e) = pipe_server() {
        // Failed to start
        let _ = e;
    }
    0
}

#[no_mangle]
pub extern "system" fn DllMain(_hinst: *mut std::ffi::c_void, reason: u32, _reserved: *mut std::ffi::c_void) -> i32 {
    match reason {
        1 => { // DLL_PROCESS_ATTACH
            // Use raw CreateThread — no Rust runtime needed
            unsafe {
                let _ = CreateThread(
                    None,                      // lpThreadAttributes
                    0,                         // dwStackSize (0 = default)
                    Some(pipe_thread_entry),   // lpStartAddress
                    None,                      // lpParameter
                    THREAD_CREATION_FLAGS(0),  // dwCreationFlags
                    None,                      // lpThreadId
                );
            }
        }
        0 => { // DLL_PROCESS_DETACH
            RUNNING.store(false, Ordering::SeqCst);
        }
        _ => {}
    }
    1
}

fn pipe_server() -> anyhow::Result<()> {
    let pid = std::process::id();
    let pipe_name = format!(r"\\.\pipe\ce-scanner-{}", pid);
    let c_pipe_name = std::ffi::CString::new(&*pipe_name)?;

    loop {
        if !RUNNING.load(Ordering::Relaxed) { break; }

        let pipe = unsafe {
            CreateNamedPipeA(
                windows::core::PCSTR(c_pipe_name.as_ptr() as *const u8),
                FILE_FLAGS_AND_ATTRIBUTES(3), // PIPE_ACCESS_DUPLEX
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1, 1048576, 1048576, 5000, None, // 1MB pipe buffers
            )
        };

        let pipe = match pipe {
            Ok(h) => h,
            Err(_) => { std::thread::sleep(std::time::Duration::from_secs(1)); continue; }
        };
        if pipe.is_invalid() { break; }

        let connected = unsafe {
            ConnectNamedPipe(pipe, None).is_ok()
                || windows::Win32::Foundation::GetLastError().0 == ERROR_PIPE_BUSY.0
        };

        if !connected {
            let _ = unsafe { CloseHandle(pipe) };
            continue;
        }

        handle_client(pipe);
        let _ = unsafe { CloseHandle(pipe) };
    }
    Ok(())
}

fn handle_client(pipe: HANDLE) {
    let mut reader = BufReader::with_capacity(4096, PipeReader { handle: pipe });
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() { continue; }
                if trimmed == "EXIT" { break; }

                let response = match serde_json::from_str::<Command>(trimmed) {
                    Ok(cmd) => execute_command(cmd),
                    Err(e) => Response::Error(format!("Invalid: {}", e)),
                };

                // Limit response size to avoid pipe buffer overflow
                let response = trim_response(response, 500);
                let resp_json = serde_json::to_string(&response).unwrap_or_default() + "\n";

                let _ = unsafe {
                    let mut written = 0u32;
                    WriteFile(pipe, Some(resp_json.as_bytes()), Some(&mut written), None)
                };
                let _ = unsafe { FlushFileBuffers(pipe) };
            }
            Err(_) => break,
        }
    }
}

struct PipeReader { handle: HANDLE }

impl std::io::Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut bytes_read = 0u32;
        match unsafe { ReadFile(self.handle, Some(buf), Some(&mut bytes_read), None) } {
            Ok(()) if bytes_read > 0 => Ok(bytes_read as usize),
            _ => Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "pipe closed")),
        }
    }
}

/// Limit results to avoid pipe overflow
fn trim_response(mut resp: Response, max_results: usize) -> Response {
    if let Response::ScanResult { ref mut results, ref count, ref mut truncated } = resp {
        if *count > max_results {
            if let Some(vec) = results {
                vec.truncate(max_results);
            }
            *truncated = Some(true);
        }
    }
    resp
}

fn execute_command(cmd: Command) -> Response {
    match cmd {
        Command::Ping => Response::Ok { message: "pong".into() },
        Command::ScanExact { value, value_type } => {
            match scan::scan_exact_inprocess(&value, &value_type) {
                Ok(r) => Response::ScanResult { count: r.len(), results: Some(r), truncated: None },
                Err(e) => Response::Error(format!("{}", e)),
            }
        }
        Command::ScanUnknown { value_type } => {
            match scan::scan_unknown_inprocess(&value_type) {
                Ok(r) => Response::ScanResult { count: r.len(), results: Some(r), truncated: None },
                Err(e) => Response::Error(format!("{}", e)),
            }
        }
        Command::ScanNext { mode, value_type, prev } => {
            match scan::scan_next_inprocess(&prev, &mode, &value_type) {
                Ok(r) => Response::ScanResult { count: r.len(), results: Some(r), truncated: None },
                Err(e) => Response::Error(format!("{}", e)),
            }
        }
        Command::ScanAob { pattern } => {
            match scan::scan_aob_inprocess(&pattern) {
                Ok(r) => Response::ScanResult { count: r.len(), results: Some(r), truncated: None },
                Err(e) => Response::Error(format!("{}", e)),
            }
        }
    }
}
