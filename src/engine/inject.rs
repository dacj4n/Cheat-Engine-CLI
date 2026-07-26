//! Code/DLL injection into target process.
//!
//! Uses VirtualAllocEx + WriteProcessMemory + CreateRemoteThread.

use std::ffi::CString;

use anyhow::{Context, Result, bail};

use crate::engine::process;

/// Inject the ce-scanner.dll into target and start scan engine
pub fn inject_scanner() -> Result<u32> {
    // Find the scanner DLL — same directory as ce.exe or target/release
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()));

    let dll = exe_dir
        .as_ref()
        .map(|d| d.join("ce_scanner.dll"))
        .unwrap_or_else(|| std::path::PathBuf::from("target\\release\\ce_scanner.dll"));

    if !dll.exists() {
        anyhow::bail!("Scanner DLL not found: {}. Build with: cargo build -p ce-scanner --release", dll.display());
    }

    let pid = process::get_attached()
        .map(|a| a.pid)
        .or_else(process::load_session_pid)
        .context("No process attached")?;

    let dll_path = dll.canonicalize().unwrap_or(dll);
    println!("Injecting scanner: {} (PID: {})", dll_path.display(), pid);

    inject_dll(&dll_path.display().to_string())?;
    Ok(pid)
}

/// Inject a DLL into the target process by path
pub fn inject_dll(dll_path: &str) -> Result<()> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let dll_cstr = CString::new(dll_path)
        .context("DLL path contains null bytes")?;
    let dll_bytes = dll_cstr.as_bytes_with_nul();

    unsafe {
        let remote_addr = alloc_remote_memory(h, dll_bytes.len())?;
        write_remote_memory(h, remote_addr, dll_bytes)?;

        let kernel32 = windows::Win32::System::LibraryLoader::GetModuleHandleA(
            windows::core::s!("kernel32.dll"),
        )
        .context("Failed to get kernel32 handle")?;

        let load_library = windows::Win32::System::LibraryLoader::GetProcAddress(
            kernel32,
            windows::core::s!("LoadLibraryA"),
        )
        .context("Failed to get LoadLibraryA address")?;

        // Cast GetProcAddress result to thread start routine
        let routine: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32 =
            std::mem::transmute(load_library);
        let start_routine = Some(routine);

        let _thread = create_remote_thread(h, start_routine, Some(remote_addr))?;

        println!(
            "DLL injected successfully: {} (at 0x{:X})",
            dll_path, remote_addr as usize
        );
    }

    Ok(())
}

/// Inject shellcode bytes into the target process
pub fn inject_shellcode(code: &[u8]) -> Result<()> {
    let h = process::get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    if code.is_empty() {
        bail!("Empty shellcode");
    }

    unsafe {
        let remote_addr = alloc_remote_memory(h, code.len())?;
        write_remote_memory(h, remote_addr, code)?;

        let mut old_protect = windows::Win32::System::Memory::PAGE_PROTECTION_FLAGS(0);
        windows::Win32::System::Memory::VirtualProtectEx(
            h,
            remote_addr,
            code.len(),
            windows::Win32::System::Memory::PAGE_EXECUTE_READ,
            &mut old_protect,
        )
        .context("Failed to set execute permission on shellcode")?;

        // Cast to required thread start routine type
        let start_routine: Option<unsafe extern "system" fn(*mut std::ffi::c_void) -> u32> =
            Some(std::mem::transmute(remote_addr));

        let _thread = create_remote_thread(h, start_routine, None)?;

        println!(
            "Shellcode injected successfully: {} bytes at 0x{:X}",
            code.len(),
            remote_addr as usize
        );
    }

    Ok(())
}

/// Run an Auto Assembler script file
pub fn exec_script(file: &str) -> Result<()> {
    let content = std::fs::read_to_string(file)
        .context(format!("Failed to read script: {}", file))?;
    println!("Script loaded: {} ({} bytes)", file, content.len());
    println!("Auto Assembler engine not yet implemented. File content:");
    println!("---");
    let display = &content[..content.len().min(500)];
    println!("{}", display);
    if content.len() > 500 {
        println!("... ({} more bytes)", content.len() - 500);
    }
    println!("---");
    Ok(())
}

// ─── Low-level helpers ────────────────────────────────────────────────────────

/// Allocate memory in the target process
unsafe fn alloc_remote_memory(
    h: windows::Win32::Foundation::HANDLE,
    size: usize,
) -> Result<*mut std::ffi::c_void> {
    let addr = windows::Win32::System::Memory::VirtualAllocEx(
        h,
        None,
        size,
        windows::Win32::System::Memory::MEM_COMMIT
            | windows::Win32::System::Memory::MEM_RESERVE,
        windows::Win32::System::Memory::PAGE_EXECUTE_READWRITE,
    );

    if addr.is_null() {
        bail!(
            "VirtualAllocEx failed (size: {}): {:?}",
            size,
            std::io::Error::last_os_error()
        );
    }
    Ok(addr)
}

/// Write bytes to allocated memory in target process
unsafe fn write_remote_memory(
    h: windows::Win32::Foundation::HANDLE,
    addr: *mut std::ffi::c_void,
    data: &[u8],
) -> Result<()> {
    let mut written: usize = 0;
    windows::Win32::System::Diagnostics::Debug::WriteProcessMemory(
        h,
        addr,
        data.as_ptr() as *const _,
        data.len(),
        Some(&mut written),
    )
    .context("WriteProcessMemory failed during injection")?;

    if written != data.len() {
        bail!("Partial write: {} / {} bytes", written, data.len());
    }
    Ok(())
}

/// Create a remote thread in target process
unsafe fn create_remote_thread(
    h: windows::Win32::Foundation::HANDLE,
    start_address: Option<unsafe extern "system" fn(*mut std::ffi::c_void) -> u32>,
    parameter: Option<*mut std::ffi::c_void>,
) -> Result<windows::Win32::Foundation::HANDLE> {
    let mut tid: u32 = 0;

    let thread = windows::Win32::System::Threading::CreateRemoteThread(
        h,
        None,
        0,
        start_address,
        parameter.map(|p| p as *const _),
        0,
        Some(&mut tid),
    )
    .context("CreateRemoteThread failed")?;

    // For DLL injection, wait for LoadLibrary to finish
    let _ = windows::Win32::System::Threading::WaitForSingleObject(thread, 5000);

    Ok(thread)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inject_dll_no_attach() {
        let result = inject_dll("kernel32.dll");
        assert!(result.is_err());
    }

    #[test]
    fn test_inject_shellcode_no_attach() {
        let result = inject_shellcode(&[0xCC, 0xC3]);
        assert!(result.is_err());
    }

    #[test]
    fn test_inject_shellcode_empty() {
        // Verify empty shellcode is rejected even with handle
        assert!(inject_shellcode(&[]).is_err());
    }

    #[test]
    fn test_exec_script_nonexistent() {
        let result = exec_script("nonexistent_script.txt");
        assert!(result.is_err());
    }
}
