//! Process management: enumerate, attach, info.
//!
//! Uses Windows ToolHelp32 API for enumeration and OpenProcess for attachment.
//! Reference: CE's process list in MainUnit.pas and ProcessHandler.pas

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};
use comfy_table::Table;
use windows::core::PWSTR;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModules, GetModuleFileNameExW, GetModuleInformation, MODULEINFO,
};
use windows::Win32::System::Threading::{
    IsWow64Process, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};
use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE};

/// Global attached process state
static ATTACHED: OnceLock<AttachedProcess> = OnceLock::new();

/// An attached process
#[derive(Debug, Clone)]
pub struct AttachedProcess {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub is_64bit: bool,
}

/// RAII wrapper for process HANDLE
struct ProcessHandle(HANDLE);

impl ProcessHandle {
    fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    #[allow(dead_code)]
    fn handle(&self) -> HANDLE {
        self.0
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Get the attached process (if any)
pub fn get_attached() -> Option<&'static AttachedProcess> {
    ATTACHED.get()
}

/// Get the global process handle (reopens handle each call for thread safety)
pub fn get_handle() -> Option<HANDLE> {
    let pid = get_attached()
        .map(|a| a.pid)
        .or_else(|| load_session_pid()); // cross-process persistence

    pid.and_then(|pid| unsafe {
        OpenProcess(
            PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
            false,
            pid,
        )
        .ok()
    })
}

/// Session PID file path
fn session_pid_path() -> PathBuf {
    let dir = std::env::var("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("ce"))
        .unwrap_or_else(|_| PathBuf::from("sessions"));
    let _ = std::fs::create_dir_all(&dir);
    dir.join("attached_pid.txt")
}

/// Save the attached PID to session file (for cross-process persistence)
fn save_session_pid(pid: u32) {
    let _ = std::fs::write(session_pid_path(), pid.to_string());
}

/// Load attached PID from session file (public for scan persistence)
pub fn load_session_pid() -> Option<u32> {
    let path = session_pid_path();
    if !path.exists() {
        return None;
    }
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// Clear the session PID file
pub fn clear_session_pid() {
    let path = session_pid_path();
    let _ = std::fs::remove_file(path);
}

// ─── Process listing ──────────────────────────────────────────────────────────

/// A single process info
#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub is_64bit: bool,
}

/// List all running processes, optionally filtered by name
pub fn list_processes(name_filter: Option<&str>) -> Result<()> {
    let processes = enumerate_processes()?;

    let filter_lower = name_filter.map(|n| n.to_lowercase());

    let filtered: Vec<&ProcessInfo> = if let Some(ref f) = filter_lower {
        processes
            .iter()
            .filter(|p| p.name.to_lowercase().contains(f))
            .collect()
    } else {
        processes.iter().collect()
    };

    let mut table = Table::new();
    table.set_header(vec!["PID", "Name", "Arch", "Path"]);
    table.add_rows(filtered.iter().map(|p| {
        let arch = if p.is_64bit { "x64" } else { "x86" };
        vec![
            p.pid.to_string(),
            p.name.clone(),
            arch.to_string(),
            p.path.clone(),
        ]
    }));

    println!("{}", table);
    Ok(())
}

/// Enumerate all processes via ToolHelp32
fn enumerate_processes() -> Result<Vec<ProcessInfo>> {
    // SAFETY: Windows API call, handle is properly closed via ProcessHandle RAII
    let snapshot = unsafe {
        CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            .context("CreateToolhelp32Snapshot failed")?
    };
    let _guard = ProcessHandle::new(snapshot);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut processes = Vec::new();

    // SAFETY: snapshot handle is valid, entry size is correctly set
    if unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok() {
        loop {
            let name = pwstr_to_string(&entry.szExeFile);
            if let Ok(info) = get_process_info(entry.th32ProcessID, name) {
                processes.push(info);
            }
            if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
                break;
            }
        }
    }

    Ok(processes)
}

/// Get detailed info for a single process
fn get_process_info(pid: u32, name: String) -> Result<ProcessInfo> {
    let is_64bit = is_process_64bit(pid).unwrap_or(false);
    let path = get_process_path(pid).unwrap_or_default();

    Ok(ProcessInfo {
        pid,
        name,
        path,
        is_64bit,
    })
}

/// Check if a process is 64-bit
fn is_process_64bit(pid: u32) -> Result<bool> {
    unsafe {
        let h = OpenProcess(
            PROCESS_QUERY_INFORMATION,
            false,
            pid,
        )
        .context("OpenProcess for IsWow64Process")?;
        let _guard = ProcessHandle::new(h);

        // IsWow64Process returns TRUE if process is 32-bit on 64-bit OS
        let mut wow64 = BOOL::default();
        IsWow64Process(h, &mut wow64)
            .context("IsWow64Process")?;

        // On 64-bit OS: wow64=true means 32-bit process, wow64=false means 64-bit
        // On 32-bit OS: IsWow64Process fails or returns false for all
        Ok(wow64.as_bool() == false)
    }
}

/// Get full path of a process by PID
fn get_process_path(pid: u32) -> Result<String> {
    unsafe {
        let h = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            false,
            pid,
        )?;
        let _guard = ProcessHandle::new(h);

        let mut buffer = vec![0u16; 260];
        let mut size = buffer.len() as u32;

        QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_FORMAT(0), // PROCESS_NAME_WIN32
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )?;

        Ok(String::from_utf16_lossy(&buffer[..size as usize]))
    }
}

// ─── Process attachment ───────────────────────────────────────────────────────

/// Attach to a process by PID or name
pub fn attach_process(target: &str) -> Result<()> {
    // Try to parse as PID first
    let pid: Option<u32> = target.parse().ok();

    if let Some(pid) = pid {
        attach_by_pid(pid)
    } else {
        attach_by_name(target)
    }
}

/// Attach by PID
pub fn attach_by_pid(pid: u32) -> Result<()> {
    let processes = enumerate_processes()?;
    let proc = processes
        .iter()
        .find(|p| p.pid == pid)
        .context(format!("Process with PID {} not found", pid))?;

    set_attached(proc.clone());
    println!("Attached to {} (PID: {}, {})", proc.name, proc.pid, arch_str(proc.is_64bit));
    Ok(())
}

/// Attach by name (first match)
fn attach_by_name(name: &str) -> Result<()> {
    let processes = enumerate_processes()?;
    let name_lower = name.to_lowercase();

    let matches: Vec<&ProcessInfo> = processes
        .iter()
        .filter(|p| p.name.to_lowercase().contains(&name_lower))
        .collect();

    match matches.len() {
        0 => bail!("No process matching '{}' found", name),
        1 => {
            let proc = matches[0];
            set_attached((*proc).clone());
            println!("Attached to {} (PID: {}, {})", proc.name, proc.pid, arch_str(proc.is_64bit));
        }
        _ => {
            // Multiple matches — print them and ask user to be more specific
            println!("Multiple matches for '{}':", name);
            for p in &matches {
                println!("  PID: {:6} | Name: {}", p.pid, p.name);
            }
            bail!(
                "Multiple processes match '{}'. Use PID to attach to a specific one.",
                name
            );
        }
    }

    Ok(())
}

fn set_attached(info: ProcessInfo) {
    let attached = AttachedProcess {
        pid: info.pid,
        name: info.name,
        path: info.path,
        is_64bit: info.is_64bit,
    };
    let pid = attached.pid;
    let _ = ATTACHED.set(attached);
    save_session_pid(pid);
}

// ─── Process info ─────────────────────────────────────────────────────────────

/// Show info about the currently attached process
/// Find a module's base address by name (used by Auto Assembler aobscanmodule)
pub fn find_module_base(module_name: &str) -> Result<usize> {
    let h = get_handle()
        .context("No process attached")?;

    let mut modules = vec![0u8; 1024 * std::mem::size_of::<windows::Win32::Foundation::HMODULE>()];
    let mut bytes_needed: u32 = 0;

    unsafe {
        EnumProcessModules(h, modules.as_mut_ptr() as *mut _, modules.len() as u32, &mut bytes_needed)
            .context("EnumProcessModules failed")?;
    }

    let count = (bytes_needed as usize) / std::mem::size_of::<windows::Win32::Foundation::HMODULE>();
    let hmodules: &[windows::Win32::Foundation::HMODULE] =
        unsafe { std::slice::from_raw_parts(modules.as_ptr() as *const _, count) };

    let module_lower = module_name.to_lowercase();
    for &hm in hmodules {
        let mut name_buf = [0u16; 260];
        let len = unsafe { GetModuleFileNameExW(h, hm, &mut name_buf) };
        if len == 0 { continue; }
        let path = String::from_utf16_lossy(&name_buf[..len as usize]);
        let fname = std::path::Path::new(&path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&path)
            .to_lowercase();
        if fname.contains(&module_lower) {
            return Ok(hm.0 as usize);
        }
    }
    anyhow::bail!("Module '{}' not found", module_name)
}

/// List loaded modules in the attached process
pub fn list_modules(name_filter: Option<&str>) -> Result<()> {
    let h = get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let mut modules = vec![0u8; 1024 * std::mem::size_of::<windows::Win32::Foundation::HMODULE>()];
    let mut bytes_needed: u32 = 0;

    unsafe {
        EnumProcessModules(
            h,
            modules.as_mut_ptr() as *mut _,
            modules.len() as u32,
            &mut bytes_needed,
        )
        .context("EnumProcessModules failed")?;
    }

    let count = (bytes_needed as usize) / std::mem::size_of::<windows::Win32::Foundation::HMODULE>();
    if count == 0 {
        println!("No modules found.");
        return Ok(());
    }

    let mut table = comfy_table::Table::new();
    table.set_header(vec!["Base Address", "Size", "Path"]);

    let hmodules: &[windows::Win32::Foundation::HMODULE] =
        unsafe { std::slice::from_raw_parts(modules.as_ptr() as *const _, count) };

    for &hm in hmodules.iter().take(500) {
        let mut name_buf = [0u16; 260];
        let len = unsafe {
            GetModuleFileNameExW(h, hm, &mut name_buf)
        };
        if len == 0 { continue; }
        let path = String::from_utf16_lossy(&name_buf[..len as usize]);

        // Name filter
        if let Some(f) = name_filter {
            let fname = std::path::Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&path)
                .to_lowercase();
            if !fname.contains(&f.to_lowercase()) {
                continue;
            }
        }

        let mut mi: MODULEINFO = unsafe { std::mem::zeroed() };
        unsafe {
            let _ = GetModuleInformation(h, hm, &mut mi, std::mem::size_of::<MODULEINFO>() as u32);
        }

        table.add_row(vec![
            format!("0x{:X}", hm.0 as usize),
            format!("{}", mi.SizeOfImage),
            path,
        ]);
    }

    println!("{}", table);
    println!("Total: {} modules", count.min(500));
    Ok(())
}

/// Raw module enumeration — returns (name, base, size) for all modules
pub fn list_modules_raw() -> Result<Vec<(String, usize, usize)>> {
    use windows::Win32::System::ProcessStatus::{EnumProcessModules, GetModuleFileNameExW, GetModuleInformation, MODULEINFO};

    let h = get_handle()
        .context("No process attached. Use 'attach PID' first.")?;

    let mut modules = vec![0u8; 1024 * std::mem::size_of::<windows::Win32::Foundation::HMODULE>()];
    let mut bytes_needed: u32 = 0;

    unsafe {
        EnumProcessModules(
            h,
            modules.as_mut_ptr() as *mut _,
            modules.len() as u32,
            &mut bytes_needed,
        )
        .context("EnumProcessModules failed")?;
    }

    let count = (bytes_needed as usize) / std::mem::size_of::<windows::Win32::Foundation::HMODULE>();
    let hmodules: &[windows::Win32::Foundation::HMODULE] =
        unsafe { std::slice::from_raw_parts(modules.as_ptr() as *const _, count) };

    let mut result = Vec::with_capacity(count);
    for &hm in hmodules.iter().take(500) {
        let mut name_buf = [0u16; 260];
        let len = unsafe { GetModuleFileNameExW(h, hm, &mut name_buf) };
        if len == 0 { continue; }
        let path = String::from_utf16_lossy(&name_buf[..len as usize]);
        let base = hm.0 as usize;

        let mut mi: MODULEINFO = unsafe { std::mem::zeroed() };
        unsafe {
            let _ = GetModuleInformation(h, hm, &mut mi, std::mem::size_of::<MODULEINFO>() as u32);
        }
        result.push((path, base, mi.SizeOfImage as usize));
    }
    Ok(result)
}

pub fn show_info() -> Result<()> {
    let attached = get_attached().context("No process attached. Use 'attach PID' first.")?;

    println!("Attached Process:");
    println!("  PID:    {}", attached.pid);
    println!("  Name:   {}", attached.name);
    println!("  Path:   {}", attached.path);
    println!("  Arch:   {}", arch_str(attached.is_64bit));
    println!("  PtrSz:  {} bytes", if attached.is_64bit { 8 } else { 4 });

    Ok(())
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn arch_str(is_64bit: bool) -> &'static str {
    if is_64bit { "x64" } else { "x86" }
}

fn pwstr_to_string(wide: &[u16]) -> String {
    let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    let slice = &wide[..len];
    OsString::from_wide(slice)
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pwstr_to_string() {
        let input: Vec<u16> = vec![
            't' as u16, 'e' as u16, 's' as u16, 't' as u16,
            '.' as u16, 'e' as u16, 'x' as u16, 'e' as u16,
            0,
        ];
        assert_eq!(pwstr_to_string(&input), "test.exe");
    }

    #[test]
    fn test_pwstr_to_string_empty() {
        assert_eq!(pwstr_to_string(&[0]), "");
    }

    #[test]
    fn test_pwstr_to_string_no_null() {
        let input: Vec<u16> = vec!['a' as u16, 'b' as u16];
        assert_eq!(pwstr_to_string(&input), "ab");
    }

    #[test]
    fn test_enumerate_processes() {
        // Must return at least some processes
        let procs = enumerate_processes();
        assert!(procs.is_ok());
        let procs = procs.unwrap();
        assert!(!procs.is_empty(), "Should find at least our own process");

        // Our own process should be in the list
        let our_pid = std::process::id();
        let found_self = procs.iter().any(|p| p.pid == our_pid);
        assert!(found_self, "Should find our own PID in process list");
    }

    #[test]
    fn test_list_processes_no_filter() {
        let result = list_processes(None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_attach_invalid_pid() {
        // Use an impossible PID to ensure lookup failure
        let result = attach_by_pid(0xFFFF_FFFF);
        assert!(result.is_err());
    }
}
