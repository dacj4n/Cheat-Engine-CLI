use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, BOOL, FILETIME, HANDLE, HMODULE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModules, GetModuleFileNameExW, GetModuleInformation, MODULEINFO,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, IsWow64Process, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};

use crate::engine::backend::{
    AddressRange, AttachedProcess, BackendModule, MemoryProtection, MemoryRegion, ProcessBackend,
    ProcessInfo, ProcessProvider, ProtectionRegion, ReadOutcome, RemoteAllocation, TargetIdentity,
    WriteOutcome,
};

#[derive(Debug, Default)]
pub struct WindowsProcessProvider;

impl ProcessProvider for WindowsProcessProvider {
    fn processes(&self) -> Result<Vec<ProcessInfo>> {
        enumerate_processes()
    }

    fn open(&self, pid: u32) -> Result<Arc<dyn ProcessBackend>> {
        let info = enumerate_processes()?
            .into_iter()
            .find(|process| process.pid == pid)
            .with_context(|| format!("Process with PID {pid} not found"))?;
        let raw = unsafe {
            // SAFETY: PID comes from the OS process snapshot. The returned handle is
            // immediately transferred to OwnedHandle and closed exactly once.
            OpenProcess(PROCESS_QUERY_INFORMATION, false, pid)
        }
        .with_context(|| format!("Failed to open process {pid}"))?;
        let handle = Arc::new(OwnedHandle::new(raw));
        let identity = TargetIdentity {
            pid,
            creation_time: process_creation_time(handle.raw())?,
            normalized_image_path: info.path.replace('/', "\\").to_ascii_lowercase(),
            is_64bit: info.is_64bit,
            pointer_width: if info.is_64bit { 8 } else { 4 },
        };
        Ok(Arc::new(WindowsLocalBackend {
            info: AttachedProcess {
                pid,
                name: info.name,
                path: info.path,
                is_64bit: info.is_64bit,
            },
            identity,
            query_handle: handle,
            read_handle: Mutex::new(None),
            write_handle: Mutex::new(None),
        }))
    }
}

pub(super) struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub(super) fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub(super) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl std::fmt::Debug for OwnedHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("OwnedHandle")
            .field(&(self.0 .0 as usize))
            .finish()
    }
}

// Windows process and snapshot handles can be used from another thread while
// the Arc/owner keeps the underlying handle alive.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            // SAFETY: OwnedHandle has unique ownership of a valid non-null handle
            // returned by a Windows API and Drop runs exactly once.
            let _ = CloseHandle(self.0);
        }
    }
}

#[derive(Debug)]
pub(super) struct WindowsLocalBackend {
    pub(super) info: AttachedProcess,
    pub(super) identity: TargetIdentity,
    query_handle: Arc<OwnedHandle>,
    read_handle: Mutex<Option<Arc<OwnedHandle>>>,
    write_handle: Mutex<Option<Arc<OwnedHandle>>>,
}

impl WindowsLocalBackend {
    fn cached_handle(
        &self,
        cache: &Mutex<Option<Arc<OwnedHandle>>>,
        access: windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS,
        operation: &str,
    ) -> Result<Arc<OwnedHandle>> {
        let mut cached = cache
            .lock()
            .map_err(|_| anyhow::anyhow!("{operation} handle cache lock is poisoned"))?;
        if let Some(handle) = cached.as_ref() {
            return Ok(Arc::clone(handle));
        }
        let raw = unsafe {
            // SAFETY: PID is part of the immutable target identity and ownership of
            // the returned handle is immediately transferred to OwnedHandle.
            OpenProcess(access, false, self.identity.pid)
        }
        .with_context(|| {
            format!(
                "Failed to open process {} for {operation}",
                self.identity.pid
            )
        })?;
        let handle = Arc::new(OwnedHandle::new(raw));
        let creation_time = process_creation_time(handle.raw())?;
        if creation_time != self.identity.creation_time {
            anyhow::bail!(
                "Process identity changed for PID {} while opening {operation} handle",
                self.identity.pid
            );
        }
        *cached = Some(Arc::clone(&handle));
        Ok(handle)
    }

    fn read_handle(&self) -> Result<Arc<OwnedHandle>> {
        self.cached_handle(
            &self.read_handle,
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            "read",
        )
    }

    fn write_handle(&self) -> Result<Arc<OwnedHandle>> {
        self.cached_handle(
            &self.write_handle,
            PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE,
            "write",
        )
    }
}

impl ProcessBackend for WindowsLocalBackend {
    fn info(&self) -> &AttachedProcess {
        &self.info
    }

    fn identity(&self) -> TargetIdentity {
        self.identity.clone()
    }

    fn modules(&self) -> Result<Vec<BackendModule>> {
        let operation_handle = self.read_handle()?;
        let handle = operation_handle.raw();
        let modules = enumerate_module_handles(handle)?;
        let mut result = Vec::with_capacity(modules.len());
        for module in modules {
            let mut name_buffer = [0u16; 260];
            let length = unsafe {
                // SAFETY: handle and module are valid for the attached target and
                // name_buffer is writable for its full declared length.
                GetModuleFileNameExW(handle, module, &mut name_buffer)
            };
            if length == 0 {
                continue;
            }
            let path = String::from_utf16_lossy(&name_buffer[..length as usize]);
            let mut info = MODULEINFO::default();
            unsafe {
                // SAFETY: info points to initialized writable storage of the size
                // supplied to the Windows API.
                GetModuleInformation(
                    handle,
                    module,
                    &mut info,
                    std::mem::size_of::<MODULEINFO>() as u32,
                )
            }
            .context("GetModuleInformation failed")?;
            result.push(BackendModule {
                path,
                base: module.0 as usize as u64,
                size: u64::from(info.SizeOfImage),
            });
        }
        Ok(result)
    }

    fn regions(&self, range: Option<AddressRange>) -> Result<Vec<MemoryRegion>> {
        use windows::Win32::System::Memory::{
            VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_MAPPED, PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
            PAGE_WRITECOPY,
        };

        let maximum = if self.info.is_64bit {
            0x0000_8000_0000_0000u64
        } else {
            0x1_0000_0000u64
        };
        let requested = range.unwrap_or(AddressRange {
            start: 0,
            end: maximum,
        });
        let mut address = requested.start;
        let mut regions = Vec::new();
        while address < requested.end && address < maximum {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            let query_address =
                usize::try_from(address).context("Region address exceeds host range")?;
            let queried = unsafe {
                // SAFETY: handle is live and info is writable storage of the exact
                // size passed to VirtualQueryEx.
                VirtualQueryEx(
                    self.query_handle.raw(),
                    Some(query_address as *const _),
                    &mut info,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if queried == 0 {
                address = address.saturating_add(0x10000);
                continue;
            }

            let base = info.BaseAddress as usize as u64;
            let end = base.saturating_add(info.RegionSize as u64);
            let protection = info.Protect.0;
            let readable = matches!(
                protection,
                value if value == PAGE_READONLY.0
                    || value == PAGE_READWRITE.0
                    || value == PAGE_WRITECOPY.0
                    || value == PAGE_EXECUTE_READ.0
                    || value == PAGE_EXECUTE_READWRITE.0
            );
            let committed_or_mapped =
                (info.State.0 & MEM_COMMIT.0) != 0 || (info.State.0 & MEM_MAPPED.0) != 0;
            let inaccessible =
                (protection & PAGE_GUARD.0) != 0 || (protection & PAGE_NOACCESS.0) != 0;
            if committed_or_mapped && readable && !inaccessible {
                let start = base.max(requested.start);
                let end = end.min(requested.end);
                if start < end {
                    regions.push(MemoryRegion { start, end });
                }
            }
            address = end.max(address.saturating_add(1));
        }
        Ok(regions)
    }

    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<ReadOutcome> {
        use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;

        if buffer.is_empty() {
            return Ok(ReadOutcome {
                requested: 0,
                actual: 0,
            });
        }
        let address = usize::try_from(address).context("Read address exceeds host range")?;
        let handle = self.read_handle()?;
        let mut actual = 0usize;
        let result = unsafe {
            // SAFETY: buffer is valid for writes of buffer.len(), the target handle
            // remains live through self, and the remote address is never dereferenced locally.
            ReadProcessMemory(
                handle.raw(),
                address as *const _,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                Some(&mut actual),
            )
        };
        if let Err(error) = result {
            if actual == 0 {
                return Err(error)
                    .with_context(|| format!("ReadProcessMemory failed at 0x{address:X}"));
            }
        }
        Ok(ReadOutcome {
            requested: buffer.len(),
            actual,
        })
    }

    fn write(&self, address: u64, bytes: &[u8]) -> Result<WriteOutcome> {
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;

        if bytes.is_empty() {
            return Ok(WriteOutcome {
                requested: 0,
                actual: 0,
            });
        }
        let address = usize::try_from(address).context("Write address exceeds host range")?;
        let handle = self.write_handle()?;
        let mut actual = 0usize;
        let result = unsafe {
            // SAFETY: bytes is readable for its full length, the target handle stays
            // live through self, and the remote address is not dereferenced locally.
            WriteProcessMemory(
                handle.raw(),
                address as *const _,
                bytes.as_ptr().cast(),
                bytes.len(),
                Some(&mut actual),
            )
        };
        if let Err(error) = result {
            if actual == 0 {
                return Err(error)
                    .with_context(|| format!("WriteProcessMemory failed at 0x{address:X}"));
            }
        }
        Ok(WriteOutcome {
            requested: bytes.len(),
            actual,
        })
    }

    fn protection_regions(&self, address: u64, size: usize) -> Result<Vec<ProtectionRegion>> {
        use windows::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION};

        if size == 0 {
            anyhow::bail!("Protection query size must be greater than zero");
        }
        let end = address
            .checked_add(u64::try_from(size)?)
            .context("Protection query range overflow")?;
        let mut cursor = address;
        let mut regions = Vec::new();
        while cursor < end {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            let queried = unsafe {
                // SAFETY: query_handle is live and info is writable for the exact size supplied.
                VirtualQueryEx(
                    self.query_handle.raw(),
                    Some(usize::try_from(cursor)? as *const _),
                    &mut info,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if queried == 0 {
                anyhow::bail!("VirtualQueryEx failed at 0x{cursor:X}");
            }
            let base = info.BaseAddress as usize as u64;
            let region_end = base
                .checked_add(u64::try_from(info.RegionSize)?)
                .context("Protection region overflow")?;
            let start = cursor.max(base);
            let clipped_end = end.min(region_end);
            if clipped_end <= start {
                anyhow::bail!("VirtualQueryEx returned a non-advancing region at 0x{cursor:X}");
            }
            regions.push(ProtectionRegion {
                start,
                size: clipped_end - start,
                protection: MemoryProtection(info.Protect.0),
            });
            cursor = clipped_end;
        }
        Ok(regions)
    }

    fn protect(
        &self,
        address: u64,
        size: usize,
        protection: MemoryProtection,
    ) -> Result<MemoryProtection> {
        use windows::Win32::System::Memory::{VirtualProtectEx, PAGE_PROTECTION_FLAGS};

        if size == 0 {
            anyhow::bail!("Protection size must be greater than zero");
        }
        let handle = self.write_handle()?;
        let mut previous = PAGE_PROTECTION_FLAGS::default();
        unsafe {
            // SAFETY: the process handle includes VM_OPERATION; the remote range is never
            // dereferenced locally and previous points to valid writable storage.
            VirtualProtectEx(
                handle.raw(),
                usize::try_from(address)? as *const _,
                size,
                PAGE_PROTECTION_FLAGS(protection.0),
                &mut previous,
            )
        }
        .with_context(|| format!("VirtualProtectEx failed at 0x{address:X}"))?;
        Ok(MemoryProtection(previous.0))
    }

    fn flush_instruction_cache(&self, address: u64, size: usize) -> Result<()> {
        use windows::Win32::System::Diagnostics::Debug::FlushInstructionCache;

        let handle = self.write_handle()?;
        unsafe {
            // SAFETY: the handle targets the attached process and the address is only passed
            // to the OS as a remote cache range.
            FlushInstructionCache(
                handle.raw(),
                Some(usize::try_from(address)? as *const _),
                size,
            )
        }
        .with_context(|| format!("FlushInstructionCache failed at 0x{address:X}"))
    }

    fn allocate_near(&self, near: u64, size: usize) -> Result<RemoteAllocation> {
        use windows::Win32::System::Memory::{
            VirtualAllocEx, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE,
        };

        if size == 0 {
            anyhow::bail!("Remote allocation size must be greater than zero");
        }
        let operation_handle = self.write_handle()?;
        let handle = operation_handle.raw();
        let granularity = 0x1_0000u64;
        let near = near & !(granularity - 1);
        let maximum = if self.info.is_64bit {
            0x0000_7FFF_FFFF_0000u64
        } else {
            0xFFFF_0000u64
        };
        let distance_limit = 0x7FFF_0000u64;
        let mut distance = granularity;
        while distance <= distance_limit {
            for candidate in [near.checked_add(distance), near.checked_sub(distance)]
                .into_iter()
                .flatten()
            {
                if candidate > maximum {
                    continue;
                }
                let allocated = unsafe {
                    // SAFETY: handle is a live PROCESS_VM_OPERATION handle. The
                    // requested address is page-aligned by VirtualAllocEx and the
                    // returned region is owned by the target until free_allocation.
                    VirtualAllocEx(
                        handle,
                        Some(candidate as usize as *const _),
                        size,
                        MEM_RESERVE | MEM_COMMIT,
                        PAGE_READWRITE,
                    )
                };
                if !allocated.is_null() {
                    let address = allocated as usize as u64;
                    if address.abs_diff(near) <= distance_limit {
                        return Ok(RemoteAllocation { address, size });
                    }
                    unsafe {
                        use windows::Win32::System::Memory::{VirtualFreeEx, MEM_RELEASE};
                        // SAFETY: allocated was returned by VirtualAllocEx above.
                        let _ = VirtualFreeEx(handle, allocated, 0, MEM_RELEASE);
                    }
                }
            }
            distance = distance.saturating_add(granularity);
        }
        anyhow::bail!("Could not allocate target memory within ±2 GiB of 0x{near:X}")
    }

    fn free_allocation(&self, allocation: RemoteAllocation) -> Result<()> {
        use windows::Win32::System::Memory::{VirtualFreeEx, MEM_RELEASE};
        let operation_handle = self.write_handle()?;
        let released = unsafe {
            // SAFETY: callers may only pass a whole allocation returned by
            // allocate_near; MEM_RELEASE requires size zero.
            VirtualFreeEx(
                operation_handle.raw(),
                allocation.address as usize as *mut _,
                0,
                MEM_RELEASE,
            )
        };
        released.context(format!(
            "VirtualFreeEx failed for allocation at 0x{:X}",
            allocation.address
        ))
    }

    fn debug_backend(&self) -> Option<&dyn crate::engine::debug::DebugBackend> {
        Some(self)
    }
}

fn enumerate_processes() -> Result<Vec<ProcessInfo>> {
    let snapshot = unsafe {
        // SAFETY: flags and process id follow the ToolHelp API contract; the
        // resulting handle is immediately owned by OwnedHandle.
        CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    }
    .context("CreateToolhelp32Snapshot failed")?;
    let snapshot = OwnedHandle::new(snapshot);
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut processes = Vec::new();
    if unsafe {
        // SAFETY: snapshot is live and entry declares its exact structure size.
        Process32FirstW(snapshot.raw(), &mut entry)
    }
    .is_ok()
    {
        loop {
            let name = wide_string(&entry.szExeFile);
            processes.push(process_info(entry.th32ProcessID, name));
            if unsafe {
                // SAFETY: same live snapshot and correctly sized writable entry.
                Process32NextW(snapshot.raw(), &mut entry)
            }
            .is_err()
            {
                break;
            }
        }
    }
    Ok(processes)
}

pub fn process_exists(pid: u32) -> Result<bool> {
    let snapshot = unsafe {
        // SAFETY: flags and process id follow the ToolHelp API contract; the
        // resulting handle is immediately owned by OwnedHandle.
        CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    }
    .context("CreateToolhelp32Snapshot failed")?;
    let snapshot = OwnedHandle::new(snapshot);
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe {
        // SAFETY: snapshot is live and entry declares its exact structure size.
        Process32FirstW(snapshot.raw(), &mut entry)
    }
    .is_err()
    {
        return Ok(false);
    }
    loop {
        if entry.th32ProcessID == pid {
            return Ok(true);
        }
        if unsafe {
            // SAFETY: same live snapshot and correctly sized writable entry.
            Process32NextW(snapshot.raw(), &mut entry)
        }
        .is_err()
        {
            return Ok(false);
        }
    }
}

fn process_info(pid: u32, name: String) -> ProcessInfo {
    ProcessInfo {
        pid,
        name,
        path: process_path(pid).unwrap_or_default(),
        is_64bit: process_is_64bit(pid).unwrap_or(false),
    }
}

fn process_is_64bit(pid: u32) -> Result<bool> {
    let handle = unsafe {
        // SAFETY: handle ownership is transferred immediately to OwnedHandle.
        OpenProcess(PROCESS_QUERY_INFORMATION, false, pid)
    }
    .context("OpenProcess for IsWow64Process")?;
    let handle = OwnedHandle::new(handle);
    let mut wow64 = BOOL::default();
    unsafe {
        // SAFETY: handle is live and wow64 is valid writable storage.
        IsWow64Process(handle.raw(), &mut wow64)
    }
    .context("IsWow64Process")?;
    Ok(!wow64.as_bool())
}

fn process_path(pid: u32) -> Result<String> {
    let handle = unsafe {
        // SAFETY: handle ownership is transferred immediately to OwnedHandle.
        OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
    }?;
    let handle = OwnedHandle::new(handle);
    let mut buffer = vec![0u16; 32_768];
    let mut size = buffer.len() as u32;
    unsafe {
        // SAFETY: buffer and size satisfy QueryFullProcessImageNameW's writable
        // output contract and the process handle remains live.
        QueryFullProcessImageNameW(
            handle.raw(),
            PROCESS_NAME_FORMAT(0),
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )
    }?;
    Ok(String::from_utf16_lossy(&buffer[..size as usize]))
}

fn process_creation_time(handle: HANDLE) -> Result<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        // SAFETY: all FILETIME pointers refer to valid writable storage and the
        // process handle remains live for the call.
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
    }
    .context("GetProcessTimes failed")?;
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

fn enumerate_module_handles(handle: HANDLE) -> Result<Vec<HMODULE>> {
    let module_size = std::mem::size_of::<HMODULE>();
    let mut capacity = 256usize;
    loop {
        let mut modules = vec![HMODULE::default(); capacity];
        let buffer_bytes = modules
            .len()
            .checked_mul(module_size)
            .context("Module buffer size overflow")?;
        let buffer_bytes =
            u32::try_from(buffer_bytes).context("Module buffer exceeds Windows API limit")?;
        let mut needed = 0u32;
        unsafe {
            // SAFETY: modules is writable for buffer_bytes and needed is valid
            // writable storage; handle remains live for the call.
            EnumProcessModules(handle, modules.as_mut_ptr(), buffer_bytes, &mut needed)
        }
        .context("EnumProcessModules failed")?;
        if needed <= buffer_bytes {
            modules.truncate(needed as usize / module_size);
            return Ok(modules);
        }
        capacity = (needed as usize)
            .div_ceil(module_size)
            .max(capacity.saturating_mul(2));
    }
}

fn wide_string(wide: &[u16]) -> String {
    let length = wide
        .iter()
        .position(|value| *value == 0)
        .unwrap_or(wide.len());
    OsString::from_wide(&wide[..length])
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_finds_current_process() {
        let processes = WindowsProcessProvider.processes().unwrap();
        assert!(processes
            .iter()
            .any(|process| process.pid == std::process::id()));
    }

    #[test]
    fn wide_strings_stop_at_nul() {
        assert_eq!(wide_string(&['a' as u16, 'b' as u16, 0, 'c' as u16]), "ab");
        assert_eq!(wide_string(&[0]), "");
    }
}
