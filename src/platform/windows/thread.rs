//! Windows thread enumeration and context capture for debugger sessions.

use std::mem::size_of;
use std::sync::Arc;

use anyhow::{Context, Result};
use windows::Win32::Foundation::ERROR_INVALID_PARAMETER;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows::Win32::System::Threading::{
    GetExitCodeThread, OpenThread, ResumeThread, SuspendThread, THREAD_GET_CONTEXT,
    THREAD_QUERY_INFORMATION, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
};

use crate::engine::debug::{
    DebugBackend, HardwareWatchpointAccess, ThreadArchitecture, ThreadBackend, ThreadContext,
    ThreadHardwareWatchpoint,
};

use super::backend::{OwnedHandle, WindowsLocalBackend};

#[derive(Debug)]
struct WindowsThreadBackend {
    id: u32,
    architecture: ThreadArchitecture,
    handle: OwnedHandle,
}

impl ThreadBackend for WindowsThreadBackend {
    fn id(&self) -> u32 {
        self.id
    }

    fn architecture(&self) -> ThreadArchitecture {
        self.architecture
    }

    fn suspend(&self) -> Result<u32> {
        let previous = unsafe {
            // SAFETY: handle is a live thread handle with THREAD_SUSPEND_RESUME.
            SuspendThread(self.handle.raw())
        };
        if previous == u32::MAX {
            return Err(windows::core::Error::from_win32())
                .with_context(|| format!("SuspendThread failed for thread {}", self.id));
        }
        Ok(previous)
    }

    fn resume(&self) -> Result<u32> {
        let previous = unsafe {
            // SAFETY: handle is a live thread handle with THREAD_SUSPEND_RESUME.
            ResumeThread(self.handle.raw())
        };
        if previous == u32::MAX {
            return Err(windows::core::Error::from_win32())
                .with_context(|| format!("ResumeThread failed for thread {}", self.id));
        }
        Ok(previous)
    }

    fn context(&self) -> Result<ThreadContext> {
        read_context(self)
    }

    fn set_trap_flag(&self, enabled: bool) -> Result<bool> {
        set_trap_flag(self, enabled)
    }

    fn is_alive(&self) -> Result<bool> {
        let mut exit_code = 0;
        unsafe {
            // SAFETY: exit_code is writable and the handle has query rights.
            GetExitCodeThread(self.handle.raw(), &mut exit_code)
        }
        .with_context(|| format!("GetExitCodeThread failed for thread {}", self.id))?;
        Ok(exit_code == 259) // STILL_ACTIVE
    }

    fn install_hardware_watchpoint(
        &self,
        address: u64,
        access: HardwareWatchpointAccess,
        size: u8,
    ) -> Result<ThreadHardwareWatchpoint> {
        super::hardware_watchpoint::install(
            self.id,
            self.handle.raw(),
            self.architecture,
            address,
            access,
            size,
        )
    }

    fn remove_hardware_watchpoint(&self, watchpoint: &ThreadHardwareWatchpoint) -> Result<()> {
        if watchpoint.thread_id != self.id {
            anyhow::bail!(
                "Hardware watchpoint belongs to thread {}, not thread {}",
                watchpoint.thread_id,
                self.id
            );
        }
        super::hardware_watchpoint::remove(self.handle.raw(), self.architecture, watchpoint)
    }

    fn take_hardware_watchpoint_hit(
        &self,
        watchpoint: &ThreadHardwareWatchpoint,
    ) -> Result<Option<ThreadContext>> {
        if watchpoint.thread_id != self.id {
            anyhow::bail!(
                "Hardware watchpoint belongs to thread {}, not thread {}",
                watchpoint.thread_id,
                self.id
            );
        }
        let context = read_context(self)?;
        if context.dr6 & (1u64 << watchpoint.slot) == 0 {
            return Ok(None);
        }
        super::hardware_watchpoint::clear_hit(
            self.handle.raw(),
            self.architecture,
            watchpoint.slot,
        )?;
        Ok(Some(context))
    }
}

impl DebugBackend for WindowsLocalBackend {
    fn threads(&self) -> Result<Vec<Arc<dyn ThreadBackend>>> {
        let snapshot = unsafe {
            // SAFETY: flags request a system thread snapshot and the returned handle
            // is immediately transferred to OwnedHandle.
            CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
        }
        .context("Failed to create thread snapshot")?;
        let snapshot = OwnedHandle::new(snapshot);
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        unsafe {
            // SAFETY: entry has the required size and writable storage.
            Thread32First(snapshot.raw(), &mut entry)
        }
        .context("Thread snapshot contains no readable entries")?;

        let architecture = if self.info.is_64bit {
            ThreadArchitecture::X64
        } else {
            ThreadArchitecture::X86
        };
        let mut result: Vec<Arc<dyn ThreadBackend>> = Vec::new();
        loop {
            if entry.th32OwnerProcessID == self.identity.pid {
                let handle = match unsafe {
                    // SAFETY: the thread ID came from the current OS snapshot.
                    OpenThread(
                        THREAD_SUSPEND_RESUME
                            | THREAD_GET_CONTEXT
                            | THREAD_SET_CONTEXT
                            | THREAD_QUERY_INFORMATION,
                        false,
                        entry.th32ThreadID,
                    )
                } {
                    Ok(handle) => Some(handle),
                    Err(error)
                        if error.code()
                            == windows::core::HRESULT::from_win32(ERROR_INVALID_PARAMETER.0) =>
                    {
                        // The thread exited between the Toolhelp snapshot and OpenThread.
                        None
                    }
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("Failed to open thread {}", entry.th32ThreadID)
                        });
                    }
                };
                if let Some(handle) = handle {
                    result.push(Arc::new(WindowsThreadBackend {
                        id: entry.th32ThreadID,
                        architecture,
                        handle: OwnedHandle::new(handle),
                    }));
                }
            }
            if unsafe {
                // SAFETY: snapshot and entry remain valid for the enumeration.
                Thread32Next(snapshot.raw(), &mut entry)
            }
            .is_err()
            {
                break;
            }
        }
        Ok(result)
    }

    fn attach_session(&self) -> Result<Arc<dyn crate::engine::debug::DebugSessionBackend>> {
        let architecture = if self.info.is_64bit {
            ThreadArchitecture::X64
        } else {
            ThreadArchitecture::X86
        };
        super::debug_loop::WindowsDebugSessionBackend::attach(self.identity.pid, architecture)
            .map(|backend| backend as Arc<dyn crate::engine::debug::DebugSessionBackend>)
    }
}

#[cfg(target_arch = "x86_64")]
fn read_context(thread: &WindowsThreadBackend) -> Result<ThreadContext> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, Wow64GetThreadContext, CONTEXT, CONTEXT_ALL_AMD64, WOW64_CONTEXT,
        WOW64_CONTEXT_ALL,
    };

    match thread.architecture {
        ThreadArchitecture::X64 => {
            // Windows requires AMD64 CONTEXT buffers to be 16-byte aligned.
            // windows-rs models the C fields but the generated type itself is
            // only naturally 8-byte aligned, so enforce the ABI requirement.
            #[repr(align(16))]
            struct AlignedContext(CONTEXT);
            let mut context = AlignedContext(CONTEXT {
                ContextFlags: CONTEXT_ALL_AMD64,
                ..Default::default()
            });
            unsafe {
                // SAFETY: the caller owns a suspension for this thread and context
                // is initialized writable storage with the requested flags.
                GetThreadContext(thread.handle.raw(), &mut context.0)
            }
            .with_context(|| format!("GetThreadContext failed for thread {}", thread.id))?;
            let context = context.0;
            Ok(ThreadContext {
                architecture: ThreadArchitecture::X64,
                instruction_pointer: context.Rip,
                stack_pointer: context.Rsp,
                frame_pointer: context.Rbp,
                flags: u64::from(context.EFlags),
                rax: context.Rax,
                rbx: context.Rbx,
                rcx: context.Rcx,
                rdx: context.Rdx,
                rsi: context.Rsi,
                rdi: context.Rdi,
                r8: context.R8,
                r9: context.R9,
                r10: context.R10,
                r11: context.R11,
                r12: context.R12,
                r13: context.R13,
                r14: context.R14,
                r15: context.R15,
                dr0: context.Dr0,
                dr1: context.Dr1,
                dr2: context.Dr2,
                dr3: context.Dr3,
                dr6: context.Dr6,
                dr7: context.Dr7,
            })
        }
        ThreadArchitecture::X86 => {
            let mut context = WOW64_CONTEXT {
                ContextFlags: WOW64_CONTEXT_ALL,
                ..Default::default()
            };
            unsafe {
                // SAFETY: the target is WOW64, the thread is suspended, and context
                // is initialized writable storage with WOW64 flags.
                Wow64GetThreadContext(thread.handle.raw(), &mut context)
            }
            .with_context(|| format!("Wow64GetThreadContext failed for thread {}", thread.id))?;
            Ok(ThreadContext {
                architecture: ThreadArchitecture::X86,
                instruction_pointer: u64::from(context.Eip),
                stack_pointer: u64::from(context.Esp),
                frame_pointer: u64::from(context.Ebp),
                flags: u64::from(context.EFlags),
                rax: u64::from(context.Eax),
                rbx: u64::from(context.Ebx),
                rcx: u64::from(context.Ecx),
                rdx: u64::from(context.Edx),
                rsi: u64::from(context.Esi),
                rdi: u64::from(context.Edi),
                r8: 0,
                r9: 0,
                r10: 0,
                r11: 0,
                r12: 0,
                r13: 0,
                r14: 0,
                r15: 0,
                dr0: u64::from(context.Dr0),
                dr1: u64::from(context.Dr1),
                dr2: u64::from(context.Dr2),
                dr3: u64::from(context.Dr3),
                dr6: u64::from(context.Dr6),
                dr7: u64::from(context.Dr7),
            })
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn set_trap_flag(thread: &WindowsThreadBackend, enabled: bool) -> Result<bool> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, SetThreadContext, Wow64GetThreadContext, Wow64SetThreadContext, CONTEXT,
        CONTEXT_CONTROL_AMD64, WOW64_CONTEXT, WOW64_CONTEXT_CONTROL,
    };

    const TRAP_FLAG: u32 = 0x100;
    match thread.architecture {
        ThreadArchitecture::X64 => {
            #[repr(align(16))]
            struct AlignedContext(CONTEXT);
            let mut context = AlignedContext(CONTEXT {
                ContextFlags: CONTEXT_CONTROL_AMD64,
                ..Default::default()
            });
            unsafe { GetThreadContext(thread.handle.raw(), &mut context.0) }
                .with_context(|| format!("GetThreadContext failed for thread {}", thread.id))?;
            let previous = context.0.EFlags & TRAP_FLAG != 0;
            if enabled {
                context.0.EFlags |= TRAP_FLAG;
            } else {
                context.0.EFlags &= !TRAP_FLAG;
            }
            unsafe { SetThreadContext(thread.handle.raw(), &context.0) }
                .with_context(|| format!("SetThreadContext failed for thread {}", thread.id))?;
            Ok(previous)
        }
        ThreadArchitecture::X86 => {
            let mut context = WOW64_CONTEXT {
                ContextFlags: WOW64_CONTEXT_CONTROL,
                ..Default::default()
            };
            unsafe { Wow64GetThreadContext(thread.handle.raw(), &mut context) }.with_context(
                || format!("Wow64GetThreadContext failed for thread {}", thread.id),
            )?;
            let previous = context.EFlags & TRAP_FLAG != 0;
            if enabled {
                context.EFlags |= TRAP_FLAG;
            } else {
                context.EFlags &= !TRAP_FLAG;
            }
            unsafe { Wow64SetThreadContext(thread.handle.raw(), &context) }.with_context(|| {
                format!("Wow64SetThreadContext failed for thread {}", thread.id)
            })?;
            Ok(previous)
        }
    }
}

#[cfg(target_arch = "x86")]
fn read_context(thread: &WindowsThreadBackend) -> Result<ThreadContext> {
    use windows::Win32::System::Diagnostics::Debug::{GetThreadContext, CONTEXT, CONTEXT_ALL_X86};

    let mut context = CONTEXT {
        ContextFlags: CONTEXT_ALL_X86,
        ..Default::default()
    };
    unsafe {
        // SAFETY: a 32-bit build can only open a supported x86 target here; the
        // caller owns a suspension and context is valid writable storage.
        GetThreadContext(thread.handle.raw(), &mut context)
    }
    .with_context(|| format!("GetThreadContext failed for thread {}", thread.id))?;
    Ok(ThreadContext {
        architecture: ThreadArchitecture::X86,
        instruction_pointer: u64::from(context.Eip),
        stack_pointer: u64::from(context.Esp),
        frame_pointer: u64::from(context.Ebp),
        flags: u64::from(context.EFlags),
        rax: u64::from(context.Eax),
        rbx: u64::from(context.Ebx),
        rcx: u64::from(context.Ecx),
        rdx: u64::from(context.Edx),
        rsi: u64::from(context.Esi),
        rdi: u64::from(context.Edi),
        r8: 0,
        r9: 0,
        r10: 0,
        r11: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
        dr0: u64::from(context.Dr0),
        dr1: u64::from(context.Dr1),
        dr2: u64::from(context.Dr2),
        dr3: u64::from(context.Dr3),
        dr6: u64::from(context.Dr6),
        dr7: u64::from(context.Dr7),
    })
}

#[cfg(target_arch = "x86")]
fn set_trap_flag(thread: &WindowsThreadBackend, enabled: bool) -> Result<bool> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, SetThreadContext, CONTEXT, CONTEXT_CONTROL_X86,
    };

    const TRAP_FLAG: u32 = 0x100;
    let mut context = CONTEXT {
        ContextFlags: CONTEXT_CONTROL_X86,
        ..Default::default()
    };
    unsafe { GetThreadContext(thread.handle.raw(), &mut context) }
        .with_context(|| format!("GetThreadContext failed for thread {}", thread.id))?;
    let previous = context.EFlags & TRAP_FLAG != 0;
    if enabled {
        context.EFlags |= TRAP_FLAG;
    } else {
        context.EFlags &= !TRAP_FLAG;
    }
    unsafe { SetThreadContext(thread.handle.raw(), &context) }
        .with_context(|| format!("SetThreadContext failed for thread {}", thread.id))?;
    Ok(previous)
}
