//! Worker-owned Windows software breakpoint transaction state.

use std::collections::HashMap;
use std::ffi::c_void;

use anyhow::{bail, Context, Result};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Diagnostics::Debug::{
    FlushInstructionCache, ReadProcessMemory, WriteProcessMemory,
};
use windows::Win32::System::Memory::{VirtualProtectEx, PAGE_EXECUTE_READWRITE};
use windows::Win32::System::Threading::{ResumeThread, SuspendThread};

use crate::engine::debug::{DebugEvent, DebugEventKind, SoftwareBreakpoint, ThreadArchitecture};

const STATUS_BREAKPOINT: u32 = 0x8000_0003;
const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
const TRAP_FLAG: u32 = 0x100;

#[derive(Debug)]
struct StepState {
    address: u64,
    thread_id: u32,
    suspended_peers: Vec<u32>,
}

#[derive(Debug, Default)]
pub(super) struct SoftwareBreakpointManager {
    breakpoints: HashMap<u64, u8>,
    stepping: Option<StepState>,
}

impl SoftwareBreakpointManager {
    pub(super) fn set(&mut self, process: HANDLE, address: u64) -> Result<SoftwareBreakpoint> {
        if let Some(original_byte) = self.breakpoints.get(&address).copied() {
            return Ok(SoftwareBreakpoint {
                address,
                original_byte,
            });
        }
        let original_byte = read_byte(process, address)?;
        if original_byte == 0xCC {
            bail!(
                "Refusing to own software breakpoint at 0x{address:X}: target byte is already INT3"
            );
        }
        write_code_byte(process, address, 0xCC)?;
        self.breakpoints.insert(address, original_byte);
        Ok(SoftwareBreakpoint {
            address,
            original_byte,
        })
    }

    pub(super) fn remove(&mut self, process: HANDLE, address: u64) -> Result<()> {
        let original_byte = self
            .breakpoints
            .get(&address)
            .copied()
            .with_context(|| format!("No owned software breakpoint exists at 0x{address:X}"))?;
        let currently_stepping = self
            .stepping
            .as_ref()
            .is_some_and(|step| step.address == address);
        if !currently_stepping {
            write_code_byte(process, address, original_byte)?;
        }
        self.breakpoints.remove(&address);
        Ok(())
    }

    pub(super) fn classify(&self, event: &mut DebugEvent) {
        let DebugEventKind::Exception { code, address, .. } = event.kind else {
            return;
        };
        if code != STATUS_BREAKPOINT {
            return;
        }
        let Some(original_byte) = self.breakpoints.get(&address).copied() else {
            return;
        };
        event.kind = DebugEventKind::SoftwareBreakpoint {
            address,
            original_byte,
        };
        event.recommended_disposition = crate::engine::debug::ContinueDisposition::Handled;
    }

    pub(super) fn begin_step(
        &mut self,
        process: HANDLE,
        threads: &HashMap<u32, HANDLE>,
        architecture: ThreadArchitecture,
        event: &DebugEvent,
    ) -> Result<()> {
        let DebugEventKind::SoftwareBreakpoint { address, .. } = event.kind else {
            return Ok(());
        };
        if self.stepping.is_some() {
            bail!("A software breakpoint single-step transaction is already active");
        }
        let original_byte =
            self.breakpoints.get(&address).copied().with_context(|| {
                format!("Software breakpoint at 0x{address:X} is no longer owned")
            })?;

        let suspended_peers = suspend_peers(threads, event.thread_id)?;
        if let Err(error) = write_code_byte(process, address, original_byte) {
            let resume_errors = resume_peers(threads, &suspended_peers);
            if resume_errors.is_empty() {
                return Err(error).context("Failed to restore the breakpoint instruction byte");
            }
            bail!(
                "failed to restore the breakpoint instruction byte: {error:#}; peer recovery: {}",
                resume_errors.join("; ")
            );
        }
        let context_result = thread_handle(threads, event.thread_id)
            .and_then(|thread| update_control_context(thread, architecture, Some(address), true));
        if let Err(error) = context_result {
            let rearm = write_code_byte(process, address, 0xCC);
            let resume_errors = resume_peers(threads, &suspended_peers);
            let mut recovery_errors = Vec::new();
            if let Err(rearm_error) = rearm {
                recovery_errors.push(format!("failed to re-arm INT3: {rearm_error:#}"));
            }
            recovery_errors.extend(resume_errors);
            if recovery_errors.is_empty() {
                return Err(error).context("Failed to prepare breakpoint single-step context");
            }
            bail!(
                "failed to prepare breakpoint single-step context: {error:#}; recovery: {}",
                recovery_errors.join("; ")
            );
        }
        self.stepping = Some(StepState {
            address,
            thread_id: event.thread_id,
            suspended_peers,
        });
        Ok(())
    }

    /// Completes an active step before the event is surfaced. Returns true
    /// when the event is the expected internal single-step and was consumed.
    pub(super) fn finish_step(
        &mut self,
        process: HANDLE,
        threads: &HashMap<u32, HANDLE>,
        architecture: ThreadArchitecture,
        event: &DebugEvent,
    ) -> Result<bool> {
        let Some(step) = self.stepping.take() else {
            return Ok(false);
        };
        if event.thread_id != step.thread_id {
            self.stepping = Some(step);
            return Ok(false);
        }

        let expected_single_step = matches!(
            event.kind,
            DebugEventKind::Exception {
                code: STATUS_SINGLE_STEP,
                ..
            }
        );
        let mut errors = Vec::new();
        match thread_handle(threads, step.thread_id)
            .and_then(|thread| update_control_context(thread, architecture, None, false))
        {
            Ok(()) => {}
            Err(error) => errors.push(format!("failed to clear Trap Flag: {error:#}")),
        }
        if self.breakpoints.contains_key(&step.address) {
            if let Err(error) = write_code_byte(process, step.address, 0xCC) {
                errors.push(format!("failed to re-arm INT3: {error:#}"));
            }
        }
        errors.extend(resume_peers(threads, &step.suspended_peers));
        if !errors.is_empty() {
            bail!("Software breakpoint recovery failed: {}", errors.join("; "));
        }
        Ok(expected_single_step)
    }

    pub(super) fn rollback(
        &mut self,
        process: HANDLE,
        threads: &HashMap<u32, HANDLE>,
        architecture: ThreadArchitecture,
        pending: Option<&DebugEvent>,
    ) -> Result<()> {
        let mut errors = Vec::new();
        if let Some(step) = self.stepping.take() {
            match thread_handle(threads, step.thread_id)
                .and_then(|thread| update_control_context(thread, architecture, None, false))
            {
                Ok(()) => {}
                Err(error) => errors.push(format!("failed to clear Trap Flag: {error:#}")),
            }
            errors.extend(resume_peers(threads, &step.suspended_peers));
        }

        if let Some(DebugEvent {
            thread_id,
            kind: DebugEventKind::SoftwareBreakpoint { address, .. },
            ..
        }) = pending
        {
            match thread_handle(threads, *thread_id).and_then(|thread| {
                update_control_context(thread, architecture, Some(*address), false)
            }) {
                Ok(()) => {}
                Err(error) => errors.push(format!(
                    "failed to rewind pending breakpoint at 0x{address:X}: {error:#}"
                )),
            }
        }

        let owned: Vec<_> = self
            .breakpoints
            .iter()
            .map(|(&address, &original_byte)| (address, original_byte))
            .collect();
        for (address, original_byte) in owned {
            match write_code_byte(process, address, original_byte) {
                Ok(()) => {
                    self.breakpoints.remove(&address);
                }
                Err(error) => errors.push(format!(
                    "failed to restore byte at 0x{address:X}: {error:#}"
                )),
            }
        }
        if !errors.is_empty() {
            bail!("Software breakpoint rollback failed: {}", errors.join("; "));
        }
        Ok(())
    }
}

fn read_byte(process: HANDLE, address: u64) -> Result<u8> {
    let address = usize::try_from(address).context("Breakpoint address exceeds host range")?;
    let mut byte = 0u8;
    let mut read = 0usize;
    unsafe {
        // SAFETY: process is the worker-owned debug process handle; byte is
        // writable for one byte and the remote address is validated by Windows.
        ReadProcessMemory(
            process,
            address as *const c_void,
            (&mut byte as *mut u8).cast(),
            1,
            Some(&mut read),
        )
    }
    .with_context(|| format!("Failed to read breakpoint byte at 0x{address:X}"))?;
    if read != 1 {
        bail!("Short breakpoint read at 0x{address:X}: expected 1 byte, got {read}");
    }
    Ok(byte)
}

fn write_code_byte(process: HANDLE, address: u64, byte: u8) -> Result<()> {
    let address = usize::try_from(address).context("Breakpoint address exceeds host range")?;
    let remote = address as *const c_void;
    let mut old_protection = Default::default();
    unsafe {
        // SAFETY: the remote range is one byte and Windows validates it.
        VirtualProtectEx(
            process,
            remote,
            1,
            PAGE_EXECUTE_READWRITE,
            &mut old_protection,
        )
    }
    .with_context(|| format!("Failed to make breakpoint address 0x{address:X} writable"))?;

    let mut written = 0usize;
    let write_result = unsafe {
        // SAFETY: byte is readable for one byte and the remote page was made writable.
        WriteProcessMemory(
            process,
            remote,
            (&byte as *const u8).cast(),
            1,
            Some(&mut written),
        )
    };
    let mut ignored = Default::default();
    let protect_result = unsafe {
        // SAFETY: restores the protection returned by the successful call above.
        VirtualProtectEx(process, remote, 1, old_protection, &mut ignored)
    };
    if let Err(write_error) = write_result {
        return match protect_result {
            Ok(()) => Err(write_error)
                .with_context(|| format!("Failed to write code byte at 0x{address:X}")),
            Err(protect_error) => bail!(
                "failed to write code byte at 0x{address:X}: {write_error}; failed to restore page protection: {protect_error}"
            ),
        };
    }
    if written != 1 {
        match protect_result {
            Ok(()) => bail!(
                "Short breakpoint write at 0x{address:X}: expected 1 byte, got {written}"
            ),
            Err(protect_error) => bail!(
                "short breakpoint write at 0x{address:X}: expected 1 byte, got {written}; failed to restore page protection: {protect_error}"
            ),
        }
    }
    protect_result.with_context(|| format!("Failed to restore protection at 0x{address:X}"))?;
    unsafe {
        // SAFETY: process and address identify the single modified instruction byte.
        FlushInstructionCache(process, Some(remote), 1)
    }
    .with_context(|| format!("Failed to flush instruction cache at 0x{address:X}"))
}

fn thread_handle(threads: &HashMap<u32, HANDLE>, thread_id: u32) -> Result<HANDLE> {
    threads
        .get(&thread_id)
        .copied()
        .with_context(|| format!("Debugger does not own a handle for thread {thread_id}"))
}

fn suspend_peers(threads: &HashMap<u32, HANDLE>, active_thread: u32) -> Result<Vec<u32>> {
    let mut suspended = Vec::new();
    for (&thread_id, &handle) in threads {
        if thread_id == active_thread {
            continue;
        }
        let previous = unsafe {
            // SAFETY: handle is owned by the debugger and remains live in the map.
            SuspendThread(handle)
        };
        if previous == u32::MAX {
            let error = windows::core::Error::from_win32();
            resume_peers(threads, &suspended);
            return Err(error)
                .with_context(|| format!("Failed to suspend peer thread {thread_id}"));
        }
        suspended.push(thread_id);
    }
    Ok(suspended)
}

fn resume_peers(threads: &HashMap<u32, HANDLE>, suspended: &[u32]) -> Vec<String> {
    let mut errors = Vec::new();
    for &thread_id in suspended.iter().rev() {
        let Some(&handle) = threads.get(&thread_id) else {
            continue;
        };
        let previous = unsafe {
            // SAFETY: this releases exactly the matching increment owned above.
            ResumeThread(handle)
        };
        if previous == u32::MAX {
            errors.push(format!(
                "failed to resume peer thread {thread_id}: {}",
                windows::core::Error::from_win32()
            ));
        }
    }
    errors
}

#[cfg(target_arch = "x86_64")]
fn update_control_context(
    thread: HANDLE,
    architecture: ThreadArchitecture,
    instruction_pointer: Option<u64>,
    trap: bool,
) -> Result<()> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, SetThreadContext, Wow64GetThreadContext, Wow64SetThreadContext, CONTEXT,
        CONTEXT_CONTROL_AMD64, WOW64_CONTEXT, WOW64_CONTEXT_CONTROL,
    };

    match architecture {
        ThreadArchitecture::X64 => {
            #[repr(align(16))]
            struct AlignedContext(CONTEXT);
            let mut context = AlignedContext(CONTEXT {
                ContextFlags: CONTEXT_CONTROL_AMD64,
                ..Default::default()
            });
            unsafe { GetThreadContext(thread, &mut context.0) }
                .context("GetThreadContext failed while updating breakpoint control state")?;
            if let Some(instruction_pointer) = instruction_pointer {
                context.0.Rip = instruction_pointer;
            }
            if trap {
                context.0.EFlags |= TRAP_FLAG;
            } else {
                context.0.EFlags &= !TRAP_FLAG;
            }
            unsafe { SetThreadContext(thread, &context.0) }
                .context("SetThreadContext failed while updating breakpoint control state")
        }
        ThreadArchitecture::X86 => {
            let mut context = WOW64_CONTEXT {
                ContextFlags: WOW64_CONTEXT_CONTROL,
                ..Default::default()
            };
            unsafe { Wow64GetThreadContext(thread, &mut context) }
                .context("Wow64GetThreadContext failed while updating breakpoint control state")?;
            if let Some(instruction_pointer) = instruction_pointer {
                context.Eip = u32::try_from(instruction_pointer)
                    .context("x86 instruction pointer exceeds 32-bit range")?;
            }
            if trap {
                context.EFlags |= TRAP_FLAG;
            } else {
                context.EFlags &= !TRAP_FLAG;
            }
            unsafe { Wow64SetThreadContext(thread, &context) }
                .context("Wow64SetThreadContext failed while updating breakpoint control state")
        }
    }
}

#[cfg(target_arch = "x86")]
fn update_control_context(
    thread: HANDLE,
    architecture: ThreadArchitecture,
    instruction_pointer: Option<u64>,
    trap: bool,
) -> Result<()> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, SetThreadContext, CONTEXT, CONTEXT_CONTROL_X86,
    };

    if architecture != ThreadArchitecture::X86 {
        bail!("A 32-bit debugger cannot update an x64 thread context");
    }
    let mut context = CONTEXT {
        ContextFlags: CONTEXT_CONTROL_X86,
        ..Default::default()
    };
    unsafe { GetThreadContext(thread, &mut context) }
        .context("GetThreadContext failed while updating breakpoint control state")?;
    if let Some(instruction_pointer) = instruction_pointer {
        context.Eip = u32::try_from(instruction_pointer)
            .context("x86 instruction pointer exceeds 32-bit range")?;
    }
    if trap {
        context.EFlags |= TRAP_FLAG;
    } else {
        context.EFlags &= !TRAP_FLAG;
    }
    unsafe { SetThreadContext(thread, &context) }
        .context("SetThreadContext failed while updating breakpoint control state")
}
