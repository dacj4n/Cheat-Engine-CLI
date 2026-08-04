//! Windows DR0-DR7 hardware watchpoint ownership helpers.

use anyhow::{Context, Result};
use windows::Win32::Foundation::HANDLE;

use crate::engine::debug::{
    validate_hardware_watchpoint, HardwareWatchpointAccess, ThreadArchitecture,
    ThreadHardwareWatchpoint,
};

pub(super) fn install(
    thread_id: u32,
    thread: HANDLE,
    architecture: ThreadArchitecture,
    address: u64,
    access: HardwareWatchpointAccess,
    size: u8,
) -> Result<ThreadHardwareWatchpoint> {
    validate_hardware_watchpoint(architecture, address, size)?;
    let (registers, control) = read_debug_registers(thread, architecture)?;
    let slot = (0u8..4)
        .find(|slot| control & enable_mask(*slot) == 0)
        .context("All four hardware breakpoint slots are already in use")?;
    let slot_mask = control_mask(slot);
    let original_control_bits = control & slot_mask;
    let original_address = registers[usize::from(slot)];
    let mut updated_registers = registers;
    updated_registers[usize::from(slot)] = address;
    let updated_control = (control & !slot_mask)
        | local_enable_bit(slot)
        | (u64::from(rw_len_bits(access, size)) << control_shift(slot));
    write_debug_registers(
        thread,
        architecture,
        updated_registers,
        u64::MAX,
        updated_control,
    )?;
    Ok(ThreadHardwareWatchpoint {
        thread_id,
        address,
        access,
        size,
        slot,
        original_address,
        original_control_bits,
    })
}

pub(super) fn remove(
    thread: HANDLE,
    architecture: ThreadArchitecture,
    watchpoint: &ThreadHardwareWatchpoint,
) -> Result<()> {
    let (mut registers, control) = read_debug_registers(thread, architecture)?;
    registers[usize::from(watchpoint.slot)] = watchpoint.original_address;
    let mask = control_mask(watchpoint.slot);
    let restored_control = (control & !mask) | (watchpoint.original_control_bits & mask);
    write_debug_registers(
        thread,
        architecture,
        registers,
        !(1u64 << watchpoint.slot),
        restored_control,
    )
}

pub(super) fn clear_hit(thread: HANDLE, architecture: ThreadArchitecture, slot: u8) -> Result<()> {
    let (registers, control) = read_debug_registers(thread, architecture)?;
    write_debug_registers(thread, architecture, registers, !(1u64 << slot), control)
}

fn enable_mask(slot: u8) -> u64 {
    0b11u64 << (u32::from(slot) * 2)
}

fn local_enable_bit(slot: u8) -> u64 {
    1u64 << (u32::from(slot) * 2)
}

fn control_shift(slot: u8) -> u32 {
    16 + u32::from(slot) * 4
}

fn control_mask(slot: u8) -> u64 {
    enable_mask(slot) | (0b1111u64 << control_shift(slot))
}

fn rw_len_bits(access: HardwareWatchpointAccess, size: u8) -> u8 {
    let rw = match access {
        HardwareWatchpointAccess::Write => 0b01,
        HardwareWatchpointAccess::ReadWrite => 0b11,
    };
    let len = match size {
        1 => 0b00,
        2 => 0b01,
        4 => 0b11,
        8 => 0b10,
        _ => unreachable!("watchpoint size was validated"),
    };
    rw | (len << 2)
}

#[cfg(target_arch = "x86_64")]
fn read_debug_registers(
    thread: HANDLE,
    architecture: ThreadArchitecture,
) -> Result<([u64; 4], u64)> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, Wow64GetThreadContext, CONTEXT, CONTEXT_DEBUG_REGISTERS_AMD64,
        WOW64_CONTEXT, WOW64_CONTEXT_DEBUG_REGISTERS,
    };

    match architecture {
        ThreadArchitecture::X64 => {
            #[repr(align(16))]
            struct AlignedContext(CONTEXT);
            let mut context = AlignedContext(CONTEXT {
                ContextFlags: CONTEXT_DEBUG_REGISTERS_AMD64,
                ..Default::default()
            });
            unsafe { GetThreadContext(thread, &mut context.0) }
                .context("GetThreadContext failed while reading debug registers")?;
            Ok((
                [context.0.Dr0, context.0.Dr1, context.0.Dr2, context.0.Dr3],
                context.0.Dr7,
            ))
        }
        ThreadArchitecture::X86 => {
            let mut context = WOW64_CONTEXT {
                ContextFlags: WOW64_CONTEXT_DEBUG_REGISTERS,
                ..Default::default()
            };
            unsafe { Wow64GetThreadContext(thread, &mut context) }
                .context("Wow64GetThreadContext failed while reading debug registers")?;
            Ok((
                [
                    u64::from(context.Dr0),
                    u64::from(context.Dr1),
                    u64::from(context.Dr2),
                    u64::from(context.Dr3),
                ],
                u64::from(context.Dr7),
            ))
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn write_debug_registers(
    thread: HANDLE,
    architecture: ThreadArchitecture,
    registers: [u64; 4],
    dr6_and_mask: u64,
    control: u64,
) -> Result<()> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, SetThreadContext, Wow64GetThreadContext, Wow64SetThreadContext, CONTEXT,
        CONTEXT_DEBUG_REGISTERS_AMD64, WOW64_CONTEXT, WOW64_CONTEXT_DEBUG_REGISTERS,
    };

    match architecture {
        ThreadArchitecture::X64 => {
            #[repr(align(16))]
            struct AlignedContext(CONTEXT);
            let mut context = AlignedContext(CONTEXT {
                ContextFlags: CONTEXT_DEBUG_REGISTERS_AMD64,
                ..Default::default()
            });
            unsafe { GetThreadContext(thread, &mut context.0) }
                .context("GetThreadContext failed while updating debug registers")?;
            context.0.Dr0 = registers[0];
            context.0.Dr1 = registers[1];
            context.0.Dr2 = registers[2];
            context.0.Dr3 = registers[3];
            context.0.Dr6 &= dr6_and_mask;
            context.0.Dr7 = control;
            unsafe { SetThreadContext(thread, &context.0) }
                .context("SetThreadContext failed while updating debug registers")
        }
        ThreadArchitecture::X86 => {
            let mut context = WOW64_CONTEXT {
                ContextFlags: WOW64_CONTEXT_DEBUG_REGISTERS,
                ..Default::default()
            };
            unsafe { Wow64GetThreadContext(thread, &mut context) }
                .context("Wow64GetThreadContext failed while updating debug registers")?;
            context.Dr0 = u32::try_from(registers[0]).context("DR0 exceeds x86 range")?;
            context.Dr1 = u32::try_from(registers[1]).context("DR1 exceeds x86 range")?;
            context.Dr2 = u32::try_from(registers[2]).context("DR2 exceeds x86 range")?;
            context.Dr3 = u32::try_from(registers[3]).context("DR3 exceeds x86 range")?;
            context.Dr6 &= u32::try_from(dr6_and_mask).unwrap_or(u32::MAX);
            context.Dr7 = u32::try_from(control).context("DR7 exceeds x86 range")?;
            unsafe { Wow64SetThreadContext(thread, &context) }
                .context("Wow64SetThreadContext failed while updating debug registers")
        }
    }
}

#[cfg(target_arch = "x86")]
fn read_debug_registers(
    thread: HANDLE,
    architecture: ThreadArchitecture,
) -> Result<([u64; 4], u64)> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, CONTEXT, CONTEXT_DEBUG_REGISTERS_X86,
    };
    if architecture != ThreadArchitecture::X86 {
        anyhow::bail!("A 32-bit debugger cannot read x64 debug registers");
    }
    let mut context = CONTEXT {
        ContextFlags: CONTEXT_DEBUG_REGISTERS_X86,
        ..Default::default()
    };
    unsafe { GetThreadContext(thread, &mut context) }
        .context("GetThreadContext failed while reading debug registers")?;
    Ok((
        [
            u64::from(context.Dr0),
            u64::from(context.Dr1),
            u64::from(context.Dr2),
            u64::from(context.Dr3),
        ],
        u64::from(context.Dr7),
    ))
}

#[cfg(target_arch = "x86")]
fn write_debug_registers(
    thread: HANDLE,
    architecture: ThreadArchitecture,
    registers: [u64; 4],
    dr6_and_mask: u64,
    control: u64,
) -> Result<()> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, SetThreadContext, CONTEXT, CONTEXT_DEBUG_REGISTERS_X86,
    };
    if architecture != ThreadArchitecture::X86 {
        anyhow::bail!("A 32-bit debugger cannot update x64 debug registers");
    }
    let mut context = CONTEXT {
        ContextFlags: CONTEXT_DEBUG_REGISTERS_X86,
        ..Default::default()
    };
    unsafe { GetThreadContext(thread, &mut context) }
        .context("GetThreadContext failed while updating debug registers")?;
    context.Dr0 = u32::try_from(registers[0]).context("DR0 exceeds x86 range")?;
    context.Dr1 = u32::try_from(registers[1]).context("DR1 exceeds x86 range")?;
    context.Dr2 = u32::try_from(registers[2]).context("DR2 exceeds x86 range")?;
    context.Dr3 = u32::try_from(registers[3]).context("DR3 exceeds x86 range")?;
    context.Dr6 &= u32::try_from(dr6_and_mask).unwrap_or(u32::MAX);
    context.Dr7 = u32::try_from(control).context("DR7 exceeds x86 range")?;
    unsafe { SetThreadContext(thread, &context) }
        .context("SetThreadContext failed while updating debug registers")
}
