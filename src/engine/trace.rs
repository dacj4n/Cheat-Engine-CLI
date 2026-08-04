//! Finite debugger-backed trace workflows.

use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::engine::debug::{DebugEventKind, DebugSessionState};
use crate::engine::Session;

const STATUS_BREAKPOINT: u32 = 0x8000_0003;
const WAIT_SLICE: Duration = Duration::from_millis(100);
const MAX_TRACE_HITS: u64 = 10_000;
const MAX_TRACE_TIMEOUT: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecuteTraceHit {
    pub sequence: u64,
    pub elapsed_ms: u64,
    pub thread_id: u32,
    pub instruction_address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecuteTraceResult {
    pub pid: u32,
    pub address: String,
    pub requested_hits: u64,
    pub captured_hits: u64,
    pub timed_out: bool,
    pub target_exited: bool,
    pub duration_ms: u64,
    pub hits: Vec<ExecuteTraceHit>,
}

pub fn execute(
    session: &Session,
    address: u64,
    requested_hits: u64,
    timeout: Duration,
) -> Result<ExecuteTraceResult> {
    if requested_hits == 0 {
        bail!("Trace hit count must be greater than zero");
    }
    if requested_hits > MAX_TRACE_HITS {
        bail!("Trace hit count must not exceed {MAX_TRACE_HITS}");
    }
    if timeout.is_zero() {
        bail!("Trace timeout must be greater than zero");
    }
    if timeout > MAX_TRACE_TIMEOUT {
        bail!("Trace timeout must not exceed 3600000 milliseconds");
    }

    session.start_debugger()?;
    let result = execute_attached(session, address, requested_hits, timeout);
    let cleanup = session.stop_debugger();
    match (result, cleanup) {
        (Ok(result), Ok(())) => Ok(result),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup_error)) => {
            Err(cleanup_error).context("Trace completed but debugger cleanup failed")
        }
        (Err(error), Err(cleanup_error)) => {
            bail!("trace failed: {error:#}; debugger cleanup also failed: {cleanup_error:#}")
        }
    }
}

fn execute_attached(
    session: &Session,
    address: u64,
    requested_hits: u64,
    timeout: Duration,
) -> Result<ExecuteTraceResult> {
    let started = Instant::now();
    let deadline = started
        .checked_add(timeout)
        .context("Trace timeout exceeds the supported monotonic clock range")?;
    let interrupt_generation = crate::interrupt::generation();
    let mut target_exited = false;
    let mut startup_complete = false;

    while Instant::now() < deadline && !startup_complete {
        check_cancelled(interrupt_generation)?;
        let Some(pending) = session.next_debug_event(wait_duration(deadline))? else {
            continue;
        };
        match pending.event().kind {
            DebugEventKind::Exception {
                code: STATUS_BREAKPOINT,
                ..
            } => startup_complete = true,
            DebugEventKind::ProcessExited { .. } => target_exited = true,
            _ => {}
        }
        pending.continue_recommended()?;
        if target_exited {
            break;
        }
    }

    let mut hits = Vec::new();
    if startup_complete && !target_exited && Instant::now() < deadline {
        session.set_software_breakpoint(address)?;
        while (hits.len() as u64) < requested_hits && Instant::now() < deadline {
            check_cancelled(interrupt_generation)?;
            let Some(pending) = session.next_debug_event(wait_duration(deadline))? else {
                continue;
            };
            match pending.event().kind {
                DebugEventKind::SoftwareBreakpoint {
                    address: hit_address,
                    ..
                } if hit_address == address => hits.push(ExecuteTraceHit {
                    sequence: hits.len() as u64 + 1,
                    elapsed_ms: elapsed_ms(started),
                    thread_id: pending.event().thread_id,
                    instruction_address: format!("0x{hit_address:X}"),
                }),
                DebugEventKind::ProcessExited { .. } => target_exited = true,
                _ => {}
            }
            pending.continue_recommended()?;
            if target_exited {
                break;
            }
        }
        if !target_exited && session.debugger_state()? == Some(DebugSessionState::Running) {
            session.remove_software_breakpoint(address)?;
        }
    }

    let captured_hits = hits.len() as u64;
    Ok(ExecuteTraceResult {
        pid: session.target().info().pid,
        address: format!("0x{address:X}"),
        requested_hits,
        captured_hits,
        timed_out: !target_exited && captured_hits < requested_hits,
        target_exited,
        duration_ms: elapsed_ms(started),
        hits,
    })
}

fn wait_duration(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .min(WAIT_SLICE)
}

fn check_cancelled(generation: u64) -> Result<()> {
    if crate::interrupt::requested_since(generation) {
        bail!("Trace cancelled by Ctrl+C");
    }
    Ok(())
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}
