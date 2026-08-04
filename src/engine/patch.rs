//! Transactional process-memory patches with persistent recovery journals.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_MODE, OPEN_ALWAYS,
};

use crate::engine::address::AddressExpression;
use crate::engine::backend::{
    MemoryProtection, ProtectionRegion, RemoteAllocation, TargetIdentity,
};
use crate::engine::context::Engine;
use crate::engine::debug::SuspendedThreadSet;
use crate::engine::process::TargetProcess;

const PATCH_SCHEMA_VERSION: u32 = 1;
const PATCH_WRITE_PROTECTION: MemoryProtection = MemoryProtection(0x40); // PAGE_EXECUTE_READWRITE
const CAVE_EXECUTE_PROTECTION: MemoryProtection = MemoryProtection(0x20); // PAGE_EXECUTE_READ
const MAX_PATCH_BYTES: usize = 1024 * 1024;
const CODE_CAVE_SIZE: usize = 0x1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchState {
    Prepared,
    Applied,
    Restored,
    FailedRolledBack,
    Unknown,
}

impl PatchState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Applied => "applied",
            Self::Restored => "restored",
            Self::FailedRolledBack => "failed_rolled_back",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchRecord {
    pub schema_version: u32,
    pub id: String,
    pub target: TargetIdentity,
    pub address_expression: String,
    pub resolved_address: String,
    pub original_bytes: String,
    pub patched_bytes: String,
    pub protections: Vec<ProtectionRegion>,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub state: PatchState,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation: Option<PatchAllocation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchAllocation {
    pub address: String,
    pub reserved_size: usize,
    pub code_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PatchView {
    #[serde(flatten)]
    pub record: PatchRecord,
    pub target_status: &'static str,
}

#[derive(Debug, Clone)]
pub struct PatchRequest {
    pub address_expression: String,
    pub expected_address: Option<u64>,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct InjectionRequest {
    pub address_expression: String,
    pub overwrite: usize,
    pub payload: Vec<u8>,
    pub preserve_original: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NopLength {
    Bytes(usize),
    Instructions(usize),
}

pub fn plan_nop(
    engine: &Engine,
    address_expression: String,
    length: NopLength,
) -> Result<PatchRequest> {
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let expression = AddressExpression::from_str(&address_expression)
        .context("Invalid NOP address expression")?;
    let address = expression.resolve_for_session(&session)?;
    let target = session.target();
    let requested_read = match length {
        NopLength::Bytes(count) => count,
        NopLength::Instructions(count) => count
            .checked_mul(15)
            .context("NOP instruction read size overflow")?
            .min(MAX_PATCH_BYTES),
    };
    if requested_read == 0 {
        bail!("NOP length must be greater than zero");
    }
    if matches!(length, NopLength::Instructions(count) if count > MAX_PATCH_BYTES)
        || matches!(length, NopLength::Bytes(count) if count > MAX_PATCH_BYTES)
    {
        bail!("NOP patch exceeds the 1 MiB safety limit");
    }
    let address_usize = usize::try_from(address).context("NOP address exceeds host range")?;
    let buffer =
        crate::engine::memory::read_raw_with_target(&target, address_usize, requested_read)?;
    let bitness = if target.info().is_64bit { 64 } else { 32 };
    let byte_count = decode_nop_length(bitness, address, &buffer, length)?;
    Ok(PatchRequest {
        address_expression,
        expected_address: Some(address),
        bytes: vec![0x90; byte_count],
    })
}

fn decode_nop_length(
    bitness: u32,
    address: u64,
    buffer: &[u8],
    length: NopLength,
) -> Result<usize> {
    let mut decoder =
        iced_x86::Decoder::with_ip(bitness, buffer, address, iced_x86::DecoderOptions::NONE);
    let target_instructions = match length {
        NopLength::Instructions(count) => Some(count),
        NopLength::Bytes(_) => None,
    };
    let target_bytes = match length {
        NopLength::Bytes(count) => Some(count),
        NopLength::Instructions(_) => None,
    };
    let mut instructions = 0usize;
    let mut bytes = 0usize;
    loop {
        if target_instructions.is_some_and(|target| instructions == target)
            || target_bytes.is_some_and(|target| bytes == target)
        {
            return Ok(bytes);
        }
        if !decoder.can_decode() {
            bail!("Could not read enough complete instructions at 0x{address:X}");
        }
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            bail!(
                "Invalid or truncated instruction at 0x{:X}",
                instruction.ip()
            );
        }
        instructions += 1;
        bytes = bytes
            .checked_add(instruction.len())
            .context("NOP instruction range overflow")?;
        if bytes > MAX_PATCH_BYTES {
            bail!("NOP patch exceeds the 1 MiB safety limit");
        }
        if let Some(target) = target_bytes {
            if bytes > target {
                bail!(
                    "Requested {target} NOP bytes split the instruction at 0x{:X}; use --instructions or choose an exact instruction boundary",
                    instruction.ip()
                );
            }
        }
    }
}

pub fn apply(engine: &Engine, request: PatchRequest) -> Result<PatchRecord> {
    apply_inner(engine, request, None)
}

pub(crate) fn apply_asserted(
    engine: &Engine,
    request: PatchRequest,
    expected_original: Vec<u8>,
) -> Result<PatchRecord> {
    apply_inner(engine, request, Some(expected_original))
}

fn apply_inner(
    engine: &Engine,
    request: PatchRequest,
    expected_original: Option<Vec<u8>>,
) -> Result<PatchRecord> {
    validate_patch_bytes(&request.bytes)?;
    if let Some(expected) = &expected_original {
        validate_patch_bytes(expected)?;
        if expected.len() != request.bytes.len() {
            bail!("Patch assert byte length must match replacement byte length");
        }
    }
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let target = session.target();
    let identity = target.identity();
    let _lock = RepositoryLock::acquire()?;
    let expression = AddressExpression::from_str(&request.address_expression)
        .context("Invalid patch address expression")?;
    let address = expression.resolve_for_session(&session)?;
    if request
        .expected_address
        .is_some_and(|expected| expected != address)
    {
        bail!("Patch address changed after encoding; retry the command");
    }
    ensure_range_available_locked(&identity, address, request.bytes.len())?;
    let address_usize = usize::try_from(address).context("Patch address exceeds host range")?;
    let original = read_complete(&target, address, request.bytes.len())?;
    if expected_original
        .as_ref()
        .is_some_and(|expected| expected != &original)
    {
        bail!("Patch assert failed at 0x{address:X}: current bytes do not match expected bytes");
    }
    let protections = target
        .backend()
        .protection_regions(address, request.bytes.len())?;
    validate_protection_cover(address, request.bytes.len(), &protections)?;

    let now = unix_millis();
    let mut record = PatchRecord {
        schema_version: PATCH_SCHEMA_VERSION,
        id: next_patch_id(&identity),
        target: identity,
        address_expression: request.address_expression,
        resolved_address: format!("0x{address:X}"),
        original_bytes: format_hex(&original),
        patched_bytes: format_hex(&request.bytes),
        protections,
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        state: PatchState::Prepared,
        last_error: None,
        allocation: None,
    };
    create_record(&record)?;

    let suspensions = match suspend_target_threads(&target) {
        Ok(suspensions) => suspensions,
        Err(error) => {
            record.state = PatchState::FailedRolledBack;
            record.updated_at_unix_ms = unix_millis();
            record.last_error = Some(format!("target suspension failed before write: {error:#}"));
            update_record(&record)?;
            return Err(error)
                .context("Patch did not start because the target could not be stopped");
        }
    };

    if let Some(expected) = &expected_original {
        let current = read_complete(&target, address, expected.len());
        if current.is_err() || current.as_ref().is_ok_and(|current| current != expected) {
            let resume = resume_target_threads(suspensions);
            record.state = PatchState::FailedRolledBack;
            record.updated_at_unix_ms = unix_millis();
            record.last_error = Some(match current {
                Ok(_) => "patch assert changed before the suspended write".to_string(),
                Err(error) => format!("patch assert re-read failed: {error:#}"),
            });
            update_record(&record)?;
            resume.context("Patch assert failed and target resume also failed")?;
            bail!("Patch assert failed at 0x{address:X} after target suspension");
        }
    }

    let application =
        write_transactional(&target, address_usize, &request.bytes, &record.protections);
    match application {
        Ok(()) => {
            if let Err(resume_error) = resume_target_threads(suspensions) {
                record.state = PatchState::Unknown;
                record.updated_at_unix_ms = unix_millis();
                record.last_error = Some(format!(
                    "patched bytes were verified but target resume failed: {resume_error:#}"
                ));
                update_record(&record)?;
                return Err(resume_error).context(format!(
                    "Patch {} was written but target thread recovery failed",
                    record.id
                ));
            }
            record.state = PatchState::Applied;
            record.updated_at_unix_ms = unix_millis();
            update_record(&record)?;
            Ok(record)
        }
        Err(application_error) => {
            let rollback =
                write_transactional(&target, address_usize, &original, &record.protections);
            let resumption = resume_target_threads(suspensions);
            record.updated_at_unix_ms = unix_millis();
            match (rollback, resumption) {
                (Ok(()), Ok(())) => {
                    record.state = PatchState::FailedRolledBack;
                    record.last_error = Some(format!("{application_error:#}"));
                }
                (rollback, resumption) => {
                    record.state = PatchState::Unknown;
                    record.last_error = Some(format!(
                        "apply failed: {application_error:#}; rollback: {}; target resume: {}",
                        rollback
                            .err()
                            .map(|error| format!("failed: {error:#}"))
                            .unwrap_or_else(|| "succeeded".to_string()),
                        resumption
                            .err()
                            .map(|error| format!("failed: {error:#}"))
                            .unwrap_or_else(|| "succeeded".to_string())
                    ));
                }
            }
            update_record(&record)?;
            bail!(
                "Patch {} failed with state {}: {}",
                record.id,
                record.state.as_str(),
                record.last_error.as_deref().unwrap_or("unknown error")
            )
        }
    }
}

pub fn inject(engine: &Engine, request: InjectionRequest) -> Result<PatchRecord> {
    inject_inner(engine, request, None)
}

pub(crate) fn inject_asserted(
    engine: &Engine,
    request: InjectionRequest,
    expected_original: Vec<u8>,
) -> Result<PatchRecord> {
    inject_inner(engine, request, Some(expected_original))
}

fn inject_inner(
    engine: &Engine,
    request: InjectionRequest,
    expected_original: Option<Vec<u8>>,
) -> Result<PatchRecord> {
    validate_patch_bytes(&request.payload)?;
    if request.overwrite < 5 {
        bail!("Code injection overwrite must be at least 5 bytes");
    }
    if let Some(expected) = &expected_original {
        validate_patch_bytes(expected)?;
        if expected.len() != request.overwrite {
            bail!("Injection assert byte length must match overwrite length");
        }
    }
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let target = session.target();
    let identity = target.identity();
    let expression = AddressExpression::from_str(&request.address_expression)
        .context("Invalid injection address expression")?;
    let address = expression.resolve_for_session(&session)?;
    let bitness = if target.info().is_64bit { 64 } else { 32 };
    let original = read_complete(&target, address, request.overwrite)?;
    if expected_original
        .as_ref()
        .is_some_and(|expected| expected != &original)
    {
        bail!(
            "Injection assert failed at 0x{address:X}: current bytes do not match expected bytes"
        );
    }
    decode_nop_length(
        bitness,
        address,
        &original,
        NopLength::Bytes(request.overwrite),
    )?;
    let protections = target
        .backend()
        .protection_regions(address, request.overwrite)?;
    validate_protection_cover(address, request.overwrite, &protections)?;

    let _lock = RepositoryLock::acquire()?;
    ensure_range_available_locked(&identity, address, request.overwrite)?;
    let suspensions = suspend_target_threads(&target)
        .context("Injection did not start because the target could not be stopped")?;
    if let Some(expected) = &expected_original {
        let current = read_complete(&target, address, expected.len());
        if current.is_err() || current.as_ref().is_ok_and(|current| current != expected) {
            let resume = resume_target_threads(suspensions);
            resume.context("Injection assert failed and target resume also failed")?;
            bail!("Injection assert failed at 0x{address:X} after target suspension");
        }
    }
    let allocation = match target.backend().allocate_near(address, CODE_CAVE_SIZE) {
        Ok(allocation) => allocation,
        Err(error) => {
            let _ = resume_target_threads(suspensions);
            return Err(error).context("Failed to allocate a nearby code cave");
        }
    };
    let cave = match build_code_cave(
        bitness,
        address,
        &original,
        allocation.address,
        &request.payload,
        request.preserve_original,
    ) {
        Ok(cave) if cave.len() <= allocation.size => cave,
        Ok(cave) => {
            let _ = target.backend().free_allocation(allocation);
            let _ = resume_target_threads(suspensions);
            bail!(
                "Generated code cave requires {} bytes but only {} were reserved",
                cave.len(),
                allocation.size
            );
        }
        Err(error) => {
            let _ = target.backend().free_allocation(allocation);
            let _ = resume_target_threads(suspensions);
            return Err(error).context("Failed to encode code cave");
        }
    };
    let mut entry = match crate::engine::asm::assemble_jump(address, allocation.address, bitness) {
        Ok(entry) => entry,
        Err(error) => {
            let release = target.backend().free_allocation(allocation);
            let resume = resume_target_threads(suspensions);
            return Err(error).context(format!(
                "Failed to encode code-cave entry jump; cave release: {}; target resume: {}",
                result_status(&release),
                result_status(&resume)
            ));
        }
    };
    if entry.len() > request.overwrite {
        let _ = target.backend().free_allocation(allocation);
        let _ = resume_target_threads(suspensions);
        bail!("Code cave is outside the entry jump range");
    }
    entry.resize(request.overwrite, 0x90);

    let now = unix_millis();
    let mut record = PatchRecord {
        schema_version: PATCH_SCHEMA_VERSION,
        id: next_patch_id(&identity),
        target: identity,
        address_expression: request.address_expression,
        resolved_address: format!("0x{address:X}"),
        original_bytes: format_hex(&original),
        patched_bytes: format_hex(&entry),
        protections,
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        state: PatchState::Prepared,
        last_error: None,
        allocation: Some(PatchAllocation {
            address: format!("0x{:X}", allocation.address),
            reserved_size: allocation.size,
            code_size: cave.len(),
        }),
    };
    if let Err(error) = create_record(&record) {
        let _ = target.backend().free_allocation(allocation);
        let _ = resume_target_threads(suspensions);
        return Err(error);
    }

    let application = (|| -> Result<()> {
        crate::engine::memory::write_raw_with_target(
            &target,
            usize::try_from(allocation.address)?,
            &cave,
        )?;
        if read_complete(&target, allocation.address, cave.len())? != cave {
            bail!("Code cave read-back verification failed");
        }
        let previous = target.backend().protect(
            allocation.address,
            allocation.size,
            CAVE_EXECUTE_PROTECTION,
        )?;
        if previous != MemoryProtection(0x04) {
            bail!("Code cave protection changed before publication");
        }
        target
            .backend()
            .flush_instruction_cache(allocation.address, cave.len())?;
        write_transactional(
            &target,
            usize::try_from(address)?,
            &entry,
            &record.protections,
        )
    })();

    match application {
        Ok(()) => {
            if let Err(error) = resume_target_threads(suspensions) {
                record.state = PatchState::Unknown;
                record.last_error = Some(format!(
                    "injection applied but target resume failed: {error:#}"
                ));
                record.updated_at_unix_ms = unix_millis();
                update_record(&record)?;
                return Err(error)
                    .context(format!("Injection {} target recovery failed", record.id));
            }
            record.state = PatchState::Applied;
            record.updated_at_unix_ms = unix_millis();
            update_record(&record)?;
            Ok(record)
        }
        Err(error) => {
            let rollback = write_transactional(
                &target,
                usize::try_from(address)?,
                &original,
                &record.protections,
            );
            let release = target.backend().free_allocation(allocation);
            let resume = resume_target_threads(suspensions);
            record.state = if rollback.is_ok() && release.is_ok() && resume.is_ok() {
                PatchState::FailedRolledBack
            } else {
                PatchState::Unknown
            };
            record.last_error = Some(format!(
                "injection failed: {error:#}; rollback: {}; cave release: {}; target resume: {}",
                result_status(&rollback),
                result_status(&release),
                result_status(&resume)
            ));
            record.updated_at_unix_ms = unix_millis();
            update_record(&record)?;
            bail!(
                "Injection {} failed with state {}: {}",
                record.id,
                record.state.as_str(),
                record.last_error.as_deref().unwrap_or("unknown error")
            );
        }
    }
}

fn build_code_cave(
    bitness: u32,
    source: u64,
    original: &[u8],
    cave: u64,
    payload: &[u8],
    preserve_original: bool,
) -> Result<Vec<u8>> {
    use iced_x86::{BlockEncoder, BlockEncoderOptions, Decoder, DecoderOptions, InstructionBlock};

    let mut bytes = payload.to_vec();
    if preserve_original {
        let relocated_ip = cave
            .checked_add(u64::try_from(bytes.len())?)
            .context("Code cave address overflow")?;
        let mut decoder = Decoder::with_ip(bitness, original, source, DecoderOptions::NONE);
        let instructions = decoder.iter().collect::<Vec<_>>();
        if instructions
            .iter()
            .any(|instruction| instruction.is_invalid())
        {
            bail!("Cannot relocate an invalid overwritten instruction");
        }
        let block = InstructionBlock::new(&instructions, relocated_ip);
        let relocated = BlockEncoder::encode(bitness, block, BlockEncoderOptions::NONE)
            .context("Overwritten instructions cannot be relocated safely")?;
        bytes.extend_from_slice(&relocated.code_buffer);
    }
    let return_origin = cave
        .checked_add(u64::try_from(bytes.len())?)
        .context("Code cave address overflow")?;
    let return_target = source
        .checked_add(u64::try_from(original.len())?)
        .context("Injection return address overflow")?;
    bytes.extend_from_slice(&crate::engine::asm::assemble_jump(
        return_origin,
        return_target,
        bitness,
    )?);
    Ok(bytes)
}

fn result_status(result: &Result<()>) -> String {
    result
        .as_ref()
        .map(|_| "succeeded".to_string())
        .unwrap_or_else(|error| format!("failed: {error:#}"))
}

pub fn restore(engine: &Engine, id: &str, force: bool) -> Result<PatchRecord> {
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let target = session.target();
    let identity = target.identity();
    let _lock = RepositoryLock::acquire()?;
    let mut record = load_record(id)?;
    validate_record(&record)?;
    if record.target != identity {
        bail!("Patch {id} belongs to a different target identity and is stale");
    }
    let address = parse_resolved_address(&record.resolved_address)?;
    let original = parse_hex(&record.original_bytes)?;
    let patched = parse_hex(&record.patched_bytes)?;
    let current = read_complete(&target, address as u64, original.len())?;
    if current == original {
        let allocation_already_released = matches!(
            record.state,
            PatchState::Restored | PatchState::FailedRolledBack
        );
        if record.allocation.is_some() && !allocation_already_released {
            let suspensions = suspend_target_threads(&target)
                .with_context(|| format!("Patch {id} code cave cleanup did not start"))?;
            let release = ensure_allocation_is_idle(&suspensions, &record)
                .and_then(|()| release_record_allocation(&target, &record));
            let resume = resume_target_threads(suspensions);
            if let Err(error) = release {
                record.state = PatchState::Unknown;
                record.updated_at_unix_ms = unix_millis();
                record.last_error = Some(format!(
                    "entry bytes were already restored but code cave release failed: {error:#}; target resume: {}",
                    result_status(&resume)
                ));
                update_record(&record)?;
                return Err(error).with_context(|| format!("Patch {id} code cave cleanup failed"));
            }
            resume.with_context(|| format!("Patch {id} target recovery failed"))?;
        }
        record.state = PatchState::Restored;
        record.updated_at_unix_ms = unix_millis();
        record.last_error = None;
        update_record(&record)?;
        return Ok(record);
    }
    if current != patched && !force {
        bail!(
            "Patch {id} restore conflict: current bytes differ from both journal states; use --force to overwrite"
        );
    }
    let protections = target
        .backend()
        .protection_regions(address as u64, original.len())?;
    validate_protection_cover(address as u64, original.len(), &protections)?;
    let suspensions = match suspend_target_threads(&target) {
        Ok(suspensions) => suspensions,
        Err(error) => {
            record.updated_at_unix_ms = unix_millis();
            record.last_error = Some(format!("restore target suspension failed: {error:#}"));
            update_record(&record)?;
            return Err(error).with_context(|| format!("Patch {id} restore did not start"));
        }
    };
    if let Err(error) = write_transactional(&target, address, &original, &protections) {
        let rollback = write_transactional(&target, address, &current, &protections);
        let resumption = resume_target_threads(suspensions);
        record.state = if rollback.is_ok() && resumption.is_ok() && current == patched {
            PatchState::Applied
        } else {
            PatchState::Unknown
        };
        record.updated_at_unix_ms = unix_millis();
        record.last_error = Some(match rollback {
            Ok(()) if resumption.is_ok() => {
                format!("restore failed and prior bytes were recovered: {error:#}")
            }
            Ok(()) => format!(
                "restore failed and prior bytes were recovered, but target resume failed: {error:#}; {:#}",
                resumption.unwrap_err()
            ),
            Err(rollback_error) => {
                format!(
                    "restore failed: {error:#}; restore rollback failed: {rollback_error:#}; target resume: {}",
                    resumption
                        .err()
                        .map(|resume_error| format!("failed: {resume_error:#}"))
                        .unwrap_or_else(|| "succeeded".to_string())
                )
            }
        });
        update_record(&record)?;
        return Err(error).with_context(|| format!("Patch {id} restore failed"));
    }
    let release = ensure_allocation_is_idle(&suspensions, &record)
        .and_then(|()| release_record_allocation(&target, &record));
    let resume = resume_target_threads(suspensions);
    if let Err(error) = release {
        record.state = PatchState::Unknown;
        record.updated_at_unix_ms = unix_millis();
        record.last_error = Some(format!(
            "original bytes were restored but code cave release failed: {error:#}; target resume: {}",
            result_status(&resume)
        ));
        update_record(&record)?;
        return Err(error).with_context(|| format!("Patch {id} code cave cleanup failed"));
    }
    if let Err(error) = resume {
        record.state = PatchState::Unknown;
        record.updated_at_unix_ms = unix_millis();
        record.last_error = Some(format!(
            "original bytes and code cave were restored but target resume failed: {error:#}"
        ));
        update_record(&record)?;
        return Err(error).with_context(|| format!("Patch {id} target recovery failed"));
    }
    record.state = PatchState::Restored;
    record.updated_at_unix_ms = unix_millis();
    record.last_error = None;
    update_record(&record)?;
    Ok(record)
}

fn suspend_target_threads(target: &TargetProcess) -> Result<Option<SuspendedThreadSet>> {
    let Some(debug_backend) = target.backend().debug_backend() else {
        return Ok(None);
    };
    let suspensions = SuspendedThreadSet::acquire(debug_backend)?;
    if suspensions.is_empty() {
        bail!("Target has no live threads to suspend for a safe patch");
    }
    Ok(Some(suspensions))
}

fn resume_target_threads(suspensions: Option<SuspendedThreadSet>) -> Result<()> {
    suspensions
        .map(SuspendedThreadSet::resume)
        .unwrap_or(Ok(()))
}

pub fn list(engine: &Engine) -> Result<Vec<PatchView>> {
    let active_identity = engine.active_target()?.map(|target| target.identity());
    let _lock = RepositoryLock::acquire()?;
    let mut records = load_all_records()?;
    for record in &mut records {
        validate_record(record)?;
        if record.state == PatchState::Prepared {
            recover_prepared_record(record, engine)?;
            record.updated_at_unix_ms = unix_millis();
            update_record(record)?;
        }
    }
    records.sort_by_key(|record| std::cmp::Reverse(record.created_at_unix_ms));
    Ok(records
        .into_iter()
        .map(|record| {
            let target_status = match &active_identity {
                Some(identity) if identity == &record.target => "current",
                Some(_) => "stale",
                None => "detached",
            };
            PatchView {
                record,
                target_status,
            }
        })
        .collect())
}

fn recover_prepared_record(record: &mut PatchRecord, engine: &Engine) -> Result<()> {
    let Some(target) = engine.active_target()? else {
        record.state = PatchState::Unknown;
        record.last_error = Some("Prepared journal found while no target is attached".into());
        return Ok(());
    };
    if target.identity() != record.target {
        record.state = PatchState::Unknown;
        record.last_error = Some("Prepared journal belongs to a stale target identity".into());
        return Ok(());
    }
    let address = parse_resolved_address(&record.resolved_address)?;
    let original = parse_hex(&record.original_bytes)?;
    let patched = parse_hex(&record.patched_bytes)?;
    let current = read_complete(&target, address as u64, original.len())?;
    if current == original {
        let suspensions = suspend_target_threads(&target);
        let release = suspensions
            .as_ref()
            .map_err(|error| anyhow::anyhow!("{error:#}"))
            .and_then(|suspensions| ensure_allocation_is_idle(suspensions, record))
            .and_then(|()| release_record_allocation(&target, record));
        let resume = suspensions.and_then(resume_target_threads);
        if let Err(error) = release {
            record.state = PatchState::Unknown;
            record.last_error = Some(format!(
                "Interrupted apply left original bytes but code cave cleanup failed: {error:#}; target resume: {}",
                result_status(&resume)
            ));
            return Ok(());
        }
        if let Err(error) = resume {
            record.state = PatchState::Unknown;
            record.last_error = Some(format!(
                "Interrupted apply cleanup succeeded but target resume failed: {error:#}"
            ));
            return Ok(());
        }
        record.state = PatchState::FailedRolledBack;
        record.last_error = Some(
            "Interrupted apply left the original bytes unchanged; no restore is required".into(),
        );
    } else if current == patched {
        record.state = PatchState::Unknown;
        record.last_error = Some(
            "Interrupted apply wrote the patched bytes but did not commit the applied journal"
                .into(),
        );
    } else {
        record.state = PatchState::Unknown;
        record.last_error =
            Some("Interrupted apply conflicts with both original and patched journal bytes".into());
    }
    Ok(())
}

fn release_record_allocation(target: &TargetProcess, record: &PatchRecord) -> Result<()> {
    let Some(allocation) = &record.allocation else {
        return Ok(());
    };
    target.backend().free_allocation(RemoteAllocation {
        address: u64::try_from(parse_resolved_address(&allocation.address)?)?,
        size: allocation.reserved_size,
    })
}

fn ensure_allocation_is_idle(
    suspensions: &Option<SuspendedThreadSet>,
    record: &PatchRecord,
) -> Result<()> {
    let Some(allocation) = &record.allocation else {
        return Ok(());
    };
    let suspended = suspensions
        .as_ref()
        .context("Cannot verify code cave ownership without target-thread suspension")?;
    let start = u64::try_from(parse_resolved_address(&allocation.address)?)?;
    let end = start
        .checked_add(u64::try_from(allocation.reserved_size)?)
        .context("Code cave range overflow")?;
    let active = suspended
        .instruction_pointers()?
        .into_iter()
        .filter(|(_, ip)| *ip >= start && *ip < end)
        .collect::<Vec<_>>();
    if active.is_empty() {
        Ok(())
    } else {
        bail!(
            "Code cave is still executing on thread(s) {}; entry bytes were restored, retry restore after execution leaves the cave",
            active
                .iter()
                .map(|(thread, _)| thread.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

fn write_transactional(
    target: &TargetProcess,
    address: usize,
    bytes: &[u8],
    regions: &[ProtectionRegion],
) -> Result<()> {
    let mut changed = Vec::with_capacity(regions.len());
    for region in regions {
        let size = usize::try_from(region.size).context("Protection region exceeds host range")?;
        match target
            .backend()
            .protect(region.start, size, PATCH_WRITE_PROTECTION)
        {
            Ok(previous) => {
                changed.push((region.start, size, previous));
                if previous != region.protection {
                    let restore_error = restore_protections(target, &changed).err();
                    if let Some(restore_error) = restore_error {
                        bail!(
                            "patch protection changed concurrently at 0x{:X}; protection rollback failed: {restore_error:#}",
                            region.start
                        );
                    }
                    bail!(
                        "Patch protection changed concurrently at 0x{:X}; retry the command",
                        region.start
                    );
                }
            }
            Err(error) => {
                let restore_error = restore_protections(target, &changed).err();
                if let Some(restore_error) = restore_error {
                    bail!(
                        "failed to make patch range writable: {error:#}; protection rollback failed: {restore_error:#}"
                    );
                }
                return Err(error).context("Failed to make patch range writable");
            }
        }
    }

    let operation = (|| -> Result<()> {
        crate::engine::memory::write_raw_with_target(target, address, bytes)?;
        let verified = read_complete(target, address as u64, bytes.len())?;
        if verified != bytes {
            bail!("Patch read-back verification failed at 0x{address:X}");
        }
        target
            .backend()
            .flush_instruction_cache(address as u64, bytes.len())?;
        Ok(())
    })();
    let restoration = restore_protections(target, &changed);
    match (operation, restoration) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(operation), Ok(())) => Err(operation),
        (Ok(()), Err(restoration)) => {
            Err(restoration).context("Patch succeeded but protection restore failed")
        }
        (Err(operation), Err(restoration)) => bail!(
            "patch operation failed: {operation:#}; protection restore failed: {restoration:#}"
        ),
    }
}

fn restore_protections(
    target: &TargetProcess,
    changed: &[(u64, usize, MemoryProtection)],
) -> Result<()> {
    let mut errors = Vec::new();
    for (address, size, protection) in changed.iter().rev() {
        if let Err(error) = target.backend().protect(*address, *size, *protection) {
            errors.push(format!("0x{address:X}: {error:#}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("{}", errors.join("; "))
    }
}

fn read_complete(target: &TargetProcess, address: u64, size: usize) -> Result<Vec<u8>> {
    let address_usize = usize::try_from(address).context("Patch address exceeds host range")?;
    let bytes = crate::engine::memory::read_raw_with_target(target, address_usize, size)?;
    if bytes.len() != size {
        bail!(
            "Partial patch read at 0x{address:X}: expected {size} bytes, read {}",
            bytes.len()
        );
    }
    Ok(bytes)
}

fn validate_patch_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        bail!("Patch bytes cannot be empty");
    }
    if bytes.len() > MAX_PATCH_BYTES {
        bail!("Patch exceeds the 1 MiB safety limit");
    }
    Ok(())
}

fn validate_protection_cover(
    address: u64,
    size: usize,
    regions: &[ProtectionRegion],
) -> Result<()> {
    let end = address
        .checked_add(u64::try_from(size)?)
        .context("Patch range overflow")?;
    let mut cursor = address;
    for region in regions {
        if region.start != cursor || region.size == 0 {
            bail!("Protection regions do not continuously cover the patch range");
        }
        cursor = cursor
            .checked_add(region.size)
            .context("Protection region overflow")?;
    }
    if cursor != end {
        bail!("Protection regions do not fully cover the patch range");
    }
    Ok(())
}

fn repository_root() -> PathBuf {
    crate::state::root().join("patches")
}

pub(crate) fn ensure_range_available(engine: &Engine, address: u64, size: usize) -> Result<()> {
    let target = engine
        .active_target()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let identity = target.identity();
    let _lock = RepositoryLock::acquire()?;
    ensure_range_available_locked(&identity, address, size)
}

fn ensure_range_available_locked(
    identity: &TargetIdentity,
    address: u64,
    size: usize,
) -> Result<()> {
    if size == 0 {
        bail!("Patch ownership range cannot be empty");
    }
    let end = address
        .checked_add(u64::try_from(size)?)
        .context("Patch ownership range overflow")?;
    for record in load_all_records()? {
        validate_record(&record)?;
        if &record.target != identity
            || matches!(
                record.state,
                PatchState::Restored | PatchState::FailedRolledBack
            )
        {
            continue;
        }
        let existing_start = u64::try_from(parse_resolved_address(&record.resolved_address)?)?;
        let existing_size = parse_hex(&record.original_bytes)?.len();
        let existing_end = existing_start
            .checked_add(u64::try_from(existing_size)?)
            .context("Patch journal ownership range overflow")?;
        if address < existing_end && existing_start < end {
            bail!(
                "Patch range 0x{address:X}..0x{end:X} conflicts with active patch {} ({}, 0x{existing_start:X}..0x{existing_end:X})",
                record.id,
                record.state.as_str()
            );
        }
        if let Some(allocation) = &record.allocation {
            let allocation_start = u64::try_from(parse_resolved_address(&allocation.address)?)?;
            let allocation_end = allocation_start
                .checked_add(u64::try_from(allocation.reserved_size)?)
                .context("Patch allocation ownership range overflow")?;
            if address < allocation_end && allocation_start < end {
                bail!(
                    "Patch range 0x{address:X}..0x{end:X} conflicts with code cave owned by patch {} ({}, 0x{allocation_start:X}..0x{allocation_end:X})",
                    record.id,
                    record.state.as_str()
                );
            }
        }
    }
    Ok(())
}

fn record_path(id: &str) -> Result<PathBuf> {
    if id.is_empty()
        || !id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        bail!("Invalid patch ID");
    }
    Ok(repository_root().join(format!("{id}.json")))
}

fn create_record(record: &PatchRecord) -> Result<()> {
    let path = record_path(&record.id)?;
    fs::create_dir_all(repository_root())?;
    if path.exists() {
        bail!("Patch journal {} already exists", record.id);
    }
    let temporary = repository_root().join(format!(
        ".prepared-{}-{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .with_context(|| format!("Failed to create patch journal {}", record.id))?;
        write_json_file(file, record)?;
        fs::rename(&temporary, &path).context("Failed to publish prepared patch journal")
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn update_record(record: &PatchRecord) -> Result<()> {
    let path = record_path(&record.id)?;
    atomic_json(&path, record)
}

fn load_record(id: &str) -> Result<PatchRecord> {
    let path = record_path(id)?;
    let file = File::open(&path).with_context(|| format!("Patch {id} was not found"))?;
    serde_json::from_reader(file).context("Invalid patch journal")
}

fn load_all_records() -> Result<Vec<PatchRecord>> {
    let root = repository_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let file = File::open(&path)?;
        records.push(
            serde_json::from_reader(file)
                .with_context(|| format!("Invalid patch journal {path:?}"))?,
        );
    }
    Ok(records)
}

/// Load and validate patch journals without acquiring the mutating repository
/// lock or attempting interrupted-transaction recovery.
pub(crate) fn load_records_read_only() -> Result<Vec<PatchRecord>> {
    let records = load_all_records()?;
    for record in &records {
        validate_record(record)
            .with_context(|| format!("Invalid patch journal for {}", record.id))?;
    }
    Ok(records)
}

fn validate_record(record: &PatchRecord) -> Result<()> {
    if record.schema_version != PATCH_SCHEMA_VERSION {
        bail!(
            "Unsupported patch journal schema version {}",
            record.schema_version
        );
    }
    let _ = record_path(&record.id)?;
    let original = parse_hex(&record.original_bytes)?;
    let patched = parse_hex(&record.patched_bytes)?;
    if original.is_empty() || original.len() != patched.len() {
        bail!("Patch journal byte lengths are invalid");
    }
    if let Some(allocation) = &record.allocation {
        let _ = parse_resolved_address(&allocation.address)?;
        if allocation.reserved_size == 0
            || allocation.code_size == 0
            || allocation.code_size > allocation.reserved_size
        {
            bail!("Patch journal code cave sizes are invalid");
        }
    }
    Ok(())
}

fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().context("Patch journal has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".patch-{}-{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let file = File::create(&temporary)?;
        write_json_file(file, value)?;
        if path.exists() {
            crate::platform::windows::atomic_replace(&temporary, path)
        } else {
            fs::rename(&temporary, path).map_err(Into::into)
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn write_json_file(file: File, value: &impl Serialize) -> Result<()> {
    let mut writer = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    let file = writer.into_inner()?;
    file.sync_all()?;
    Ok(())
}

fn next_patch_id(identity: &TargetIdentity) -> String {
    format!(
        "p{}-{}-{}-{}",
        identity.pid,
        identity.creation_time,
        unix_millis(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    )
}

fn format_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn parse_hex(value: &str) -> Result<Vec<u8>> {
    let tokens = value.split_whitespace().collect::<Vec<_>>();
    if tokens.is_empty() {
        bail!("Byte sequence cannot be empty");
    }
    tokens
        .into_iter()
        .map(|token| {
            if token.len() != 2 || !token.chars().all(|character| character.is_ascii_hexdigit()) {
                bail!("Invalid patch byte '{token}'; use two hexadecimal digits per byte");
            }
            Ok(u8::from_str_radix(token, 16)?)
        })
        .collect()
}

fn parse_resolved_address(value: &str) -> Result<usize> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .context("Patch journal address is not hexadecimal")?;
    usize::from_str_radix(digits, 16).context("Patch journal address exceeds host range")
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or_default()
}

struct RepositoryLock(HANDLE);

impl RepositoryLock {
    fn acquire() -> Result<Self> {
        let root = repository_root();
        fs::create_dir_all(&root)?;
        let path = root.join("repository.lock");
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let handle = unsafe {
            // SAFETY: path is NUL-terminated for the call; share mode zero provides an
            // exclusive cross-process lock and ownership is transferred to RepositoryLock.
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .context("Another patch repository operation is already running")?;
        let guard = Self(handle);
        cleanup_orphan_temporaries(&root)?;
        Ok(guard)
    }
}

fn cleanup_orphan_temporaries(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        let temporary = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with('.') && name.ends_with(".tmp"));
        if temporary {
            fs::remove_file(&path)
                .with_context(|| format!("Failed to remove orphan patch temporary {path:?}"))?;
        }
    }
    Ok(())
}

impl Drop for RepositoryLock {
    fn drop(&mut self) {
        unsafe {
            // SAFETY: the handle is uniquely owned and closed exactly once.
            let _ = CloseHandle(self.0);
        }
    }
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_bytes_are_strict_hex() {
        assert_eq!(parse_hex("90 CC 00").unwrap(), [0x90, 0xCC, 0x00]);
        assert!(parse_hex("").is_err());
        assert!(parse_hex("9").is_err());
        assert!(parse_hex("GG").is_err());
    }

    #[test]
    fn patch_hex_round_trips_many_deterministic_bytes() {
        let mut state = 0xC001_D00Du64;
        let bytes = (0..16_384)
            .map(|_| {
                state = state
                    .wrapping_mul(2_862_933_555_777_941_757)
                    .wrapping_add(3_037_000_493);
                (state >> 24) as u8
            })
            .collect::<Vec<_>>();
        assert_eq!(parse_hex(&format_hex(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn protection_regions_must_cover_exact_range() {
        assert!(validate_protection_cover(
            0x1000,
            8,
            &[
                ProtectionRegion {
                    start: 0x1000,
                    size: 4,
                    protection: MemoryProtection(4),
                },
                ProtectionRegion {
                    start: 0x1004,
                    size: 4,
                    protection: MemoryProtection(2),
                }
            ]
        )
        .is_ok());
        assert!(validate_protection_cover(
            0x1000,
            8,
            &[ProtectionRegion {
                start: 0x1001,
                size: 7,
                protection: MemoryProtection(4),
            }]
        )
        .is_err());
    }

    #[test]
    fn nop_planning_uses_complete_instruction_boundaries() {
        let code = [0x48, 0x83, 0xC0, 0x01, 0x89, 0x18];
        assert_eq!(
            decode_nop_length(64, 0x1000, &code, NopLength::Instructions(1)).unwrap(),
            4
        );
        assert_eq!(
            decode_nop_length(64, 0x1000, &code, NopLength::Instructions(2)).unwrap(),
            6
        );
        assert_eq!(
            decode_nop_length(64, 0x1000, &code[..4], NopLength::Bytes(4)).unwrap(),
            4
        );
        assert!(decode_nop_length(64, 0x1000, &code[..5], NopLength::Bytes(5)).is_err());
        assert!(decode_nop_length(64, 0x1000, &[0x0F], NopLength::Bytes(1)).is_err());
    }

    #[test]
    fn code_cave_can_replace_or_relocate_complete_original_instructions() {
        let original = [0x83, 0x29, 0x01, 0x90, 0x90];
        let replacement =
            build_code_cave(64, 0x1000, &original, 0x2000, &[0x83, 0x01, 0x02], false).unwrap();
        assert_eq!(&replacement[..3], &[0x83, 0x01, 0x02]);
        assert_eq!(replacement.len(), 8);

        let preserved = build_code_cave(64, 0x1000, &original, 0x2000, &[0x90], true).unwrap();
        assert_eq!(preserved[0], 0x90);
        assert_eq!(&preserved[1..6], &original);
        assert_eq!(preserved.len(), 11);
    }
}
