//! Platform-independent process-memory backend contract.

use std::fmt::Debug;
use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub is_64bit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttachedProcess {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub is_64bit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetIdentity {
    pub pid: u32,
    pub creation_time: u64,
    pub normalized_image_path: String,
    pub is_64bit: bool,
    pub pointer_width: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendModule {
    pub path: String,
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressRange {
    pub start: u64,
    pub end: u64,
}

impl AddressRange {
    pub fn new(start: u64, end: u64) -> Result<Self> {
        if start >= end {
            anyhow::bail!("Address range start must be less than end");
        }
        Ok(Self { start, end })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOutcome {
    pub requested: usize,
    pub actual: usize,
}

impl ReadOutcome {
    pub fn is_complete(self) -> bool {
        self.actual == self.requested
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOutcome {
    pub requested: usize,
    pub actual: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryProtection(pub u32);

impl MemoryProtection {
    /// Windows page-protection access bits shared by the native and fake
    /// backends. These helpers keep scan filters platform-neutral.
    pub fn is_writable(self) -> bool {
        matches!(self.0 & 0xFF, 0x04 | 0x08 | 0x40 | 0x80)
    }

    pub fn is_executable(self) -> bool {
        matches!(self.0 & 0xFF, 0x10 | 0x20 | 0x40 | 0x80)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionRegion {
    pub start: u64,
    pub size: u64,
    pub protection: MemoryProtection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteAllocation {
    pub address: u64,
    pub size: usize,
}

impl WriteOutcome {
    pub fn is_complete(self) -> bool {
        self.actual == self.requested
    }
}

/// Operations bound to one exact process lifetime.
pub trait ProcessBackend: Debug + Send + Sync {
    fn info(&self) -> &AttachedProcess;
    fn identity(&self) -> TargetIdentity;
    fn modules(&self) -> Result<Vec<BackendModule>>;
    fn regions(&self, range: Option<AddressRange>) -> Result<Vec<MemoryRegion>>;
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<ReadOutcome>;
    fn write(&self, address: u64, bytes: &[u8]) -> Result<WriteOutcome>;
    fn protection_regions(&self, address: u64, size: usize) -> Result<Vec<ProtectionRegion>>;
    fn protect(
        &self,
        address: u64,
        size: usize,
        protection: MemoryProtection,
    ) -> Result<MemoryProtection>;
    fn flush_instruction_cache(&self, address: u64, size: usize) -> Result<()>;

    /// Reserve and commit private target memory close enough to `near` for a
    /// signed 32-bit relative branch. Backends without remote-allocation
    /// support remain valid and report a classified capability error.
    fn allocate_near(&self, _near: u64, _size: usize) -> Result<RemoteAllocation> {
        anyhow::bail!("Target backend does not support remote memory allocation")
    }

    /// Release an allocation previously returned by `allocate_near`.
    fn free_allocation(&self, _allocation: RemoteAllocation) -> Result<()> {
        anyhow::bail!("Target backend does not support remote memory allocation")
    }

    /// Returns debugger/thread capabilities when the backend can provide them.
    ///
    /// Memory-only and test backends remain valid by using the default `None`.
    fn debug_backend(&self) -> Option<&dyn crate::engine::debug::DebugBackend> {
        None
    }
}

/// Discovers local targets and creates a backend bound to one process lifetime.
pub trait ProcessProvider: Debug + Send + Sync {
    fn processes(&self) -> Result<Vec<ProcessInfo>>;
    fn open(&self, pid: u32) -> Result<Arc<dyn ProcessBackend>>;
}

#[cfg(test)]
mod tests {
    use super::MemoryProtection;

    #[test]
    fn page_protection_access_helpers_cover_windows_modes() {
        assert!(MemoryProtection(0x04).is_writable());
        assert!(MemoryProtection(0x40).is_writable());
        assert!(!MemoryProtection(0x20).is_writable());
        assert!(MemoryProtection(0x20).is_executable());
        assert!(MemoryProtection(0x40).is_executable());
        assert!(!MemoryProtection(0x04).is_executable());
        assert!(!MemoryProtection(0x01).is_writable());
    }
}
