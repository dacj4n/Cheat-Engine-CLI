//! Value types and scan compare modes.
//!
//! Corresponds to CE's TVariableType and TScanOption.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// Value type — corresponding to CE's TVariableType
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    /// Variable-length byte array (needs count)
    Bytes,
    /// Null-terminated ASCII string
    String,
    /// Null-terminated UTF-16 string
    UnicodeString,
    /// Pointer (4 or 8 bytes depending on target bitness)
    Ptr,
}

impl FromStr for ValueType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "i8" | "byte" | "char" => Ok(ValueType::I8),
            "u8" | "unsigned char" => Ok(ValueType::U8),
            "i16" | "short" | "word" => Ok(ValueType::I16),
            "u16" | "unsigned short" => Ok(ValueType::U16),
            "i32" | "int" | "int32" | "dword" => Ok(ValueType::I32),
            "u32" | "unsigned int" => Ok(ValueType::U32),
            "i64" | "long" | "int64" | "qword" => Ok(ValueType::I64),
            "u64" | "unsigned long" => Ok(ValueType::U64),
            "f32" | "float" | "single" => Ok(ValueType::F32),
            "f64" | "double" => Ok(ValueType::F64),
            "bytes" | "bytearray" => Ok(ValueType::Bytes),
            "string" | "str" | "ascii" => Ok(ValueType::String),
            "unicode" | "wstring" | "utf16" => Ok(ValueType::UnicodeString),
            "ptr" | "pointer" => Ok(ValueType::Ptr),
            _ => bail!(
                "Unknown value type: '{}'. Supported: i8,u8,i16,u16,i32,u32,i64,u64,f32,f64,bytes,string,unicode,ptr",
                s
            ),
        }
    }
}

impl ValueType {
    /// Size of this type in bytes. Variable-size types return 0.
    pub fn size(&self, is_64bit: bool) -> usize {
        match self {
            ValueType::I8 | ValueType::U8 => 1,
            ValueType::I16 | ValueType::U16 => 2,
            ValueType::I32 | ValueType::U32 | ValueType::F32 => 4,
            ValueType::I64 | ValueType::U64 | ValueType::F64 => 8,
            ValueType::Ptr => {
                if is_64bit {
                    8
                } else {
                    4
                }
            }
            ValueType::Bytes | ValueType::String | ValueType::UnicodeString => 0,
        }
    }

    /// Human-readable name
    pub fn name(&self) -> &'static str {
        match self {
            ValueType::I8 => "i8",
            ValueType::U8 => "u8",
            ValueType::I16 => "i16",
            ValueType::U16 => "u16",
            ValueType::I32 => "i32",
            ValueType::U32 => "u32",
            ValueType::I64 => "i64",
            ValueType::U64 => "u64",
            ValueType::F32 => "f32",
            ValueType::F64 => "f64",
            ValueType::Bytes => "bytes",
            ValueType::String => "string",
            ValueType::UnicodeString => "unicode",
            ValueType::Ptr => "ptr",
        }
    }
}

impl std::fmt::Display for ValueType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// Scan compare mode — corresponding to CE's TScanOption
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanCompareMode {
    /// Value equals target (default)
    ExactValue,
    /// Value > target
    BiggerThan,
    /// Value < target
    SmallerThan,
    /// Value between min..max (exclusive on max)
    ValueBetween,
    /// Value increased since last scan
    IncreasedValue,
    /// Value decreased since last scan
    DecreasedValue,
    /// Value changed since last scan (any change)
    ChangedValue,
    /// Value unchanged since last scan
    UnchangedValue,
    /// Value increased by exactly N
    IncreasedValueBy,
    /// Value decreased by exactly N
    DecreasedValueBy,
}

impl FromStr for ScanCompareMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "exact" | "equal" | "eq" => Ok(ScanCompareMode::ExactValue),
            "bigger" | "greater" | "gt" | "largerthan" => Ok(ScanCompareMode::BiggerThan),
            "smaller" | "less" | "lt" => Ok(ScanCompareMode::SmallerThan),
            "between" | "bw" => Ok(ScanCompareMode::ValueBetween),
            "increased" | "inc" => Ok(ScanCompareMode::IncreasedValue),
            "decreased" | "dec" => Ok(ScanCompareMode::DecreasedValue),
            "changed" | "diff" => Ok(ScanCompareMode::ChangedValue),
            "unchanged" | "same" | "unch" => Ok(ScanCompareMode::UnchangedValue),
            "increased_by" | "incby" => Ok(ScanCompareMode::IncreasedValueBy),
            "decreased_by" | "decby" => Ok(ScanCompareMode::DecreasedValueBy),
            _ => bail!(
                "Unknown scan mode: '{}'. Supported: exact,bigger,smaller,between,increased,decreased,changed,unchanged,increased_by,decreased_by",
                s
            ),
        }
    }
}

impl ScanCompareMode {
    /// Whether this mode requires a comparison value
    pub fn requires_value(&self) -> bool {
        matches!(
            self,
            ScanCompareMode::ExactValue
                | ScanCompareMode::BiggerThan
                | ScanCompareMode::SmallerThan
                | ScanCompareMode::ValueBetween
                | ScanCompareMode::IncreasedValueBy
                | ScanCompareMode::DecreasedValueBy
        )
    }
}

impl std::fmt::Display for ScanCompareMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ScanCompareMode::ExactValue => "exact",
            ScanCompareMode::BiggerThan => "bigger",
            ScanCompareMode::SmallerThan => "smaller",
            ScanCompareMode::ValueBetween => "between",
            ScanCompareMode::IncreasedValue => "increased",
            ScanCompareMode::DecreasedValue => "decreased",
            ScanCompareMode::ChangedValue => "changed",
            ScanCompareMode::UnchangedValue => "unchanged",
            ScanCompareMode::IncreasedValueBy => "increased_by",
            ScanCompareMode::DecreasedValueBy => "decreased_by",
        };
        write!(f, "{}", s)
    }
}

/// A single scan result (address + raw bytes)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub address: usize,
    pub raw_bytes: Vec<u8>,
    pub vtype: ValueType,
}

pub const SCAN_SESSION_SCHEMA_VERSION: u32 = 4;
pub const MIN_SUPPORTED_SCAN_SESSION_SCHEMA_VERSION: u32 = 1;

/// Completeness information for one scan result set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanMetadata {
    pub complete: bool,
    pub truncated: bool,
    pub total_regions: usize,
    pub scanned_regions: usize,
    pub skipped_regions: usize,
    pub error_count: usize,
    pub result_limit: Option<usize>,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub scanned_bytes: u64,
    #[serde(default)]
    pub skipped_bytes: u64,
    #[serde(default = "default_scan_alignment")]
    pub alignment: u32,
}

fn default_scan_alignment() -> u32 {
    1
}

impl ScanMetadata {
    pub fn complete(total_regions: usize) -> Self {
        Self {
            complete: true,
            truncated: false,
            total_regions,
            scanned_regions: total_regions,
            skipped_regions: 0,
            error_count: 0,
            result_limit: None,
            total_bytes: 0,
            scanned_bytes: 0,
            skipped_bytes: 0,
            alignment: default_scan_alignment(),
        }
    }

    pub fn legacy_unknown() -> Self {
        Self {
            complete: false,
            truncated: true,
            total_regions: 0,
            scanned_regions: 0,
            skipped_regions: 0,
            error_count: 0,
            result_limit: None,
            total_bytes: 0,
            scanned_bytes: 0,
            skipped_bytes: 0,
            alignment: default_scan_alignment(),
        }
    }
}

impl Default for ScanMetadata {
    fn default() -> Self {
        Self::complete(0)
    }
}

/// Versioned state persisted between first and next scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSession {
    pub schema_version: u32,
    #[serde(default)]
    pub scan_id: Option<String>,
    pub target_pid: u32,
    #[serde(default)]
    pub target_creation_time: Option<u64>,
    #[serde(default)]
    pub target_image_path: Option<String>,
    #[serde(default)]
    pub target_is_64bit: Option<bool>,
    #[serde(default)]
    pub target_pointer_width: Option<u8>,
    pub scan_number: usize,
    #[serde(default)]
    pub result_count: u64,
    #[serde(default)]
    pub value_type: Option<ValueType>,
    #[serde(default)]
    pub value_size: usize,
    pub results: Vec<ScanResult>,
    pub metadata: ScanMetadata,
}

impl Default for ScanSession {
    fn default() -> Self {
        Self {
            schema_version: SCAN_SESSION_SCHEMA_VERSION,
            scan_id: None,
            target_pid: 0,
            target_creation_time: None,
            target_image_path: None,
            target_is_64bit: None,
            target_pointer_width: None,
            scan_number: 0,
            result_count: 0,
            value_type: None,
            value_size: 0,
            results: Vec::new(),
            metadata: ScanMetadata::default(),
        }
    }
}

impl ScanResult {
    pub fn new(address: usize, raw_bytes: Vec<u8>, vtype: ValueType) -> Self {
        ScanResult {
            address,
            raw_bytes,
            vtype,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_value_type_from_str_basic_types() {
        assert_eq!(ValueType::from_str("i8").unwrap(), ValueType::I8);
        assert_eq!(ValueType::from_str("u8").unwrap(), ValueType::U8);
        assert_eq!(ValueType::from_str("i16").unwrap(), ValueType::I16);
        assert_eq!(ValueType::from_str("u16").unwrap(), ValueType::U16);
        assert_eq!(ValueType::from_str("i32").unwrap(), ValueType::I32);
        assert_eq!(ValueType::from_str("u32").unwrap(), ValueType::U32);
        assert_eq!(ValueType::from_str("i64").unwrap(), ValueType::I64);
        assert_eq!(ValueType::from_str("u64").unwrap(), ValueType::U64);
    }

    #[test]
    fn test_value_type_from_str_float_types() {
        assert_eq!(ValueType::from_str("f32").unwrap(), ValueType::F32);
        assert_eq!(ValueType::from_str("float").unwrap(), ValueType::F32);
        assert_eq!(ValueType::from_str("single").unwrap(), ValueType::F32);
        assert_eq!(ValueType::from_str("f64").unwrap(), ValueType::F64);
        assert_eq!(ValueType::from_str("double").unwrap(), ValueType::F64);
    }

    #[test]
    fn test_value_type_from_str_aliases() {
        assert_eq!(ValueType::from_str("byte").unwrap(), ValueType::I8);
        assert_eq!(ValueType::from_str("dword").unwrap(), ValueType::I32);
        assert_eq!(ValueType::from_str("qword").unwrap(), ValueType::I64);
        assert_eq!(ValueType::from_str("str").unwrap(), ValueType::String);
        assert_eq!(ValueType::from_str("ptr").unwrap(), ValueType::Ptr);
        assert_eq!(ValueType::from_str("pointer").unwrap(), ValueType::Ptr);
    }

    #[test]
    fn test_value_type_from_str_case_insensitive() {
        assert_eq!(ValueType::from_str("I32").unwrap(), ValueType::I32);
        assert_eq!(ValueType::from_str("F64").unwrap(), ValueType::F64);
        assert_eq!(ValueType::from_str("STRING").unwrap(), ValueType::String);
        assert_eq!(ValueType::from_str("Dword").unwrap(), ValueType::I32);
    }

    #[test]
    fn test_value_type_from_str_invalid() {
        assert!(ValueType::from_str("i128").is_err());
        assert!(ValueType::from_str("foobar").is_err());
        assert!(ValueType::from_str("").is_err());
    }

    #[test]
    fn test_value_type_size() {
        assert_eq!(ValueType::I8.size(false), 1);
        assert_eq!(ValueType::U8.size(true), 1);
        assert_eq!(ValueType::I16.size(false), 2);
        assert_eq!(ValueType::I32.size(false), 4);
        assert_eq!(ValueType::F32.size(false), 4);
        assert_eq!(ValueType::I64.size(false), 8);
        assert_eq!(ValueType::F64.size(false), 8);
    }

    #[test]
    fn test_ptr_size_depends_on_arch() {
        assert_eq!(ValueType::Ptr.size(false), 4); // 32-bit
        assert_eq!(ValueType::Ptr.size(true), 8); // 64-bit
    }

    #[test]
    fn test_variable_size_types_return_zero() {
        assert_eq!(ValueType::Bytes.size(false), 0);
        assert_eq!(ValueType::String.size(false), 0);
        assert_eq!(ValueType::UnicodeString.size(false), 0);
    }

    #[test]
    fn test_value_type_display() {
        assert_eq!(format!("{}", ValueType::I32), "i32");
        assert_eq!(format!("{}", ValueType::F64), "f64");
        assert_eq!(format!("{}", ValueType::Ptr), "ptr");
        assert_eq!(format!("{}", ValueType::String), "string");
    }

    #[test]
    fn test_scan_compare_mode_from_str() {
        assert_eq!(
            ScanCompareMode::from_str("exact").unwrap(),
            ScanCompareMode::ExactValue
        );
        assert_eq!(
            ScanCompareMode::from_str("bigger").unwrap(),
            ScanCompareMode::BiggerThan
        );
        assert_eq!(
            ScanCompareMode::from_str("gt").unwrap(),
            ScanCompareMode::BiggerThan
        );
        assert_eq!(
            ScanCompareMode::from_str("smaller").unwrap(),
            ScanCompareMode::SmallerThan
        );
        assert_eq!(
            ScanCompareMode::from_str("increased").unwrap(),
            ScanCompareMode::IncreasedValue
        );
        assert_eq!(
            ScanCompareMode::from_str("decreased").unwrap(),
            ScanCompareMode::DecreasedValue
        );
        assert_eq!(
            ScanCompareMode::from_str("changed").unwrap(),
            ScanCompareMode::ChangedValue
        );
        assert_eq!(
            ScanCompareMode::from_str("unchanged").unwrap(),
            ScanCompareMode::UnchangedValue
        );
    }

    #[test]
    fn test_scan_compare_mode_invalid() {
        assert!(ScanCompareMode::from_str("invalid").is_err());
        assert!(ScanCompareMode::from_str("").is_err());
    }

    #[test]
    fn test_requires_value() {
        assert!(ScanCompareMode::ExactValue.requires_value());
        assert!(ScanCompareMode::BiggerThan.requires_value());
        assert!(ScanCompareMode::SmallerThan.requires_value());
        assert!(!ScanCompareMode::IncreasedValue.requires_value());
        assert!(!ScanCompareMode::DecreasedValue.requires_value());
        assert!(!ScanCompareMode::ChangedValue.requires_value());
        assert!(!ScanCompareMode::UnchangedValue.requires_value());
    }

    #[test]
    fn test_scan_result_creation() {
        let r = ScanResult::new(0x1234, vec![42, 0, 0, 0], ValueType::I32);
        assert_eq!(r.address, 0x1234);
        assert_eq!(r.raw_bytes, vec![42, 0, 0, 0]);
        assert_eq!(r.vtype, ValueType::I32);
    }

    #[test]
    fn test_scan_session_default_is_complete_and_versioned() {
        let session = ScanSession::default();
        assert_eq!(session.schema_version, SCAN_SESSION_SCHEMA_VERSION);
        assert!(session.metadata.complete);
        assert!(!session.metadata.truncated);
    }

    #[test]
    fn test_scan_session_json_roundtrip_preserves_metadata() {
        let session = ScanSession {
            target_pid: 42,
            target_creation_time: Some(123),
            target_image_path: Some("c:\\game.exe".into()),
            target_is_64bit: Some(true),
            target_pointer_width: Some(8),
            scan_number: 3,
            results: vec![ScanResult::new(0x1234, vec![1, 2, 3, 4], ValueType::I32)],
            metadata: ScanMetadata {
                complete: false,
                truncated: true,
                total_regions: 10,
                scanned_regions: 4,
                skipped_regions: 0,
                error_count: 1,
                result_limit: Some(100),
                total_bytes: 4096,
                scanned_bytes: 2048,
                skipped_bytes: 2048,
                alignment: 1,
            },
            ..ScanSession::default()
        };

        let json = serde_json::to_string(&session).unwrap();
        let restored: ScanSession = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.target_pid, 42);
        assert_eq!(restored.target_image_path.as_deref(), Some("c:\\game.exe"));
        assert_eq!(restored.target_pointer_width, Some(8));
        assert_eq!(restored.scan_number, 3);
        assert_eq!(restored.results.len(), 1);
        assert_eq!(restored.metadata, session.metadata);
    }

    #[test]
    fn test_v1_scan_session_deserializes_without_creation_time() {
        let json = r#"{
            "schema_version": 1,
            "target_pid": 42,
            "scan_number": 0,
            "results": [],
            "metadata": {
                "complete": true,
                "truncated": false,
                "total_regions": 0,
                "scanned_regions": 0,
                "skipped_regions": 0,
                "error_count": 0,
                "result_limit": null
            }
        }"#;
        let session: ScanSession = serde_json::from_str(json).unwrap();
        assert_eq!(session.schema_version, 1);
        assert_eq!(session.target_creation_time, None);
        assert_eq!(session.target_image_path, None);
        assert_eq!(session.target_pointer_width, None);
    }
}
