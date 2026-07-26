//! JSON protocol for ce.exe ↔ ce-scanner.dll communication.

use serde::{Deserialize, Serialize};

/// Command from ce.exe to scanner DLL
#[derive(Debug, Deserialize)]
#[serde(tag = "cmd")]
pub enum Command {
    /// Health check
    #[serde(rename = "ping")]
    Ping,

    /// Exact value first scan
    #[serde(rename = "scan_exact")]
    ScanExact {
        value: String,
        #[serde(rename = "type")]
        value_type: String,
    },

    /// Unknown initial value scan
    #[serde(rename = "scan_unknown")]
    ScanUnknown {
        #[serde(rename = "type")]
        value_type: String,
    },

    /// Next scan — filter previous results by compare mode
    #[serde(rename = "scan_next")]
    ScanNext {
        mode: String,
        #[serde(rename = "type")]
        value_type: String,
        prev: Vec<ScanResult>,
    },

    /// AOB pattern scan
    #[serde(rename = "scan_aob")]
    ScanAob {
        pattern: String,
    },
}

/// Response from scanner DLL to ce.exe
#[derive(Debug, Serialize)]
#[serde(tag = "status")]
pub enum Response {
    #[serde(rename = "ok")]
    Ok { message: String },

    #[serde(rename = "result")]
    ScanResult {
        count: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        results: Option<Vec<ScanResult>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        truncated: Option<bool>,
    },

    #[serde(rename = "error")]
    Error(String),
}

/// A single scan result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub address: usize,
    pub value: Vec<u8>,
}
