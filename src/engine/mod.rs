//! Core process-memory engine.

pub mod auto_assembler;
pub mod backend;
pub mod context;
pub mod ct_adapter;
pub mod ctfile;
pub mod debug;
pub mod dump;
pub mod inspect;
pub mod memory;
pub mod patch;
pub mod pointer_compare;
pub mod pointer_map;
pub mod pointer_rescan;
pub mod pointer_scan;
pub mod process;
pub mod recovery;
pub mod scan;
pub mod shared_code;
pub mod state_inventory;
pub mod state_prune;
pub mod structure;
pub mod task;
pub mod trace;
pub mod value;

pub use context::{Engine, Session, SessionId, SessionManager};
pub use process::TargetIdentity;

pub mod address;
pub mod asm;
pub mod disasm;
