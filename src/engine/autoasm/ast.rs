//! Auto Assembler AST types

/// Full script
#[derive(Debug, Clone)]
pub struct Script {
    pub sections: Vec<ScriptSection>,
    pub errors: Vec<String>,
}

/// A [ENABLE] or [DISABLE] section
#[derive(Debug, Clone)]
pub struct ScriptSection {
    pub section: Section,
    pub statements: Vec<Statement>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Enable,
    Disable,
}

/// A single statement in the script
#[derive(Debug, Clone)]
pub enum Statement {
    /// AA directive
    Directive(Directive),
    /// Raw assembly instruction (passthrough)
    Instruction(String),
}

/// Auto Assembler directives
#[derive(Debug, Clone)]
pub enum Directive {
    /// aobscan(name, pattern)
    AobScan { name: String, pattern: String },

    /// aobscanmodule(name, module, pattern)
    AobScanModule { name: String, module: String, pattern: String },

    /// alloc(name, size)
    Alloc { name: String, size: usize },

    /// dealloc(name)
    Dealloc { name: String },

    /// label(name) — define a jump target label
    Label { name: String },

    /// define(name, value) — define a constant or bytes
    Define { name: String, value: String },

    /// registersymbol(name) — register for external access
    RegisterSymbol { name: String },

    /// unregistersymbol(name)
    UnregisterSymbol { name: String },

    /// readmem(address, size) — read and display memory
    ReadMem { address: String, size: usize },
}
