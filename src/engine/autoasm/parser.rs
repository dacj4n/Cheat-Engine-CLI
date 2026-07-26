//! Auto Assembler DSL parser
//!
//! Supports: aobscan, aobscanmodule, alloc, dealloc, label, define,
//! registersymbol, [ENABLE]/[DISABLE], raw assembly, comments.

use crate::engine::autoasm::ast::*;

/// Parse an AA script into an AST
pub fn parse(source: &str) -> Result<Script, String> {
    let mut sections = Vec::new();
    let mut current_section = Section::Enable;
    let mut statements = Vec::new();
    let mut errors = Vec::new();

    for (line_no, raw) in source.lines().enumerate() {
        let line = raw.trim();
        // Skip empty lines and standalone comments
        if line.is_empty() || line.starts_with("//") || line.starts_with('#') {
            continue;
        }

        // Section markers
        if line.eq_ignore_ascii_case("[ENABLE]") {
            if !statements.is_empty() {
                sections.push(ScriptSection { section: current_section, statements: std::mem::take(&mut statements) });
            }
            current_section = Section::Enable;
            continue;
        }
        if line.eq_ignore_ascii_case("[DISABLE]") {
            if !statements.is_empty() {
                sections.push(ScriptSection { section: current_section, statements: std::mem::take(&mut statements) });
            }
            current_section = Section::Disable;
            continue;
        }

        // Try to parse directives
        let stmt = match parse_statement(line, line_no) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!("Line {}: {}", line_no + 1, e));
                continue;
            }
        };

        statements.push(stmt);
    }

    // Flush remaining
    if !statements.is_empty() {
        sections.push(ScriptSection { section: current_section, statements });
    }

    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }

    Ok(Script { sections, errors })
}

fn parse_statement(line: &str, _line_no: usize) -> Result<Statement, String> {
    // Try directives first
    if let Some(d) = try_parse_aobscan(line) { return Ok(Statement::Directive(d)); }
    if let Some(d) = try_parse_aobscanmodule(line) { return Ok(Statement::Directive(d)); }
    if let Some(d) = try_parse_alloc(line) { return Ok(Statement::Directive(d)); }
    if let Some(d) = try_parse_dealloc(line) { return Ok(Statement::Directive(d)); }
    if let Some(d) = try_parse_label(line) { return Ok(Statement::Directive(d)); }
    if let Some(d) = try_parse_define(line) { return Ok(Statement::Directive(d)); }
    if let Some(d) = try_parse_registersymbol(line) { return Ok(Statement::Directive(d)); }
    if let Some(d) = try_parse_unregistersymbol(line) { return Ok(Statement::Directive(d)); }
    if let Some(d) = try_parse_readmem(line) { return Ok(Statement::Directive(d)); }

    // Otherwise, treat as assembly instruction
    Ok(Statement::Instruction(line.to_string()))
}

// ─── Directive parsers ─────────────────────────────────────────────────────────

fn try_parse_aobscan(line: &str) -> Option<Directive> {
    let remaining = strip_prefix_case(line, "aobscan")?;
    let parts = split_args(remaining);
    if parts.len() < 2 { return None; }
    Some(Directive::AobScan {
        name: parts[0].to_string(),
        pattern: parts[1..].join(" "),
    })
}

fn try_parse_aobscanmodule(line: &str) -> Option<Directive> {
    let remaining = strip_prefix_case(line, "aobscanmodule")?;
    let parts = split_args(remaining);
    if parts.len() < 3 { return None; }
    Some(Directive::AobScanModule {
        name: parts[0].to_string(),
        module: parts[1].to_string(),
        pattern: parts[2..].join(" "),
    })
}

fn try_parse_alloc(line: &str) -> Option<Directive> {
    let remaining = strip_prefix_case(line, "alloc")?;
    let parts = split_args(remaining);
    if parts.len() < 2 { return None; }
    let name = parts[0].to_string();
    let size_str = parts[1].trim();
    let size = if let Some(hex) = size_str.strip_prefix("0x") {
        usize::from_str_radix(hex, 16).unwrap_or(0x1000)
    } else {
        size_str.parse().unwrap_or(0x1000)
    };
    Some(Directive::Alloc { name, size })
}

fn try_parse_dealloc(line: &str) -> Option<Directive> {
    let remaining = strip_prefix_case(line, "dealloc")?;
    let parts = split_args(remaining);
    if parts.is_empty() { return None; }
    Some(Directive::Dealloc { name: parts[0].to_string() })
}

fn try_parse_label(line: &str) -> Option<Directive> {
    let remaining = strip_prefix_case(line, "label")?;
    let name = remaining.trim().to_string();
    if name.is_empty() { return None; }
    Some(Directive::Label { name })
}

fn try_parse_define(line: &str) -> Option<Directive> {
    let remaining = strip_prefix_case(line, "define")?;
    let eq_pos = remaining.find(',')?;
    let name = remaining[..eq_pos].trim().to_string();
    let value = remaining[eq_pos + 1..].trim().to_string();
    Some(Directive::Define { name, value })
}

fn try_parse_registersymbol(line: &str) -> Option<Directive> {
    let remaining = strip_prefix_case(line, "registersymbol")?;
    let name = remaining.trim().to_string();
    if name.is_empty() { return None; }
    Some(Directive::RegisterSymbol { name })
}

fn try_parse_unregistersymbol(line: &str) -> Option<Directive> {
    let remaining = strip_prefix_case(line, "unregistersymbol")?;
    let name = remaining.trim().to_string();
    if name.is_empty() { return None; }
    Some(Directive::UnregisterSymbol { name })
}

fn try_parse_readmem(line: &str) -> Option<Directive> {
    let remaining = strip_prefix_case(line, "readmem")?;
    let parts = split_args(remaining);
    if parts.len() < 2 { return None; }
    let addr_str = parts[0];
    let size = parts[1].parse().unwrap_or(4);
    Some(Directive::ReadMem {
        address: addr_str.to_string(),
        size,
    })
}

// ─── Helpers ───────────────────────────────────────────────────────────────────

fn strip_prefix_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let prefix_len = prefix.len();
    if input.len() <= prefix_len { return None; }
    if input[..prefix_len].eq_ignore_ascii_case(prefix) {
        let next = input.as_bytes()[prefix_len];
        if next == b'(' || next == b' ' || next == b'\t' {
            // Strip prefix and opening parens / spaces
            let after = input[prefix_len..].trim_start();
            let after = after.strip_prefix('(').unwrap_or(after);
            let after = after.strip_suffix(')').unwrap_or(after);
            return Some(after);
        }
    }
    None
}

fn split_args(input: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;

    for (i, ch) in input.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                result.push(input[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = input[start..].trim();
    if !last.is_empty() {
        result.push(last);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_aobscan() {
        let src = "[ENABLE]\naobscan(INJECT,48 8B 05 ?? ?? ?? 00)\n[DISABLE]\n";
        let script = parse(src).unwrap();
        // DISABLE has no statements → only ENABLE section created
        assert_eq!(script.sections.len(), 1);
        assert_eq!(script.sections[0].section, Section::Enable);
    }

    #[test]
    fn test_parse_alloc_define_label() {
        let src = "[ENABLE]\nalloc(newmem,2048)\nlabel(returnhere)\ndefine(bytes, 48 8B)\n[DISABLE]\ndealloc(newmem)\n";
        let script = parse(src).unwrap();
        assert_eq!(script.sections.len(), 2);
        let enable = &script.sections[0].statements;
        assert_eq!(enable.len(), 3);
    }

    #[test]
    fn test_parse_aobscanmodule() {
        let src = "[ENABLE]\naobscanmodule(hook, game.exe, 89 48 ?? C3)\nregistersymbol(hook)\n[DISABLE]\nunregistersymbol(hook)\n";
        let script = parse(src).unwrap();
        assert_eq!(script.sections.len(), 2);
    }

    #[test]
    fn test_parse_readmem() {
        let src = "[ENABLE]\nreadmem(0x401000, 16)\n";
        let script = parse(src).unwrap();
        assert_eq!(script.sections[0].statements.len(), 1);
    }

    #[test]
    fn test_parse_assembly_passthrough() {
        let src = "[ENABLE]\nmov eax, 0\nnop\nret\n";
        let script = parse(src).unwrap();
        let stmts = &script.sections[0].statements;
        assert_eq!(stmts.len(), 3);
        assert!(matches!(stmts[0], Statement::Instruction(ref s) if s == "mov eax, 0"));
    }

    #[test]
    fn test_comments_ignored() {
        let src = "// This is a comment\naobscan(x, AABB)\n# also comment\n[DISABLE]\n";
        let script = parse(src).unwrap();
        // DISABLE empty → only 1 section
        assert_eq!(script.sections.len(), 1);
    }
}
