//! Command handler: routes parsed CLI commands to engine functions.

use anyhow::{Context, Result};
use clap::Parser;

use crate::cli::app::{Cli, Cmd, ScanCmd, BreakpointCmd, CtCmd, DissectCmd, CompareCmd};

/// Entry point: parse CLI and dispatch
pub fn run() -> Result<()> {
    let cli = Cli::parse();

    // Check for interactive mode
    if cli.interactive {
        return crate::cli::repl::run_repl();
    }

    // Dispatch one-shot command
    let _output_format = parse_output_format(&cli.output);
    match cli.command {
        Some(cmd) => handle_cmd_internal(cmd),
        None => {
            // No subcommand, print help
            Cli::parse_from(vec!["ce", "--help"]);
            Ok(())
        }
    }
}

/// Internal command handler — usable from both CLI and REPL
pub fn handle_cmd_internal(cmd: Cmd) -> Result<()> {

    match cmd {
        Cmd::List { name } => {
            crate::engine::process::list_processes(name.as_deref())?;
        }
        Cmd::Attach { target } => {
            crate::engine::process::attach_process(&target)?;
        }
        Cmd::Info => {
            crate::engine::process::show_info()?;
        }
        Cmd::InjectScanner => {
            let pid = crate::engine::inject::inject_scanner()?;
            println!("Scanner active! Pipe: \\\\.\\pipe\\ce-scanner-{}", pid);
        }
        Cmd::HexDump { address, count } => {
            let addr = parse_address(&address)?;
            crate::engine::dump::hex_dump(addr, count)?;
        }
        Cmd::AsmWrite { address, instructions } => {
            let addr = parse_address(&address)?;
            crate::engine::asm::write_code(addr, &instructions)?;
        }
        Cmd::NopCode { address, count } => {
            let addr = parse_address(&address)?;
            crate::engine::asm::nop_code(addr, count)?;
        }
        Cmd::JmpCode { from, to } => {
            let a = parse_address(&from)?;
            let b = parse_address(&to)?;
            crate::engine::asm::write_jmp(a, b)?;
        }
        Cmd::FindWrites { address, size, timeout } => {
            let addr = parse_address(&address)?;
            crate::engine::trace::find_what_writes(addr, size, timeout)?;
        }
        Cmd::Reset => {
            crate::engine::scan::controller::reset_session()?;
        }
        Cmd::Connect { target } => {
            let (host, port) = parse_host_port(&target)?;
            crate::remote::connect(&host, port)?;
        }
        Cmd::Disconnect => {
            crate::remote::disconnect()?;
        }
        Cmd::Ct(ct_cmd) => match ct_cmd {
            CtCmd::Add { description, address, value_type } => {
                let addr = parse_address(&address)?;
                crate::engine::ctfile::add(addr, &description, &value_type)?;
            }
            CtCmd::Rm { index } => {
                crate::engine::ctfile::remove(index)?;
            }
            CtCmd::Freeze { index } => {
                crate::engine::ctfile::freeze(index)?;
            }
            CtCmd::List => {
                crate::engine::ctfile::list()?;
            }
            CtCmd::Save { path } => {
                crate::engine::ctfile::save(&path)?;
            }
            CtCmd::Load { path } => {
                crate::engine::ctfile::load(&path)?;
            }
        },
        Cmd::Modules { name } => {
            crate::engine::process::list_modules(name.as_deref())?;
        }
        Cmd::Read { address, value_type, count } => {
            let addr = parse_address(&address)?;
            let vtype = crate::engine::scan::types::ValueType::from_str(&value_type)?;
            crate::engine::memory::read_memory(addr, &vtype, count)?;
        }
        Cmd::Write { address, value, value_type } => {
            let addr = parse_address(&address)?;
            let vtype = crate::engine::scan::types::ValueType::from_str(&value_type)?;
            crate::engine::memory::write_memory(addr, &value, &vtype)?;
        }
        Cmd::Freeze { address, value, value_type, interval_ms, bg } => {
            let addr = parse_address(&address)?;
            let vtype = crate::engine::scan::types::ValueType::from_str(&value_type)?;
            crate::engine::memory::freeze_memory(addr, &value, &vtype, interval_ms, bg)?;
        }
        Cmd::Scan { scan_cmd } => match scan_cmd {
            ScanCmd::Exact { value, value_type, region, module } => {
                let vtype = crate::engine::scan::types::ValueType::from_str(&value_type)?;
                // Resolve module name to region
                let resolved_region = resolve_region(region, module)?;
                // Try scanner DLL first (native speed), fall back to ReadProcessMemory
                if let Ok(results) = crate::engine::scanner_client::remote_scan_exact(&value, &vtype) {
                    let _ = crate::engine::scan::controller::save_scanner_results(&results);
                    crate::engine::scanner_client::display_remote_results(&results, &vtype, 1)?;
                } else {
                    crate::engine::scan::controller::first_scan_exact(&value, &vtype, resolved_region)?;
                }
            }
            ScanCmd::Unknown { value_type } => {
                let vtype = crate::engine::scan::types::ValueType::from_str(&value_type)?;
                if let Ok(results) = crate::engine::scanner_client::remote_scan_unknown(&vtype) {
                    let _ = crate::engine::scan::controller::save_scanner_results(&results);
                    crate::engine::scanner_client::display_remote_results(&results, &vtype, 1)?;
                } else {
                    crate::engine::scan::controller::first_scan_unknown(&vtype)?;
                }
            }
            ScanCmd::Aob { pattern, region, module } => {
                let aob = pattern.join("");
                let resolved_region = resolve_region(region, module)?;
                // Try scanner DLL first
                if let Ok(results) = crate::engine::scanner_client::remote_scan_aob(&aob) {
                    let vtype = crate::engine::scan::types::ValueType::Bytes;
                    let _ = crate::engine::scan::controller::save_scanner_results(&results);
                    crate::engine::scanner_client::display_remote_results(&results, &vtype, 1)?;
                } else {
                    crate::engine::scan::controller::aob_scan(&aob, resolved_region)?;
                }
            }
            ScanCmd::ScanString { text, unicode } => {
                crate::engine::scan::controller::scan_string(&text, unicode)?;
            }
            ScanCmd::ScanAll { value } => {
                crate::engine::scan::controller::scan_all_types(&value)?;
            }
            ScanCmd::Next { mode, value, value_type } => {
                let mode_enum = crate::engine::scan::types::ScanCompareMode::from_str(&mode)?;
                let vtype = value_type
                    .map(|t| crate::engine::scan::types::ValueType::from_str(&t))
                    .transpose()?
                    .unwrap_or(crate::engine::scan::types::ValueType::I32);

                // Try scanner DLL next_scan
                let prev = crate::engine::scan::controller::get_scan_results();
                if !prev.is_empty() {
                    let mode_str = mode.to_lowercase();
                    if let Ok(results) = crate::engine::scanner_client::remote_scan_next(&prev, &mode_str, &vtype) {
                        let _ = crate::engine::scan::controller::save_scanner_results(&results);
                        crate::engine::scanner_client::display_remote_results(&results, &vtype, 1)?;
                        return Ok(());
                    }
                }
                crate::engine::scan::controller::next_scan(mode_enum, value.as_deref(), Some(&vtype))?;
            }
        },
        Cmd::Disasm { address, count } => {
            let addr = parse_address(&address)?;
            #[cfg(feature = "iced")]
            {
                crate::engine::disasm::disassemble(addr, count)?;
            }
            #[cfg(not(feature = "iced"))]
            {
                println!("[disasm] address: 0x{:X}, count: {} — build with: cargo build --features iced", addr, count);
            }
        }
        Cmd::Asm { instructions } => {
            #[cfg(feature = "iced")]
            {
                crate::engine::asm::assemble_instructions(&instructions)?;
            }
            #[cfg(not(feature = "iced"))]
            {
                println!("[asm] {:?} — build with: cargo build --features iced", instructions);
            }
        }
        Cmd::Inject { mode, payload } => {
            match mode.as_str() {
                "dll" | "d" => {
                    crate::engine::inject::inject_dll(&payload)?;
                }
                "shellcode" | "sc" | "code" => {
                    // Parse hex bytes
                    let code = hex_to_bytes(&payload)?;
                    crate::engine::inject::inject_shellcode(&code)?;
                }
                _ => anyhow::bail!("Unknown injection mode: {}. Use 'dll' or 'shellcode'.", mode),
            }
        }
        Cmd::Pointer { address, max_depth, max_offset, save, resume } => {
            if let Some(path) = &resume {
                let chains = crate::engine::pointer::load_chains(path)?;
                crate::engine::pointer::resume_scan(&chains, max_depth, max_offset, 200)?;
                if let Some(p) = &save { crate::engine::pointer::save_chains(&chains, p)?; }
            } else {
                let addr = parse_address(&address)?;
                let chains = crate::engine::pointer::find_pointer_chains(addr, max_depth, max_offset, 200)?;
                if let Some(p) = &save { crate::engine::pointer::save_chains(&chains, p)?; }
            }
        }
        Cmd::Dissect { cmd } => match cmd {
            DissectCmd::Add { name, base, offset, vtype } => {
                let base = parse_address(&base)?;
                let offset = parse_address(&offset)?;
                crate::engine::dissect::add_field(&name, base, offset, &vtype)?;
            }
            DissectCmd::Show => { crate::engine::dissect::show_structure()?; }
            DissectCmd::Watch { interval, count } => { crate::engine::dissect::watch_structure(interval, count)?; }
            DissectCmd::Load { path } => { crate::engine::dissect::load_structure(&path)?; }
            DissectCmd::Save { path } => { crate::engine::dissect::save_structure(&path)?; }
            DissectCmd::Clear => { crate::engine::dissect::clear_structure(); }
        },
        Cmd::Compare { cmd } => match cmd {
            CompareCmd::Save { base, size, extra, path } => {
                let mut bases = vec![];
                let b = parse_address(&base)?;
                let s = parse_address(&size)?;
                bases.push((b, s));
                for e in &extra {
                    let (x, y) = e.split_once("..").ok_or_else(|| anyhow::anyhow!("Extra format: 0xBASE..0xSIZE"))?;
                    bases.push((parse_address(x.trim())?, parse_address(y.trim())?));
                }
                crate::engine::compare::save_snapshot(&bases, &path)?;
            }
            CompareCmd::Diff { path } => {
                let snap = crate::engine::compare::load_snapshot(&path)?;
                let changes = crate::engine::compare::diff_snapshot(&snap)?;
                crate::engine::compare::display_diff(&changes, 200);
            }
            CompareCmd::DiffTwo { first, second } => {
                let s1 = crate::engine::compare::load_snapshot(&first)?;
                let s2 = crate::engine::compare::load_snapshot(&second)?;
                let changes = crate::engine::compare::diff_two_snapshots(&s1, &s2);
                crate::engine::compare::display_diff(&changes, 200);
            }
        },
        Cmd::Exec { file, inline } => {
            if let Some(script) = inline {
                crate::engine::autoasm::execute_script(&script)?;
            } else if let Some(path) = file {
                let content = std::fs::read_to_string(&path)
                    .context(format!("Failed to read script: {}", path))?;
                crate::engine::autoasm::execute_script(&content)?;
            } else {
                anyhow::bail!("Use 'ce exec FILE' or 'ce exec -e \"SCRIPT\"'");
            }
        }
        Cmd::SetInt3 { address } => {
            let addr = parse_address(&address)?;
            crate::engine::debugger::set_int3(addr)?;
        }
        Cmd::RestoreInt3 => {
            crate::engine::debugger::restore_int3()?;
        }
        Cmd::StepInto => {
            crate::engine::debugger::step_into()?;
        }
        Cmd::Breakpoint(bp_cmd) => match bp_cmd {
            BreakpointCmd::Set { address, bptype, size } => {
                let addr = parse_address(&address)?;
                let bt = match bptype.as_str() {
                    "execute" | "e" | "exec" => crate::engine::debugger::BreakpointType::Execute,
                    "read" | "r" => crate::engine::debugger::BreakpointType::ReadWrite { size },
                    "write" | "w" => crate::engine::debugger::BreakpointType::Write { size },
                    _ => anyhow::bail!("Invalid breakpoint type: {}. Use execute/read/write.", bptype),
                };
                crate::engine::debugger::set_breakpoint(addr, bt)?;
            }
            BreakpointCmd::List => {
                crate::engine::debugger::list_breakpoints()?;
            }
            BreakpointCmd::Remove { id } => {
                crate::engine::debugger::remove_breakpoint(id)?;
            }
        },
        Cmd::Registers => {
            crate::engine::debugger::read_registers()?;
        }
        Cmd::SetReg { reg, value } => {
            let val = parse_value_u64(&value)?;
            crate::engine::debugger::set_register(&reg, val)?;
        }
        Cmd::Speed { multiplier } => {
            crate::engine::speedhack::set_speed(multiplier)?;
        }
    }

    Ok(())
}

fn parse_host_port(s: &str) -> Result<(String, u16)> {
    let parts: Vec<&str> = s.rsplitn(2, ':').collect();
    if parts.len() == 2 {
        let port: u16 = parts[0].parse().context("Invalid port")?;
        Ok((parts[1].to_string(), port))
    } else {
        Ok((parts[0].to_string(), 52736))
    }
}

fn parse_address(s: &str) -> Result<usize> {
    let s = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    Ok(usize::from_str_radix(s, 16)?)
}

fn parse_region(s: &str) -> Result<(usize, usize)> {
    let parts: Vec<&str> = s.split("..").collect();
    if parts.len() != 2 {
        anyhow::bail!("Invalid region format. Use START..END (e.g. 0x400000..0x500000)");
    }
    Ok((parse_address(parts[0])?, parse_address(parts[1])?))
}

/// Resolve a module name to its memory region (base..base+size).
/// Returns None if no module specified; `-m` takes priority over `-r`.
fn resolve_region(region: Option<String>, module: Option<String>) -> Result<Option<(usize, usize)>> {
    if let Some(module_name) = &module {
        let modules = crate::engine::process::list_modules_raw()?;
        for (name, base, size) in &modules {
            let fname = std::path::Path::new(name)
                .file_name()
                .map(|f| f.to_string_lossy().to_lowercase())
                .unwrap_or_else(|| name.to_lowercase());
            if fname.contains(&module_name.to_lowercase()) {
                println!("Module '{}': base=0x{:X}, size=0x{:X}", name, base, size);
                return Ok(Some((*base, base + size)));
            }
        }
        anyhow::bail!(
            "Module '{}' not found. Available modules: {}",
            module_name,
            modules.iter().map(|(n, _, _)| n.as_str()).collect::<Vec<_>>().join(", ")
        );
    }
    region.map(|r| parse_region(&r)).transpose()
}

fn parse_output_format(s: &str) -> crate::cli::OutputFormat {
    match s.to_lowercase().as_str() {
        "json" => crate::cli::OutputFormat::Json,
        "raw" => crate::cli::OutputFormat::Raw,
        _ => crate::cli::OutputFormat::Table,
    }
}

fn parse_value_u64(s: &str) -> Result<u64> {
    let s = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(s, 16)
        .or_else(|_| s.parse::<u64>())
        .context("Invalid number")
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>> {
    let hex = hex.replace(" ", "").replace(",", "");
    if hex.len() % 2 != 0 {
        anyhow::bail!("Hex string must have even number of hex digits");
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in 0..hex.len() / 2 {
        bytes.push(
            u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .context(format!("Invalid hex byte at position {}", i * 2))?,
        );
    }
    Ok(bytes)
}
