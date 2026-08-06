//! Parse and dispatch CLI commands.

use anyhow::{bail, Context, Result};
use clap::{CommandFactory, Parser};
use serde::Serialize;
use std::io::{self, Write};
use std::str::FromStr;

use crate::cli::app::{
    Cli, Cmd, FreezeCmd, InspectCmd, PatchCmd, PointerCmd, PointerMapCmd, RecoverCmd,
    RecoverDomain, ScanCmd, ScriptCmd, ScriptTemplateCmd, StateCmd, StructureCmd,
    StructureSnapshotCmd, TableCmd, TableSymbolCmd, TraceCmd, TraceDataBackend, TraceKindFilter,
};
use crate::engine::scan::types::{ScanCompareMode, ValueType};
use crate::engine::task::{FreezeConfig, TaskInfo, TaskState, WatchConfig, WatchSnapshot};
use crate::engine::value::{ValueCodec, ValueRadix};
use crate::output::OutputFormat;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExecutionMode {
    OneShot,
    Repl,
}

pub fn run() -> i32 {
    if let Err(error) = crate::interrupt::install() {
        crate::output::print_error(OutputFormat::Table, "startup", 10, &format!("{error:#}"));
        return 10;
    }
    let cli = Cli::parse();
    let diagnostic_output = if cli.output.eq_ignore_ascii_case("json") {
        OutputFormat::Json
    } else {
        OutputFormat::Table
    };
    let command_name = cli.command.as_ref().map_or("help", command_name);
    match execute(cli) {
        Ok(()) => 0,
        Err(error) => {
            let code = classify_exit_code(&error);
            crate::output::print_error(
                diagnostic_output,
                command_name,
                code,
                &format!("{error:#}"),
            );
            code
        }
    }
}

fn execute(cli: Cli) -> Result<()> {
    if let Some(state_dir) = &cli.state_dir {
        crate::state::configure(state_dir);
    }
    let output = parse_output_format(&cli.output)?;
    let radix = ValueRadix::from_str(&cli.radix)?;
    let engine = crate::engine::Engine::new();

    let Some(command) = cli.command else {
        Cli::command().print_help()?;
        println!();
        return Ok(());
    };

    if let Cmd::Repl { target } = command {
        let target = target.or(cli.process);
        if let Some(target) = target {
            crate::engine::process::attach_process(&engine, &target)?;
        }
        if let Some(table) = cli.table {
            crate::engine::ctfile::load(&engine, &table.to_string_lossy())?;
        }
        return crate::cli::repl::run_repl(&engine);
    }

    if let Some(target) = cli.process {
        crate::engine::process::attach_process(&engine, &target)?;
    }

    if let Some(table) = cli.table {
        crate::engine::ctfile::load(&engine, &table.to_string_lossy())?;
    }

    handle_cmd(&engine, command, output, radix, ExecutionMode::OneShot)
}

fn command_name(command: &Cmd) -> &'static str {
    match command {
        Cmd::Ps { .. } => "process.list",
        Cmd::Attach { .. } => "process.attach",
        Cmd::Detach => "process.detach",
        Cmd::Status { .. } => "process.status",
        Cmd::Modules { .. } => "process.modules",
        Cmd::Read { .. } => "memory.read",
        Cmd::Write { .. } => "memory.write",
        Cmd::Scan(_) => "scan",
        Cmd::Pointer(_) => "pointer",
        Cmd::Inspect(_) => "inspect.structure",
        Cmd::Freeze(_) => "freeze",
        Cmd::Patch(_) => "patch",
        Cmd::Script(_) => "script",
        Cmd::State(_) => "state",
        Cmd::Recover(_) => "recover",
        Cmd::Watch { .. } => "watch",
        Cmd::Trace(_) => "trace",
        Cmd::Dump { .. } => "memory.dump",
        Cmd::Disasm { .. } => "memory.disasm",
        Cmd::Asm { .. } => "asm",
        Cmd::Table(_) => "table",
        Cmd::Completion { .. } => "completion",
        Cmd::Repl { .. } => "repl",
    }
}

fn classify_exit_code(error: &anyhow::Error) -> i32 {
    let message = format!("{error:#}").to_ascii_lowercase();

    if message.contains("cancelled by ctrl+c") {
        return 130;
    }

    if [
        "lock is poisoned",
        "session id space exhausted",
        "decoder returned an instruction outside",
    ]
    .iter()
    .any(|needle| message.contains(needle))
    {
        return 10;
    }
    if ["partial memory", "was partial", "only completed partially"]
        .iter()
        .any(|needle| message.contains(needle))
    {
        return 7;
    }
    if [
        "no process attached",
        "no active target",
        "no active target session",
        "target process has exited",
        "process identity",
    ]
    .iter()
    .any(|needle| message.contains(needle))
    {
        return 3;
    }
    if [
        "readprocessmemory",
        "writeprocessmemory",
        "openprocess",
        "virtualprotect",
        "access is denied",
        "failed to open process",
        "enumprocessmodules failed",
        "getprocesstimes failed",
        "iswow64process",
    ]
    .iter()
    .any(|needle| message.contains(needle))
    {
        return 4;
    }
    if [
        "not found",
        "no process matching",
        "unknown symbol or module",
        "unknown symbol",
        "no previous scan",
        "index ",
    ]
    .iter()
    .any(|needle| message.contains(needle))
    {
        return 5;
    }
    if [
        "available only in the repl",
        "cannot be started from inside the repl",
        "does not belong to the attached process",
        "unsupported scan session version",
        "scan target mismatch",
        "restore conflict",
        "stale target identity",
        "different target identity",
        "patch repository operation is already running",
    ]
    .iter()
    .any(|needle| message.contains(needle))
    {
        return 6;
    }
    2
}

pub fn handle_cmd_internal(
    engine: &crate::engine::Engine,
    cmd: Cmd,
    radix: ValueRadix,
) -> Result<()> {
    handle_cmd(engine, cmd, OutputFormat::Table, radix, ExecutionMode::Repl)
}

fn handle_cmd(
    engine: &crate::engine::Engine,
    cmd: Cmd,
    output: OutputFormat,
    radix: ValueRadix,
    mode: ExecutionMode,
) -> Result<()> {
    match cmd {
        Cmd::Ps { name } => {
            let processes = crate::engine::process::list_processes(engine, name.as_deref())?;
            render_process_list(output, &processes)?;
        }
        Cmd::Attach { target } => {
            require_repl(
                mode,
                "attach",
                "use --process TARGET for a one-shot command",
            )?;
            let info = crate::engine::process::attach_process(engine, &target)?;
            render_process_info(output, &info)?;
        }
        Cmd::Detach => {
            require_repl(
                mode,
                "detach",
                "one-shot commands do not retain attachments",
            )?;
            let detached = crate::engine::process::detach_process(engine)?;
            match detached {
                Some(info) => crate::output::print_message(
                    output,
                    &format!("Detached from {} (PID {})", info.name, info.pid),
                ),
                None => crate::output::print_message(output, "No process is attached"),
            }
        }
        Cmd::Status { all } => {
            let info = crate::engine::process::show_info(engine)?;
            if all {
                render_current_status(engine, output, &info, radix)?;
            } else {
                render_process_info(output, &info)?;
            }
        }
        Cmd::Modules { name } => {
            let modules = crate::engine::process::list_modules(engine, name.as_deref())?;
            render_modules(output, &modules)?;
        }
        Cmd::Read {
            address,
            value_type,
            count,
        } => {
            let address = resolve_address(engine, &address)?;
            let value_type = ValueType::from_str(&value_type)?;
            let result = crate::engine::memory::read_memory(engine, address, &value_type, count)?;
            let is_64bit = engine
                .active_target()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?
                .info()
                .is_64bit;
            render_memory_read(output, &result, radix, is_64bit)?;
        }
        Cmd::Write {
            address,
            value,
            value_type,
        } => {
            let address = resolve_address(engine, &address)?;
            let value_type = ValueType::from_str(&value_type)?;
            let result = crate::engine::memory::write_memory(engine, address, &value, &value_type)?;
            let is_64bit = engine
                .active_target()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?
                .info()
                .is_64bit;
            render_memory_write(output, &result, radix, is_64bit)?;
        }
        Cmd::Scan(scan) => handle_scan(engine, scan, output, radix)?,
        Cmd::Pointer(pointer) => handle_pointer(engine, pointer, output)?,
        Cmd::Inspect(inspect) => handle_inspect(engine, inspect, output)?,
        Cmd::Freeze(freeze) => handle_freeze(engine, freeze, output, radix, mode)?,
        Cmd::Patch(patch) => handle_patch(engine, patch, output)?,
        Cmd::Script(script) => handle_script(engine, script, output)?,
        Cmd::State(state) => handle_state(engine, state, output)?,
        Cmd::Recover(recover) => handle_recover(engine, recover, output)?,
        Cmd::Watch {
            addresses,
            value_type,
            interval,
            count,
            size,
        } => handle_watch(
            engine,
            addresses,
            &value_type,
            interval,
            count,
            size,
            output,
            radix,
        )?,
        Cmd::Trace(trace) => handle_trace(engine, trace, output)?,
        Cmd::Dump { address, count } => {
            let result =
                crate::engine::dump::hex_dump(engine, resolve_address(engine, &address)?, count)?;
            render_dump(output, &result)?;
        }
        Cmd::Disasm { address, count } => {
            let instructions = crate::engine::disasm::disassemble(
                engine,
                resolve_address(engine, &address)?,
                count,
            )?;
            render_disassembly(output, &instructions)?;
        }
        Cmd::Asm {
            instructions,
            bitness,
            ip,
        } => {
            let result = crate::engine::asm::assemble_instructions(
                &instructions,
                bitness,
                parse_u64_literal(&ip).context("Invalid assembly IP")?,
            )?;
            render_assembly(output, &result)?;
        }
        Cmd::Table(table) => handle_table(engine, table, output, radix, mode)?,
        Cmd::Completion { shell } => {
            require_one_shot(mode, "completion")?;
            match shell {
                crate::cli::app::CompletionShell::Powershell => {
                    crate::cli::completion::generate_powershell(
                        Cli::command(),
                        "ce",
                        &mut io::stdout(),
                    )?;
                }
            }
        }
        Cmd::Repl { .. } => bail!("a REPL cannot be started from inside the REPL"),
    }
    Ok(())
}

fn require_one_shot(mode: ExecutionMode, command: &str) -> Result<()> {
    if mode == ExecutionMode::Repl {
        bail!("{command} is available only as a one-shot command");
    }
    Ok(())
}

fn handle_script(
    engine: &crate::engine::Engine,
    command: ScriptCmd,
    output: OutputFormat,
) -> Result<()> {
    match command {
        ScriptCmd::Check { file, bitness } => {
            let plan = crate::engine::auto_assembler::check_file(&file, bitness)?;
            match output {
                OutputFormat::Json => crate::output::print_command_result("script.check", &plan),
                OutputFormat::Raw => {
                    println!(
                        "{}\t{}\t{}\t{}",
                        plan.source,
                        plan.bitness,
                        plan.enable.statement_count,
                        plan.disable.statement_count
                    );
                    Ok(())
                }
                OutputFormat::Table => {
                    crate::output::print_results(
                        output,
                        &[&plan],
                        &["Source", "Bitness", "Enable", "Disable"],
                        |plan| {
                            vec![
                                plan.source.clone(),
                                plan.bitness.to_string(),
                                plan.enable.statement_count.to_string(),
                                plan.disable.statement_count.to_string(),
                            ]
                        },
                    );
                    Ok(())
                }
            }
        }
        ScriptCmd::Enable { file } => {
            let instance = crate::engine::auto_assembler::enable(engine, &file)?;
            render_script_instances(output, "script.enable", &[instance])
        }
        ScriptCmd::Disable { id } => {
            let instance = crate::engine::auto_assembler::disable(engine, &id)?;
            render_script_instances(output, "script.disable", &[instance])
        }
        ScriptCmd::List => {
            let instances = crate::engine::auto_assembler::list_instances(engine)?;
            render_script_instances(output, "script.list", &instances)
        }
        ScriptCmd::Template(template) => handle_script_template(template, output),
    }
}

#[derive(Debug, Serialize)]
struct ScriptTemplateResult {
    schema_version: u32,
    kind: String,
    executable: bool,
    script: String,
    warnings: Vec<String>,
}

fn handle_script_template(command: ScriptTemplateCmd, output: OutputFormat) -> Result<()> {
    let (kind, executable, script, warnings) = match command {
        ScriptTemplateCmd::CodeInjection { address, expected, lines } => {
            let payload = if lines.is_empty() { vec!["nop".to_string()] } else { lines };
            let body = payload.join("\n");
            ("code_injection", false, format!("[ENABLE]\nalloc(newmem,4096,{address})\nassert({address},{expected})\nnewmem:\n{body}\n{address}:\njmp newmem\n[DISABLE]\n{address}:\ndb {expected}\ndealloc(newmem)\n"), vec!["Draft only: review overwritten instruction boundaries and preserve/relocate original code before enabling".into()])
        }
        ScriptTemplateCmd::ApiHook { address, replacement, bitness, calling_convention } => {
            ("api_hook", false, format!("// API hook draft\n// bitness: {bitness}, calling convention: {calling_convention}\n// replacement: {replacement}\n[ENABLE]\nassert({address},<original bytes>)\n// TODO: allocate a trampoline, preserve registers/stack, and jump to replacement\n[DISABLE]\n// TODO: restore original bytes\n"), vec!["Draft only: ABI, stack cleanup, prologue length, thread safety, and replacement lifetime must be verified".into()])
        }
        ScriptTemplateCmd::CodeRelocation { address, expected } => {
            ("code_relocation", false, format!("[ENABLE]\nalloc(newmem,4096,{address})\nassert({address},{expected})\nnewmem:\n// TODO: relocated original instructions\n{address}:\njmp newmem\n[DISABLE]\n{address}:\ndb {expected}\ndealloc(newmem)\n"), vec!["Draft only: use iced-x86 relocation for RIP-relative instructions and internal branches; raw db copying is unsafe".into()])
        }
        ScriptTemplateCmd::CallLua { function } => {
            ("call_ce_lua_function", false, format!("// CE Lua client draft\n// function: {function}\n// This CLI deliberately does not load luaclient or execute Lua.\n[ENABLE]\n// TODO: call the explicitly reviewed Lua bridge\n[DISABLE]\n// no mutation\n"), vec!["Check-only by design: Lua execution is outside the transactional safety boundary".into()])
        }
        ScriptTemplateCmd::AobInjection { module, pattern, symbol } => {
            ("aob_injection", false, format!("[ENABLE]\naobscanmodule({symbol},{module},{pattern})\nalloc(newmem,4096,{symbol})\nnewmem:\n// TODO: payload and relocated original code\n{symbol}:\njmp newmem\nregistersymbol({symbol})\n[DISABLE]\nunregistersymbol({symbol})\n// TODO: restore the unique AOB bytes\ndealloc(newmem)\n"), vec!["Draft only: the AOB must be unique in the selected module and the original instruction block must be decoded before patching".into()])
        }
        ScriptTemplateCmd::FullInjection { address, expected } => {
            ("full_injection", false, format!("define(address,{address})\ndefine(bytes,{expected})\n[ENABLE]\nassert(address,bytes)\nalloc(newmem,4096,address)\nnewmem:\n// TODO: payload\naddress:\njmp newmem\n[DISABLE]\naddress:\ndb bytes\ndealloc(newmem)\n"), vec!["Draft only: define/assert expansion and original instruction relocation require review before enabling".into()])
        }
        ScriptTemplateCmd::CtFramework => {
            ("ct_framework", false, "[ENABLE]\n// TODO: add reviewed symbols, allocations, and patches\n[DISABLE]\n// TODO: restore bytes, unregister symbols, and dealloc caves\n".into(), vec!["Framework only: no target mutation is performed by template generation".into()])
        }
    };
    let result = ScriptTemplateResult {
        schema_version: 1,
        kind: kind.into(),
        executable,
        script,
        warnings,
    };
    match output {
        OutputFormat::Json => crate::output::print_command_result("script.template", &result),
        OutputFormat::Raw => {
            print!("{}", result.script);
            Ok(())
        }
        OutputFormat::Table => {
            println!(
                "{} (executable: {})\n{}",
                result.kind, result.executable, result.script
            );
            for warning in result.warnings {
                println!("warning: {warning}");
            }
            Ok(())
        }
    }
}

fn handle_state(
    engine: &crate::engine::Engine,
    command: StateCmd,
    output: OutputFormat,
) -> Result<()> {
    match command {
        StateCmd::List => {
            let inventory = crate::engine::state_inventory::list(engine)?;
            if output == OutputFormat::Json {
                return crate::output::print_command_result("state.list", &inventory);
            }
            crate::output::print_results(
                output,
                &inventory.entries,
                &[
                    "Domain",
                    "ID",
                    "Kind",
                    "State",
                    "Ownership",
                    "Target",
                    "Status",
                    "Updated",
                    "Recoverable",
                    "Error",
                ],
                |entry| {
                    vec![
                        entry.domain.as_str().into(),
                        entry.id.clone(),
                        entry.kind.clone(),
                        entry.state.clone(),
                        entry.ownership.as_str().into(),
                        entry.target.pid.to_string(),
                        entry.target_status.as_str().into(),
                        entry.updated_at_unix_ms.to_string(),
                        entry.recoverable.to_string(),
                        entry.last_error.clone().unwrap_or_else(|| "-".into()),
                    ]
                },
            );
            Ok(())
        }
        StateCmd::Prune {
            older_than_days,
            apply,
        } => {
            if apply {
                let result = crate::engine::state_prune::apply(older_than_days)?;
                if output == OutputFormat::Json {
                    return crate::output::print_command_result("state.prune.apply", &result);
                }
                crate::output::print_results(
                    output,
                    &result.entries,
                    &["Domain", "ID", "State", "Target", "Updated", "Quarantine"],
                    |entry| {
                        vec![
                            entry.entry.domain.as_str().into(),
                            entry.entry.id.clone(),
                            entry.entry.state.clone(),
                            entry.entry.target.pid.to_string(),
                            entry.entry.updated_at_unix_ms.to_string(),
                            entry.quarantined_path.clone(),
                        ]
                    },
                );
                Ok(())
            } else {
                let plan = crate::engine::state_prune::plan(older_than_days)?;
                if output == OutputFormat::Json {
                    return crate::output::print_command_result("state.prune.plan", &plan);
                }
                let rows = plan
                    .candidates
                    .iter()
                    .map(|entry| {
                        (
                            "candidate".to_string(),
                            entry.domain.as_str().to_string(),
                            entry.id.clone(),
                            entry.state.clone(),
                            entry.target.pid.to_string(),
                            entry.updated_at_unix_ms.to_string(),
                            "-".to_string(),
                        )
                    })
                    .chain(plan.blocked.iter().map(|entry| {
                        (
                            "blocked".to_string(),
                            entry.domain.as_str().to_string(),
                            entry.id.clone(),
                            "released".to_string(),
                            "-".to_string(),
                            "-".to_string(),
                            format!("{}: {}", entry.reason, entry.referenced_by.join(", ")),
                        )
                    }))
                    .collect::<Vec<_>>();
                crate::output::print_results(
                    output,
                    &rows,
                    &[
                        "Disposition",
                        "Domain",
                        "ID",
                        "State",
                        "Target",
                        "Updated",
                        "Reason",
                    ],
                    |entry| {
                        vec![
                            entry.0.clone(),
                            entry.1.clone(),
                            entry.2.clone(),
                            entry.3.clone(),
                            entry.4.clone(),
                            entry.5.clone(),
                            entry.6.clone(),
                        ]
                    },
                );
                Ok(())
            }
        }
    }
}

fn handle_recover(
    engine: &crate::engine::Engine,
    command: RecoverCmd,
    output: OutputFormat,
) -> Result<()> {
    match command {
        RecoverCmd::List => {
            let plans = crate::engine::recovery::list(engine)?;
            render_recovery_plans(output, "recover.list", &plans)
        }
        RecoverCmd::Show { domain, id } => {
            let plan = crate::engine::recovery::show(engine, recovery_domain(domain), &id)?;
            if output == OutputFormat::Json {
                return crate::output::print_command_result("recover.show", &plan);
            }
            render_recovery_plans(output, "recover.show", &[plan])
        }
        RecoverCmd::Apply { domain, id } => {
            let result = crate::engine::recovery::apply(engine, recovery_domain(domain), &id)?;
            if output == OutputFormat::Json {
                return crate::output::print_command_result("recover.apply", &result);
            }
            crate::output::print_results(
                output,
                &[result],
                &["Domain", "ID", "Previous", "State", "Patch", "Message"],
                |result| {
                    vec![
                        result.domain.as_str().into(),
                        result.id.clone(),
                        result.previous_state.clone(),
                        result.state.clone(),
                        result.patch_id.clone().unwrap_or_else(|| "-".into()),
                        result.message.clone(),
                    ]
                },
            );
            Ok(())
        }
    }
}

fn recovery_domain(domain: RecoverDomain) -> crate::engine::recovery::RecoveryDomain {
    match domain {
        RecoverDomain::Patch => crate::engine::recovery::RecoveryDomain::Patch,
        RecoverDomain::Script => crate::engine::recovery::RecoveryDomain::Script,
    }
}

fn render_recovery_plans(
    output: OutputFormat,
    command: &'static str,
    plans: &[crate::engine::recovery::RecoveryPlanEntry],
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result(command, plans);
    }
    crate::output::print_results(
        output,
        plans,
        &[
            "Domain",
            "ID",
            "State",
            "Target",
            "Status",
            "Action",
            "Applicable",
            "Patch",
            "Summary",
        ],
        |plan| {
            vec![
                plan.domain.as_str().into(),
                plan.id.clone(),
                plan.state.clone(),
                plan.target.pid.to_string(),
                plan.target_status.as_str().into(),
                plan.action.as_str().into(),
                plan.applicable.to_string(),
                plan.patch_id.clone().unwrap_or_else(|| "-".into()),
                plan.summary.clone(),
            ]
        },
    );
    Ok(())
}

fn render_script_instances(
    output: OutputFormat,
    command: &'static str,
    instances: &[crate::engine::auto_assembler::ScriptInstance],
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result(command, instances);
    }
    crate::output::print_results(
        output,
        instances,
        &["ID", "State", "Address", "Patch", "Source"],
        |instance| {
            vec![
                instance.id.clone(),
                instance.state.as_str().to_string(),
                instance.resolved_address.clone(),
                instance.patch_id.clone().unwrap_or_else(|| "-".into()),
                instance.source.clone(),
            ]
        },
    );
    Ok(())
}

fn handle_patch(
    engine: &crate::engine::Engine,
    command: PatchCmd,
    output: OutputFormat,
) -> Result<()> {
    match command {
        PatchCmd::Write {
            address,
            expect,
            bytes,
        } => {
            let bytes = crate::engine::patch::parse_hex(&bytes.join(" "))?;
            let request = crate::engine::patch::PatchRequest {
                address_expression: address,
                expected_address: None,
                bytes,
            };
            let record = if let Some(expect) = expect {
                let expected = crate::engine::patch::parse_hex(&expect)?;
                crate::engine::patch::apply_asserted(engine, request, expected)?
            } else {
                crate::engine::patch::apply(engine, request)?
            };
            render_patch_records(output, "patch.write", &[patch_view_for_result(record)])
        }
        PatchCmd::Nop {
            address,
            count,
            instructions,
        } => {
            let length = match count {
                Some(bytes) => crate::engine::patch::NopLength::Bytes(bytes),
                None => crate::engine::patch::NopLength::Instructions(instructions.unwrap_or(1)),
            };
            let request = crate::engine::patch::plan_nop(engine, address, length)?;
            let record = crate::engine::patch::apply(engine, request)?;
            render_patch_records(output, "patch.nop", &[patch_view_for_result(record)])
        }
        PatchCmd::Jump {
            address,
            target,
            overwrite,
        } => {
            let overwrite_plan = crate::engine::patch::plan_nop(
                engine,
                address.clone(),
                crate::engine::patch::NopLength::Bytes(overwrite),
            )?;
            let source = overwrite_plan
                .expected_address
                .expect("NOP planner always binds the resolved address");
            let destination = resolve_address(engine, &target)? as u64;
            let bitness = if engine
                .active_target()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?
                .info()
                .is_64bit
            {
                64
            } else {
                32
            };
            let mut bytes = crate::engine::asm::assemble_jump(source, destination, bitness)?;
            if bytes.len() > overwrite {
                bail!(
                    "Encoded jump requires {} bytes but overwrite length is {overwrite}",
                    bytes.len()
                );
            }
            bytes.resize(overwrite, 0x90);
            let record = crate::engine::patch::apply(
                engine,
                crate::engine::patch::PatchRequest {
                    address_expression: address,
                    expected_address: Some(source),
                    bytes,
                },
            )?;
            render_patch_records(output, "patch.jump", &[patch_view_for_result(record)])
        }
        PatchCmd::Inject {
            address,
            bytes,
            expect,
            overwrite,
            preserve_original,
        } => {
            let payload = crate::engine::patch::parse_hex(&bytes.join(" "))?;
            let request = crate::engine::patch::InjectionRequest {
                address_expression: address,
                overwrite,
                payload,
                preserve_original,
            };
            let record = match expect {
                Some(expect) => crate::engine::patch::inject_asserted(
                    engine,
                    request,
                    crate::engine::patch::parse_hex(&expect)?,
                )?,
                None => crate::engine::patch::inject(engine, request)?,
            };
            render_patch_records(output, "patch.inject", &[patch_view_for_result(record)])
        }
        PatchCmd::InjectAsm {
            address,
            instructions,
            expect,
            overwrite,
            preserve_original,
        } => {
            let source_address = resolve_address(engine, &address)? as u64;
            let bitness = if engine
                .active_target()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?
                .info()
                .is_64bit
            {
                64
            } else {
                32
            };
            let payload =
                crate::engine::asm::assemble_instructions(&instructions, bitness, source_address)?
                    .bytes;
            let request = crate::engine::patch::InjectionRequest {
                address_expression: address,
                overwrite,
                payload,
                preserve_original,
            };
            let record = match expect {
                Some(expect) => crate::engine::patch::inject_asserted(
                    engine,
                    request,
                    crate::engine::patch::parse_hex(&expect)?,
                )?,
                None => crate::engine::patch::inject(engine, request)?,
            };
            render_patch_records(output, "patch.inject_asm", &[patch_view_for_result(record)])
        }
        PatchCmd::List => {
            let patches = crate::engine::patch::list(engine)?;
            render_patch_records(output, "patch.list", &patches)
        }
        PatchCmd::Restore { id, force } => {
            let record = crate::engine::patch::restore(engine, &id, force)?;
            render_patch_records(output, "patch.restore", &[patch_view_for_result(record)])
        }
    }
}

fn patch_view_for_result(
    record: crate::engine::patch::PatchRecord,
) -> crate::engine::patch::PatchView {
    crate::engine::patch::PatchView {
        record,
        target_status: "current",
    }
}

fn render_patch_records(
    output: OutputFormat,
    command: &'static str,
    patches: &[crate::engine::patch::PatchView],
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result(command, patches);
    }
    crate::output::print_results(
        output,
        patches,
        &[
            "ID", "State", "Target", "Address", "Cave", "Bytes", "Status", "Error",
        ],
        |patch| {
            vec![
                patch.record.id.clone(),
                patch.record.state.as_str().to_string(),
                patch.record.target.pid.to_string(),
                patch.record.resolved_address.clone(),
                patch
                    .record
                    .allocation
                    .as_ref()
                    .map(|allocation| allocation.address.clone())
                    .unwrap_or_else(|| "-".into()),
                patch.record.patched_bytes.clone(),
                patch.target_status.to_string(),
                patch
                    .record
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "-".into()),
            ]
        },
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_watch(
    engine: &crate::engine::Engine,
    addresses: Vec<String>,
    value_type: &str,
    interval_ms: u64,
    snapshots: u64,
    size: usize,
    output: OutputFormat,
    radix: ValueRadix,
) -> Result<()> {
    let interrupt_generation = crate::interrupt::generation();
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let started = session.start_watch(WatchConfig {
        addresses,
        value_type: ValueType::from_str(value_type)?,
        count: size,
        interval_ms,
        max_snapshots: snapshots,
    })?;
    let is_64bit = session.target().info().is_64bit;
    let mut first = true;
    for snapshot in started.snapshots {
        render_watch_snapshot(output, &snapshot, first, radix, is_64bit)?;
        first = false;
    }
    let task = session.wait_task(started.task.id)?;
    if task.state == TaskState::Stopped && crate::interrupt::requested_since(interrupt_generation) {
        bail!("Watch cancelled by Ctrl+C");
    }
    if task.state == TaskState::Failed {
        bail!(
            "Watch task {} failed: {}",
            task.id,
            task.last_error
                .as_deref()
                .unwrap_or("unknown watch failure")
        );
    }
    Ok(())
}

fn handle_trace(
    engine: &crate::engine::Engine,
    command: TraceCmd,
    output: OutputFormat,
) -> Result<()> {
    match command {
        TraceCmd::List {
            kind,
            pid,
            offset,
            limit,
        } => {
            let page = crate::storage::trace_store::list_page(
                &crate::storage::trace_store::TraceListQuery {
                    kind: kind.map(trace_kind),
                    target_pid: pid,
                    offset,
                    limit,
                },
            )?;
            render_trace_summaries(output, &page)
        }
        TraceCmd::Show {
            id,
            thread,
            module,
            instruction,
            unique_instruction,
            offset,
            limit,
        } => {
            let page = crate::storage::trace_store::show_page(
                &id,
                &crate::storage::trace_store::TraceHitQuery {
                    thread_id: thread,
                    module,
                    instruction,
                    unique_instruction,
                    offset,
                    limit,
                },
            )?;
            render_trace_hits(output, &page)
        }
        TraceCmd::Merge { ids } => {
            let result = crate::storage::trace_store::merge_data_traces(&ids)?;
            if output == OutputFormat::Json {
                crate::output::print_command_result("trace.merge", &result)
            } else {
                crate::output::print_results(
                    output,
                    &result.writers,
                    &[
                        "Instruction",
                        "Decoded",
                        "Module",
                        "Traces",
                        "Hits",
                        "Targets",
                        "Base",
                        "Displacement",
                    ],
                    |writer| {
                        vec![
                            writer.instruction_address.clone(),
                            writer.instruction.clone().unwrap_or_default(),
                            writer.module.clone().unwrap_or_default(),
                            writer.trace_count.to_string(),
                            writer.hit_count.to_string(),
                            writer.accessed_addresses.join(", "),
                            writer.base_registers.join(", "),
                            writer.displacements.join(", "),
                        ]
                    },
                );
                println!(
                    "common writers: {} / traces: {}",
                    result.writers.len(),
                    result.trace_ids.len()
                );
                Ok(())
            }
        }
        TraceCmd::Execute {
            address,
            count,
            timeout,
        } => {
            let session = engine
                .active_session()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?;
            let address = resolve_address(engine, &address)? as u64;
            let mut result = crate::engine::trace::execute(
                &session,
                address,
                count,
                std::time::Duration::from_millis(timeout),
            )?;
            crate::storage::trace_store::persist_execute(session.target().identity(), &mut result)
                .context("Trace completed and cleaned up, but session persistence failed")?;
            render_execute_trace(output, &result)
        }
        TraceCmd::Writes {
            address,
            size,
            backend,
            count,
            timeout,
        } => {
            let session = engine
                .active_session()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?;
            handle_data_trace(
                engine,
                &session,
                DataTraceRequest {
                    access: crate::engine::trace::DataTraceAccess::Writes,
                    address,
                    size,
                    backend: trace_data_backend(backend),
                    count,
                    timeout,
                },
                output,
            )
        }
        TraceCmd::Accesses {
            address,
            size,
            backend,
            count,
            timeout,
        } => {
            let session = engine
                .active_session()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?;
            handle_data_trace(
                engine,
                &session,
                DataTraceRequest {
                    access: crate::engine::trace::DataTraceAccess::Accesses,
                    address,
                    size,
                    backend: trace_data_backend(backend),
                    count,
                    timeout,
                },
                output,
            )
        }
    }
}

fn trace_kind(kind: TraceKindFilter) -> crate::storage::trace_store::TraceKind {
    match kind {
        TraceKindFilter::Execute => crate::storage::trace_store::TraceKind::Execute,
        TraceKindFilter::Writes => crate::storage::trace_store::TraceKind::Writes,
        TraceKindFilter::Accesses => crate::storage::trace_store::TraceKind::Accesses,
    }
}

fn trace_data_backend(backend: TraceDataBackend) -> crate::engine::trace::DataTraceBackend {
    match backend {
        TraceDataBackend::Hardware => crate::engine::trace::DataTraceBackend::Hardware,
        TraceDataBackend::Guard => crate::engine::trace::DataTraceBackend::Guard,
    }
}

struct DataTraceRequest {
    access: crate::engine::trace::DataTraceAccess,
    address: String,
    size: u32,
    backend: crate::engine::trace::DataTraceBackend,
    count: u64,
    timeout: u64,
}

fn handle_data_trace(
    engine: &crate::engine::Engine,
    session: &crate::engine::Session,
    request: DataTraceRequest,
    output: OutputFormat,
) -> Result<()> {
    let address = resolve_address(engine, &request.address)? as u64;
    let mut result = crate::engine::trace::data(
        session,
        request.access,
        address,
        request.size,
        request.backend,
        request.count,
        std::time::Duration::from_millis(request.timeout),
    )?;
    crate::storage::trace_store::persist_data(session.target().identity(), &mut result)
        .context("Data trace completed and cleaned up, but session persistence failed")?;
    render_data_trace(output, &result)
}

fn render_trace_summaries(
    output: OutputFormat,
    page: &crate::storage::trace_store::TraceListPage,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("trace.list", page);
    }
    crate::output::print_results(
        output,
        &page.traces,
        &[
            "ID",
            "Kind",
            "Target",
            "Address",
            "Size",
            "Backend",
            "Hits",
            "Status",
            "Duration",
            "Completed",
        ],
        |trace| {
            vec![
                trace.id.clone(),
                trace.kind.as_str().into(),
                trace.target.pid.to_string(),
                trace.address.clone(),
                trace
                    .size
                    .map_or_else(|| "-".into(), |size| size.to_string()),
                trace
                    .backend
                    .map_or_else(|| "-".into(), |backend| backend.as_str().into()),
                format!("{}/{}", trace.captured_hits, trace.requested_hits),
                trace.completion.as_str().into(),
                trace.duration_ms.to_string(),
                trace.completed_at_unix_ms.to_string(),
            ]
        },
    );
    Ok(())
}

fn render_trace_hits(
    output: OutputFormat,
    page: &crate::storage::trace_store::TraceHitPage,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("trace.show", page);
    }
    if output == OutputFormat::Table {
        println!(
            "Stored trace {}: {}/{} filtered hits, page {}/{}",
            page.session.id,
            page.filtered_hits,
            page.total_hits,
            page.returned,
            page.filtered_hits.saturating_sub(page.offset)
        );
    }
    let rows = page
        .hits
        .iter()
        .map(|hit| match hit {
            crate::storage::trace_store::StoredTraceHit::Execute(hit) => vec![
                hit.sequence.to_string(),
                hit.elapsed_ms.to_string(),
                hit.thread_id.to_string(),
                hit.instruction_address.clone(),
                hit.module
                    .as_ref()
                    .map(|module| module.name.clone())
                    .unwrap_or_else(|| "-".into()),
                "-".into(),
                "-".into(),
            ],
            crate::storage::trace_store::StoredTraceHit::Data(hit) => vec![
                hit.sequence.to_string(),
                hit.elapsed_ms.to_string(),
                hit.thread_id.to_string(),
                hit.instruction_address
                    .clone()
                    .unwrap_or_else(|| hit.next_instruction_address.clone()),
                hit.module
                    .as_ref()
                    .map(|module| module.name.clone())
                    .unwrap_or_else(|| "-".into()),
                hit.instruction
                    .clone()
                    .unwrap_or_else(|| "<unresolved>".into()),
                hit.memory
                    .as_ref()
                    .map(|memory| memory.effective_address.clone())
                    .unwrap_or_else(|| "-".into()),
            ],
        })
        .collect::<Vec<_>>();
    if output == OutputFormat::Raw {
        for row in rows {
            println!("{}", row.join("\t"));
        }
        return Ok(());
    }
    crate::output::print_results(
        output,
        &rows,
        &[
            "Seq",
            "Elapsed (ms)",
            "Thread",
            "Instruction",
            "Module",
            "Code",
            "Memory",
        ],
        Clone::clone,
    );
    Ok(())
}

fn render_execute_trace(
    output: OutputFormat,
    result: &crate::engine::trace::ExecuteTraceResult,
) -> Result<()> {
    match output {
        OutputFormat::Json => crate::output::print_command_result("trace.execute", result),
        OutputFormat::Raw => {
            for hit in &result.hits {
                println!("{}\t{}", hit.instruction_address, hit.thread_id);
            }
            Ok(())
        }
        OutputFormat::Table => {
            let status = if result.target_exited {
                "target exited"
            } else if result.timed_out {
                "timeout"
            } else {
                "complete"
            };
            println!(
                "Trace {} {}: {}/{} hits, {} ms ({status})",
                result.trace_id.as_deref().unwrap_or("<not-stored>"),
                result.address,
                result.captured_hits,
                result.requested_hits,
                result.duration_ms
            );
            if !result.hits.is_empty() {
                crate::output::print_results(
                    output,
                    &result.hits,
                    &["Seq", "Elapsed (ms)", "Thread", "Instruction"],
                    |hit| {
                        vec![
                            hit.sequence.to_string(),
                            hit.elapsed_ms.to_string(),
                            hit.thread_id.to_string(),
                            hit.instruction_address.clone(),
                        ]
                    },
                );
            }
            Ok(())
        }
    }
}

fn render_data_trace(
    output: OutputFormat,
    result: &crate::engine::trace::DataTraceResult,
) -> Result<()> {
    let command = match result.access {
        crate::engine::trace::DataTraceAccess::Writes => "trace.writes",
        crate::engine::trace::DataTraceAccess::Accesses => "trace.accesses",
    };
    let access = command.trim_start_matches("trace.");
    match output {
        OutputFormat::Json => crate::output::print_command_result(command, result),
        OutputFormat::Raw => {
            for hit in &result.hits {
                println!(
                    "{}\t{}\t{}",
                    hit.instruction_address
                        .as_deref()
                        .unwrap_or(&hit.next_instruction_address),
                    hit.thread_id,
                    hit.instruction.as_deref().unwrap_or("<unresolved>")
                );
            }
            Ok(())
        }
        OutputFormat::Table => {
            let status = if result.target_exited {
                "target exited"
            } else if result.timed_out {
                "timeout"
            } else {
                "complete"
            };
            println!(
                "Trace {} {access} {} ({} byte, {}): {}/{} hits, {} ms ({status})",
                result.trace_id.as_deref().unwrap_or("<not-stored>"),
                result.address,
                result.size,
                result.backend.as_str(),
                result.captured_hits,
                result.requested_hits,
                result.duration_ms
            );
            for warning in &result.warnings {
                println!("Warning: {warning}");
            }
            if !result.hits.is_empty() {
                crate::output::print_results(
                    output,
                    &result.hits,
                    &[
                        "Seq",
                        "Elapsed (ms)",
                        "Thread",
                        "Instruction",
                        "Code",
                        "Memory",
                        "Registers",
                    ],
                    |hit| {
                        let memory = hit.memory.as_ref();
                        vec![
                            hit.sequence.to_string(),
                            hit.elapsed_ms.to_string(),
                            hit.thread_id.to_string(),
                            hit.instruction_address.clone().unwrap_or_else(|| {
                                format!("? -> {}", hit.next_instruction_address)
                            }),
                            hit.instruction
                                .clone()
                                .unwrap_or_else(|| "<unresolved>".to_string()),
                            memory
                                .map(|memory| {
                                    format!(
                                        "{} {} ({} byte)",
                                        memory.access, memory.effective_address, memory.size
                                    )
                                })
                                .unwrap_or_else(|| "-".to_string()),
                            memory
                                .map(format_trace_memory_registers)
                                .unwrap_or_else(|| "-".to_string()),
                        ]
                    },
                );
            }
            Ok(())
        }
    }
}

fn format_trace_memory_registers(memory: &crate::engine::trace::DataTraceMemory) -> String {
    let mut registers = Vec::new();
    if let (Some(register), Some(value)) = (&memory.base_register, &memory.base_value) {
        registers.push(format!("{register}={value}"));
    }
    if let (Some(register), Some(value)) = (&memory.index_register, &memory.index_value) {
        registers.push(if memory.scale == 1 {
            format!("{register}={value}")
        } else {
            format!("{register}={value}*{}", memory.scale)
        });
    }
    if registers.is_empty() {
        "-".to_string()
    } else {
        registers.join(" ")
    }
}

#[derive(Serialize)]
struct WatchJsonRecord<'a> {
    schema_version: u32,
    command: &'static str,
    ok: bool,
    data: &'a WatchSnapshot,
}

fn render_watch_snapshot(
    output: OutputFormat,
    snapshot: &WatchSnapshot,
    first: bool,
    radix: ValueRadix,
    is_64bit: bool,
) -> Result<()> {
    let formatted = if radix == ValueRadix::Auto {
        None
    } else {
        let mut copy = snapshot.clone();
        for value in &mut copy.values {
            value.value = format_raw_value(&value.bytes, &value.value_type, radix, is_64bit)?;
        }
        Some(copy)
    };
    let snapshot = formatted.as_ref().unwrap_or(snapshot);
    match output {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string(&WatchJsonRecord {
                    schema_version: crate::output::OUTPUT_SCHEMA_VERSION,
                    command: "watch.snapshot",
                    ok: snapshot.ok,
                    data: snapshot,
                })?
            );
        }
        OutputFormat::Table => {
            if first {
                println!("Timestamp\tSeq\tExpression\tAddress\tType\tValue");
            }
            if let Some(error) = &snapshot.error {
                println!(
                    "{}\t{}\tERROR\t-\t-\t{}",
                    snapshot.timestamp_unix_ms, snapshot.sequence, error
                );
            } else {
                for value in &snapshot.values {
                    println!(
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        snapshot.timestamp_unix_ms,
                        snapshot.sequence,
                        value.address_expression,
                        value.address,
                        value.value_type,
                        value.value
                    );
                }
            }
        }
        OutputFormat::Raw => {
            if let Some(error) = &snapshot.error {
                println!(
                    "{}\t{}\tERROR\t{}",
                    snapshot.timestamp_unix_ms, snapshot.sequence, error
                );
            } else {
                for value in &snapshot.values {
                    println!(
                        "{}\t{}\t{}\t{}",
                        snapshot.timestamp_unix_ms, snapshot.sequence, value.address, value.value
                    );
                }
            }
        }
    }
    Ok(())
}

fn handle_freeze(
    engine: &crate::engine::Engine,
    command: FreezeCmd,
    output: OutputFormat,
    radix: ValueRadix,
    mode: ExecutionMode,
) -> Result<()> {
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let is_64bit = session.target().info().is_64bit;
    match command {
        FreezeCmd::Start {
            address,
            value,
            value_type,
            interval,
            ticks,
            no_verify,
        } => {
            if mode == ExecutionMode::OneShot && ticks.is_none() {
                bail!("one-shot freeze requires --ticks N; REPL freeze tasks run in the background")
            }
            let interrupt_generation = crate::interrupt::generation();
            let task = session.start_freeze(FreezeConfig {
                address,
                value,
                value_type: ValueType::from_str(&value_type)?,
                interval_ms: interval,
                verify: !no_verify,
                max_ticks: ticks,
            })?;
            let task = if mode == ExecutionMode::OneShot {
                session.wait_task(task.id)?
            } else {
                task
            };
            if mode == ExecutionMode::OneShot
                && task.state == TaskState::Stopped
                && crate::interrupt::requested_since(interrupt_generation)
            {
                bail!("Freeze cancelled by Ctrl+C");
            }
            render_tasks(
                output,
                "freeze.start",
                std::slice::from_ref(&task),
                radix,
                is_64bit,
            )?;
        }
        FreezeCmd::List => {
            require_repl(
                mode,
                "freeze list",
                "one-shot processes do not retain background tasks",
            )?;
            let tasks = session.list_tasks()?;
            render_tasks(output, "freeze.list", &tasks, radix, is_64bit)?;
        }
        FreezeCmd::Stop { id } => {
            require_repl(
                mode,
                "freeze stop",
                "one-shot processes do not retain background tasks",
            )?;
            let task = session.stop_task(id)?;
            render_tasks(
                output,
                "freeze.stop",
                std::slice::from_ref(&task),
                radix,
                is_64bit,
            )?;
        }
        FreezeCmd::Remove { id } => {
            require_repl(
                mode,
                "freeze remove",
                "one-shot processes do not retain background tasks",
            )?;
            let task = session.remove_task(id)?;
            render_tasks(
                output,
                "freeze.remove",
                std::slice::from_ref(&task),
                radix,
                is_64bit,
            )?;
        }
    }
    Ok(())
}

fn render_tasks(
    output: OutputFormat,
    command: &'static str,
    tasks: &[TaskInfo],
    radix: ValueRadix,
    is_64bit: bool,
) -> Result<()> {
    let tasks = if radix == ValueRadix::Auto {
        tasks.to_vec()
    } else {
        tasks
            .iter()
            .cloned()
            .map(|mut task| {
                task.value = format_text_value(&task.value, &task.value_type, radix, is_64bit)?;
                Ok(task)
            })
            .collect::<Result<Vec<_>>>()?
    };
    if output == OutputFormat::Json {
        return crate::output::print_command_result(command, &tasks);
    }
    crate::output::print_results(
        output,
        &tasks,
        &[
            "ID",
            "Kind",
            "Address",
            "Type",
            "Value",
            "Interval",
            "State",
            "Last Error",
        ],
        |task| {
            vec![
                task.id.to_string(),
                format!("{:?}", task.kind).to_ascii_lowercase(),
                task.address.clone(),
                task.value_type.clone(),
                task.value.clone(),
                format!("{} ms", task.interval_ms),
                format!("{:?}", task.state).to_ascii_lowercase(),
                task.last_error.clone().unwrap_or_default(),
            ]
        },
    );
    Ok(())
}

fn handle_scan(
    engine: &crate::engine::Engine,
    command: ScanCmd,
    output: OutputFormat,
    radix: ValueRadix,
) -> Result<()> {
    match command {
        ScanCmd::Exact {
            value,
            value_type,
            region,
            module,
        } => {
            let value_type = ValueType::from_str(&value_type)?;
            let region = resolve_region(engine, region, module)?;
            let summary = crate::engine::scan::controller::first_scan_exact(
                engine,
                &value,
                &value_type,
                region,
            )?;
            render_scan_summary(output, &summary)?;
        }
        ScanCmd::Unknown {
            value_type,
            region,
            module,
            writable,
            executable,
        } => {
            let value_type = ValueType::from_str(&value_type)?;
            let region = resolve_region(engine, region, module)?;
            let summary = crate::engine::scan::controller::first_scan_unknown_with_filters(
                engine,
                &value_type,
                region,
                writable,
                executable,
            )?;
            render_scan_summary(output, &summary)?;
        }
        ScanCmd::Aob {
            pattern,
            region,
            module,
        } => {
            let region = resolve_region(engine, region, module)?;
            let summary =
                crate::engine::scan::controller::aob_scan(engine, &pattern.join(" "), region)?;
            render_scan_summary(output, &summary)?;
        }
        ScanCmd::String {
            text,
            encoding,
            region,
            module,
            writable,
            executable,
        } => {
            let region = resolve_region(engine, region, module)?;
            let summary = crate::engine::scan::controller::scan_string_with_filters(
                engine,
                &text,
                encoding == "utf16",
                region,
                writable,
                executable,
            )?;
            render_scan_summary(output, &summary)?;
        }
        ScanCmd::Next {
            mode,
            value,
            value2,
        } => {
            let mode = ScanCompareMode::from_str(&mode)?;
            let value = match (mode, value, value2) {
                (ScanCompareMode::ValueBetween, Some(first), Some(second)) => {
                    Some(format!("{first}..{second}"))
                }
                (ScanCompareMode::ValueBetween, _, _) => {
                    bail!("scan next between requires VALUE and --value2 VALUE")
                }
                (_, _, Some(_)) => bail!("--value2 is only valid for between"),
                (_, value, None) => value,
            };
            if mode.requires_value() && value.is_none() {
                bail!("scan next {mode} requires a comparison value");
            }
            let summary =
                crate::engine::scan::controller::next_scan(engine, mode, value.as_deref(), None)?;
            render_scan_summary(output, &summary)?;
        }
        ScanCmd::Results { offset, limit } => {
            render_scan_results(engine, output, offset, limit, radix)?
        }
        ScanCmd::Status => {
            let manifest = crate::engine::scan::controller::get_scan_manifest(engine)?;
            render_scan_status(output, &manifest)?;
        }
        ScanCmd::Undo => {
            let summary = crate::engine::scan::controller::undo_scan(engine)?;
            render_scan_summary(output, &summary)?;
        }
        ScanCmd::Reset => {
            crate::engine::scan::controller::reset_session(engine)?;
            render_scan_reset(output)?;
        }
    }
    Ok(())
}

fn handle_pointer(
    engine: &crate::engine::Engine,
    command: PointerCmd,
    output: OutputFormat,
) -> Result<()> {
    match command {
        PointerCmd::Map(command) => match command {
            PointerMapCmd::Create { alignment } => {
                let session = engine
                    .active_session()?
                    .context("No process attached. Use --process TARGET or attach in the REPL")?;
                let alignment =
                    alignment.unwrap_or(u32::from(session.target().identity().pointer_width));
                let map = crate::engine::pointer_map::create(&session, alignment)?;
                render_pointer_maps(output, "pointer.map.create", &[map])
            }
            PointerMapCmd::List => {
                let maps = crate::storage::pointer_map::list()?;
                render_pointer_maps(output, "pointer.map.list", &maps)
            }
            PointerMapCmd::Show { id } => {
                let map = crate::storage::pointer_map::show(&id)?;
                render_pointer_maps(output, "pointer.map.show", &[map])
            }
        },
        PointerCmd::Resolve { base, offsets } => {
            let session = engine
                .active_session()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?;
            let base_address = u64::try_from(resolve_address(engine, &base)?)
                .context("Pointer base address exceeds the target range")?;
            let target = session.target();
            let pointer_width = usize::from(target.identity().pointer_width);
            let mut current = base_address;
            let mut steps = Vec::with_capacity(offsets.len());
            for (index, raw_offset) in offsets.iter().enumerate() {
                let offset = parse_pointer_entry_offset(raw_offset)?;
                let location =
                    usize::try_from(current).context("Pointer hop exceeds host range")?;
                let bytes =
                    crate::engine::memory::read_raw_with_target(&target, location, pointer_width)
                        .with_context(|| {
                        format!(
                            "Pointer hop {} failed while reading 0x{current:X}",
                            index + 1
                        )
                    })?;
                if bytes.len() != pointer_width {
                    bail!(
                        "Pointer hop {} at 0x{current:X} was partial: expected {pointer_width} bytes, read {}",
                        index + 1,
                        bytes.len()
                    );
                }
                let pointer = if pointer_width == 8 {
                    u64::from_le_bytes(bytes.try_into().expect("validated pointer width"))
                } else {
                    u64::from(u32::from_le_bytes(
                        bytes[..4].try_into().expect("validated pointer width"),
                    ))
                };
                let next = if offset >= 0 {
                    pointer
                        .checked_add(offset.unsigned_abs())
                        .context("Pointer offset addition overflow")?
                } else {
                    pointer
                        .checked_sub(offset.unsigned_abs())
                        .context("Pointer offset subtraction underflow")?
                };
                steps.push(PointerResolveStep {
                    level: index + 1,
                    location: format!("0x{current:X}"),
                    pointer: format!("0x{pointer:X}"),
                    offset: format_pointer_offset(offset),
                    next: format!("0x{next:X}"),
                });
                current = next;
            }
            let result = PointerResolveResult {
                base_expression: base,
                base_address: format!("0x{base_address:X}"),
                pointer_width,
                steps,
                resolved_address: format!("0x{current:X}"),
            };
            render_pointer_resolve(output, &result)
        }
        PointerCmd::Find {
            target_address,
            map,
            depth,
            max_offset,
            negative_offsets,
            alignment,
            modules,
            exclude_modules,
            max_nodes,
            max_results,
            limit,
        } => {
            let session = engine
                .active_session()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?;
            let target_address = resolve_pointer_target(engine, &target_address)?;
            let (map_id, map_alignment) = if let Some(map_id) = map {
                let map = crate::storage::pointer_map::PointerMapReader::open(&map_id)?;
                let alignment = alignment.unwrap_or(map.manifest().alignment);
                drop(map);
                (map_id, alignment)
            } else {
                let alignment =
                    alignment.unwrap_or(u32::from(session.target().identity().pointer_width));
                let map = crate::engine::pointer_map::create(&session, alignment)?;
                (map.id, alignment)
            };
            let summary = crate::engine::pointer_scan::scan(
                &map_id,
                target_address,
                crate::storage::pointer_scan::PointerScanParameters {
                    max_depth: depth,
                    max_offset,
                    negative_offsets,
                    alignment: map_alignment,
                    module_allow: modules,
                    module_deny: exclude_modules,
                    max_nodes,
                    max_results,
                },
            )?;
            let page = crate::storage::pointer_scan::page(&summary.id, 0, limit)?;
            let paths = page
                .results
                .iter()
                .map(|path| PointerFindPath {
                    module_path: path.module_path.clone(),
                    module_offset: format!("0x{:X}", path.module_offset),
                    offsets: path
                        .offsets
                        .iter()
                        .map(|offset| format_pointer_offset(*offset))
                        .collect(),
                    expression: pointer_path_expression(
                        &path.module_path,
                        path.module_offset,
                        &path.offsets,
                    ),
                    offset_cost: format!("0x{:X}", path.offset_cost),
                    survival_count: path.survival_count,
                    validation_count: path.validation_count,
                })
                .collect::<Vec<_>>();
            let result = PointerFindResult {
                map_id,
                scan_id: summary.id,
                target_address: format!("0x{target_address:X}"),
                total: page.total,
                returned: paths.len(),
                paths,
            };
            render_pointer_find(output, &result)
        }
        PointerCmd::Scan {
            map_id,
            target_address,
            depth,
            max_offset,
            negative_offsets,
            alignment,
            modules,
            exclude_modules,
            max_nodes,
            max_results,
        } => {
            let target_address = resolve_pointer_target(engine, &target_address)?;
            let map = crate::storage::pointer_map::PointerMapReader::open(&map_id)?;
            let alignment = alignment.unwrap_or(map.manifest().alignment);
            drop(map);
            let summary = crate::engine::pointer_scan::scan(
                &map_id,
                target_address,
                crate::storage::pointer_scan::PointerScanParameters {
                    max_depth: depth,
                    max_offset,
                    negative_offsets,
                    alignment,
                    module_allow: modules,
                    module_deny: exclude_modules,
                    max_nodes,
                    max_results,
                },
            )?;
            render_pointer_scan_summary(output, "pointer.scan", &summary)
        }
        PointerCmd::Results { id, offset, limit } => {
            let page = crate::storage::pointer_scan::page(&id, offset, limit)?;
            render_pointer_results(output, &page)
        }
        PointerCmd::Status { id } => {
            let summary = crate::storage::pointer_scan::show(&id)?;
            render_pointer_scan_summary(output, "pointer.status", &summary)
        }
        PointerCmd::Rescan {
            id,
            target_address,
            max_paths,
        } => {
            let session = engine
                .active_session()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?;
            let target_address = u64::try_from(resolve_address(engine, &target_address)?)
                .context("Pointer rescan address exceeds the target range")?;
            let summary =
                crate::engine::pointer_rescan::rescan(&session, &id, target_address, max_paths)?;
            render_pointer_scan_summary(output, "pointer.rescan", &summary)
        }
        PointerCmd::Compare {
            ids,
            minimum,
            offset,
            limit,
            max_paths,
        } => {
            let comparison =
                crate::engine::pointer_compare::compare(&ids, minimum, offset, limit, max_paths)?;
            render_pointer_comparison(output, &comparison)
        }
    }
}

#[derive(Debug, Serialize)]
struct PointerResolveStep {
    level: usize,
    location: String,
    pointer: String,
    offset: String,
    next: String,
}

#[derive(Debug, Serialize)]
struct PointerResolveResult {
    base_expression: String,
    base_address: String,
    pointer_width: usize,
    steps: Vec<PointerResolveStep>,
    resolved_address: String,
}

#[derive(Debug, Serialize)]
struct PointerFindPath {
    module_path: String,
    module_offset: String,
    offsets: Vec<String>,
    expression: String,
    offset_cost: String,
    survival_count: u32,
    validation_count: u32,
}

#[derive(Debug, Serialize)]
struct PointerFindResult {
    map_id: String,
    scan_id: String,
    target_address: String,
    total: u64,
    returned: usize,
    paths: Vec<PointerFindPath>,
}

fn resolve_pointer_target(engine: &crate::engine::Engine, source: &str) -> Result<u64> {
    match parse_u64_literal(source) {
        Ok(address) => Ok(address),
        Err(literal_error) => resolve_address(engine, source)
            .map(|address| address as u64)
            .with_context(|| format!("Invalid pointer target address: {literal_error:#}")),
    }
}

fn pointer_path_expression(module_path: &str, module_offset: u64, offsets: &[i64]) -> String {
    let module_name = std::path::Path::new(module_path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(module_path)
        .replace('"', "\\\"");
    let mut expression = format!("\"{module_name}\"+0x{module_offset:X}");
    for offset in offsets {
        let suffix = if *offset < 0 {
            format!("-0x{:X}", offset.unsigned_abs())
        } else {
            format!("+0x{:X}", offset.unsigned_abs())
        };
        expression = format!("[{expression}]{suffix}");
    }
    expression
}

fn render_pointer_resolve(output: OutputFormat, result: &PointerResolveResult) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("pointer.resolve", result);
    }
    crate::output::print_results(
        output,
        &result.steps,
        &["Level", "Location", "Pointer", "Offset", "Next"],
        |step| {
            vec![
                step.level.to_string(),
                step.location.clone(),
                step.pointer.clone(),
                step.offset.clone(),
                step.next.clone(),
            ]
        },
    );
    println!("Base: {} = {}", result.base_expression, result.base_address);
    println!(
        "Resolved: {} ({}-bit pointers)",
        result.resolved_address,
        result.pointer_width * 8
    );
    Ok(())
}

fn render_pointer_find(output: OutputFormat, result: &PointerFindResult) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("pointer.find", result);
    }
    crate::output::print_results(
        output,
        &result.paths,
        &["Root", "Depth", "Offsets", "Cost", "Expression", "Survival"],
        |path| {
            vec![
                format!("{}+{}", path.module_path, path.module_offset),
                path.offsets.len().to_string(),
                path.offsets.join(","),
                path.offset_cost.clone(),
                path.expression.clone(),
                format!("{}/{}", path.survival_count, path.validation_count),
            ]
        },
    );
    println!(
        "Map: {} | Scan: {} | Target: {} | Paths: {}/{}",
        result.map_id, result.scan_id, result.target_address, result.returned, result.total
    );
    Ok(())
}

fn format_pointer_offset(offset: i64) -> String {
    if offset < 0 {
        format!("-0x{:X}", offset.unsigned_abs())
    } else {
        format!("0x{:X}", offset.unsigned_abs())
    }
}

fn render_pointer_comparison(
    output: OutputFormat,
    comparison: &crate::engine::pointer_compare::PointerComparisonPage,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("pointer.compare", comparison);
    }
    crate::output::print_results(
        output,
        &comparison.results,
        &[
            "Module",
            "Root",
            "Depth",
            "Presence",
            "Stability",
            "Survival",
            "Validation",
            "Offsets",
        ],
        |path| {
            vec![
                path.module_path.clone(),
                format!("0x{:X}", path.module_offset),
                path.offsets.len().to_string(),
                format!("{}/{}", path.presence_count, path.sample_count),
                format!(
                    "{}.{:02}%",
                    path.stability_basis_points / 100,
                    path.stability_basis_points % 100
                ),
                path.accumulated_survival_count.to_string(),
                path.accumulated_validation_count.to_string(),
                path.offsets
                    .iter()
                    .map(|offset| {
                        if *offset < 0 {
                            format!("-0x{:X}", offset.unsigned_abs())
                        } else {
                            format!("0x{:X}", offset.unsigned_abs())
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(","),
            ]
        },
    );
    Ok(())
}

fn render_pointer_scan_summary(
    output: OutputFormat,
    command: &'static str,
    summary: &crate::storage::pointer_scan::PointerScanSummary,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result(command, summary);
    }
    crate::output::print_results(
        output,
        &[summary],
        &[
            "ID",
            "Parent",
            "Generation",
            "Map",
            "Target",
            "Depth",
            "Offset",
            "Input",
            "Rejected",
            "Results",
            "Verified",
        ],
        |summary| {
            vec![
                summary.id.clone(),
                summary.parent_scan_id.clone().unwrap_or_else(|| "-".into()),
                summary.rescan_generation.to_string(),
                summary.map_id.clone(),
                format!("0x{:X}", summary.target_address),
                summary.parameters.max_depth.to_string(),
                format!("0x{:X}", summary.parameters.max_offset),
                summary.input_entries.to_string(),
                summary.rejected_entries.to_string(),
                summary.entries.to_string(),
                summary.checksum_verified.to_string(),
            ]
        },
    );
    Ok(())
}

fn render_pointer_results(
    output: OutputFormat,
    page: &crate::storage::pointer_scan::PointerResultsPage,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("pointer.results", page);
    }
    crate::output::print_results(
        output,
        &page.results,
        &[
            "Module",
            "Root",
            "Depth",
            "Survived",
            "Validated",
            "Cost",
            "Offsets",
        ],
        |path| {
            vec![
                path.module_path.clone(),
                format!("0x{:X}", path.module_offset),
                path.offsets.len().to_string(),
                path.survival_count.to_string(),
                path.validation_count.to_string(),
                format!("0x{:X}", path.offset_cost),
                path.offsets
                    .iter()
                    .map(|offset| {
                        if *offset < 0 {
                            format!("-0x{:X}", offset.unsigned_abs())
                        } else {
                            format!("0x{:X}", offset.unsigned_abs())
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(","),
            ]
        },
    );
    Ok(())
}

fn render_pointer_maps(
    output: OutputFormat,
    command: &'static str,
    maps: &[crate::storage::pointer_map::PointerMapSummary],
) -> Result<()> {
    if output == OutputFormat::Json {
        return if maps.len() == 1 && command != "pointer.map.list" {
            crate::output::print_command_result(command, &maps[0])
        } else {
            crate::output::print_command_result(command, maps)
        };
    }
    crate::output::print_results(
        output,
        maps,
        &[
            "ID",
            "Target",
            "Width",
            "Alignment",
            "Regions",
            "Scanned",
            "Entries",
            "Data",
            "Verified",
            "Created",
        ],
        |map| {
            vec![
                map.id.clone(),
                map.target.pid.to_string(),
                map.pointer_width.to_string(),
                map.alignment.to_string(),
                map.region_count.to_string(),
                map.bytes_scanned.to_string(),
                map.entries.to_string(),
                map.data_bytes.to_string(),
                map.checksum_verified.to_string(),
                map.created_at_unix_ms.to_string(),
            ]
        },
    );
    Ok(())
}

fn handle_inspect(
    engine: &crate::engine::Engine,
    command: InspectCmd,
    output: OutputFormat,
) -> Result<()> {
    match command {
        InspectCmd::Regions => {
            let regions = crate::engine::inspect::regions(engine)?;
            if output == OutputFormat::Json {
                crate::output::print_command_result("inspect.regions", &regions)
            } else {
                crate::output::print_results(
                    output,
                    &regions,
                    &["Base", "Size", "End", "Module", "Protection"],
                    |region| {
                        vec![
                            region.base.clone(),
                            region.size.to_string(),
                            region.end.clone(),
                            region.module.clone().unwrap_or_default(),
                            region
                                .protection
                                .map_or_else(String::new, |value| format!("0x{value:X}")),
                        ]
                    },
                );
                Ok(())
            }
        }
        InspectCmd::Allocations => {
            let allocations = crate::engine::inspect::allocations(engine)?;
            if output == OutputFormat::Json {
                crate::output::print_command_result("inspect.allocations", &allocations)
            } else {
                crate::output::print_results(
                    output,
                    &allocations,
                    &["Patch", "PID", "State", "Address", "Reserved", "Code"],
                    |allocation| {
                        vec![
                            allocation.patch_id.clone(),
                            allocation.target_pid.to_string(),
                            allocation.state.clone(),
                            allocation.address.clone(),
                            allocation.reserved_size.to_string(),
                            allocation.code_size.to_string(),
                        ]
                    },
                );
                Ok(())
            }
        }
        InspectCmd::Symbols => {
            let symbols = crate::engine::inspect::symbols(engine)?;
            if output == OutputFormat::Json {
                crate::output::print_command_result("inspect.symbols", &symbols)
            } else {
                crate::output::print_results(
                    output,
                    &symbols,
                    &["Name", "Kind", "Expression", "Address", "PID"],
                    |symbol| {
                        vec![
                            symbol.name.clone(),
                            symbol.kind.clone(),
                            symbol.expression.clone(),
                            symbol.resolved_address.clone(),
                            symbol
                                .target_pid
                                .map_or_else(String::new, |value| value.to_string()),
                        ]
                    },
                );
                Ok(())
            }
        }
        InspectCmd::Structure(command) => handle_structure(engine, command, output),
    }
}

fn handle_structure(
    engine: &crate::engine::Engine,
    command: StructureCmd,
    output: OutputFormat,
) -> Result<()> {
    match command {
        StructureCmd::Define { name, size, fields } => {
            let fields = fields
                .iter()
                .map(|field| crate::engine::structure::parse_field(field))
                .collect::<Result<Vec<_>>>()?;
            let definition =
                crate::storage::structure_store::create_definition(name, size, fields)?;
            render_structure_definitions(output, "inspect.structure.define", &[definition])
        }
        StructureCmd::List => {
            let definitions = crate::storage::structure_store::list_definitions()?;
            render_structure_definitions(output, "inspect.structure.list", &definitions)
        }
        StructureCmd::Show { id } => {
            let definition = crate::storage::structure_store::load_definition(&id)?;
            render_structure_definitions(output, "inspect.structure.show", &[definition])
        }
        StructureCmd::Remove { id } => {
            let definition = crate::storage::structure_store::remove_definition(&id)?;
            render_structure_definitions(output, "inspect.structure.remove", &[definition])
        }
        StructureCmd::Snapshot(command) => match command {
            StructureSnapshotCmd::Create {
                definition_id,
                addresses,
            } => {
                let session = engine
                    .active_session()?
                    .context("No process attached. Use --process TARGET or attach in the REPL")?;
                let instances = addresses
                    .iter()
                    .map(|expression| {
                        Ok((
                            expression.clone(),
                            u64::try_from(resolve_address(engine, expression)?)
                                .context("Structure instance address exceeds target range")?,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let snapshot =
                    crate::engine::structure::snapshot(&session, &definition_id, &instances)?;
                render_structure_snapshots(output, "inspect.structure.snapshot.create", &[snapshot])
            }
            StructureSnapshotCmd::FromTrace {
                definition_id,
                trace_id,
                max_instances,
            } => {
                let session = engine
                    .active_session()?
                    .context("No process attached. Use --process TARGET or attach in the REPL")?;
                let (trace_target, instances) =
                    crate::engine::structure::instances_from_trace(&trace_id, max_instances)?;
                if trace_target != session.target().identity() {
                    bail!("Trace target identity does not match the attached target");
                }
                let snapshot =
                    crate::engine::structure::snapshot(&session, &definition_id, &instances)?;
                render_structure_snapshots(
                    output,
                    "inspect.structure.snapshot.from_trace",
                    &[snapshot],
                )
            }
            StructureSnapshotCmd::List => {
                let snapshots = crate::storage::structure_store::list_snapshots()?;
                render_structure_snapshots(output, "inspect.structure.snapshot.list", &snapshots)
            }
            StructureSnapshotCmd::Show { id } => {
                let snapshot = crate::storage::structure_store::show_snapshot(&id)?;
                render_structure_snapshots(output, "inspect.structure.snapshot.show", &[snapshot])
            }
        },
        StructureCmd::Compare {
            ids,
            filter,
            auto_guess,
            guess_limit,
        } => {
            let filter = filter.parse::<crate::engine::structure::StructureCompareFilter>()?;
            let comparison =
                crate::engine::structure::compare(&ids, filter, auto_guess, guess_limit)?;
            render_structure_comparison(output, &comparison)
        }
        StructureCmd::SharedCodeTemplate {
            address,
            expected,
            field_offset,
            match_value,
            register,
        } => {
            let template = crate::engine::shared_code::generate(
                address,
                &expected,
                field_offset,
                match_value,
                register,
            )?;
            if output == OutputFormat::Json {
                crate::output::print_command_result(
                    "inspect.structure.shared_code_template",
                    &template,
                )
            } else {
                println!("executable: {}", template.executable);
                println!("address: {}", template.address);
                println!("field_offset: {}", template.field_offset);
                println!("match_value: {}", template.match_value);
                println!("warnings:");
                for warning in &template.warnings {
                    println!("- {warning}");
                }
                println!("script:\n{}", template.script);
                Ok(())
            }
        }
    }
}

fn render_structure_definitions(
    output: OutputFormat,
    command: &'static str,
    definitions: &[crate::storage::structure_store::StructureDefinition],
) -> Result<()> {
    if output == OutputFormat::Json {
        return if definitions.len() == 1 && command != "inspect.structure.list" {
            crate::output::print_command_result(command, &definitions[0])
        } else {
            crate::output::print_command_result(command, definitions)
        };
    }
    crate::output::print_results(
        output,
        definitions,
        &["ID", "Name", "Size", "Fields", "Created"],
        |definition| {
            vec![
                definition.id.clone(),
                definition.name.clone(),
                definition.size.to_string(),
                definition.fields.len().to_string(),
                definition.created_at_unix_ms.to_string(),
            ]
        },
    );
    Ok(())
}

fn render_structure_snapshots(
    output: OutputFormat,
    command: &'static str,
    snapshots: &[crate::storage::structure_store::StructureSnapshotSummary],
) -> Result<()> {
    if output == OutputFormat::Json {
        return if snapshots.len() == 1 && command != "inspect.structure.snapshot.list" {
            crate::output::print_command_result(command, &snapshots[0])
        } else {
            crate::output::print_command_result(command, snapshots)
        };
    }
    crate::output::print_results(
        output,
        snapshots,
        &[
            "ID",
            "Definition",
            "Target",
            "Instances",
            "Stride",
            "Data",
            "Verified",
            "Created",
        ],
        |snapshot| {
            vec![
                snapshot.id.clone(),
                snapshot.definition_id.clone(),
                snapshot.target.pid.to_string(),
                snapshot.instances.to_string(),
                snapshot.stride.to_string(),
                snapshot.data_bytes.to_string(),
                snapshot.checksum_verified.to_string(),
                snapshot.created_at_unix_ms.to_string(),
            ]
        },
    );
    Ok(())
}

fn render_structure_comparison(
    output: OutputFormat,
    comparison: &crate::engine::structure::StructureComparison,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("inspect.structure.compare", comparison);
    }
    crate::output::print_results(
        output,
        &comparison.candidates,
        &[
            "Source", "Field", "Offset", "Type", "Samples", "Distinct", "Same", "Changed", "Values",
        ],
        |candidate| {
            vec![
                candidate.source.clone(),
                candidate.field_name.clone().unwrap_or_else(|| "-".into()),
                format!("0x{:X}", candidate.offset),
                candidate.field_type.clone(),
                candidate.sample_count.to_string(),
                candidate.distinct_values.to_string(),
                candidate.same.to_string(),
                candidate.changed.to_string(),
                candidate.values.join(" | "),
            ]
        },
    );
    Ok(())
}

fn handle_table(
    engine: &crate::engine::Engine,
    command: TableCmd,
    output: OutputFormat,
    radix: ValueRadix,
    mode: ExecutionMode,
) -> Result<()> {
    match command {
        TableCmd::Add {
            address,
            value_type,
            description,
            pointer,
            offsets,
        } => {
            if !pointer && !offsets.is_empty() {
                bail!("table add --offsets requires --pointer");
            }
            let address = if pointer {
                build_pointer_expression(&address, &offsets)?
            } else {
                address
            };
            let result = crate::engine::ctfile::add(engine, &address, &description, &value_type)?;
            render_table_mutation(output, "table.add", &result)
        }
        TableCmd::List { live } => {
            let table = crate::engine::ctfile::list(engine, live)?;
            render_address_table(engine, output, "table.list", &table, radix)
        }
        TableCmd::Set { id, value } => {
            let result = crate::engine::ctfile::set(engine, id, &value)?;
            render_table_mutation(output, "table.set", &result)
        }
        TableCmd::Freeze {
            id,
            value,
            interval,
            ticks,
            no_verify,
        } => {
            if mode == ExecutionMode::OneShot && ticks.is_none() {
                bail!("one-shot table freeze requires --ticks N; REPL tasks run in the background")
            }
            let session = engine
                .active_session()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?;
            let config = crate::engine::ctfile::freeze_config(
                engine,
                id,
                value.as_deref(),
                interval,
                !no_verify,
                ticks,
            )?;
            let task = session.start_table_freeze(id, config)?;
            let task = if mode == ExecutionMode::OneShot {
                session.wait_table_freeze(id)?
            } else {
                task
            };
            let is_64bit = session.target().info().is_64bit;
            render_tasks(
                output,
                "table.freeze",
                std::slice::from_ref(&task),
                radix,
                is_64bit,
            )
        }
        TableCmd::Unfreeze { id } => {
            require_repl(
                mode,
                "table unfreeze",
                "one-shot processes do not retain table freeze tasks",
            )?;
            let session = engine
                .active_session()?
                .context("No process attached. Use --process TARGET or attach in the REPL")?;
            let task = session.stop_table_freeze(id)?;
            let is_64bit = session.target().info().is_64bit;
            render_tasks(
                output,
                "table.unfreeze",
                std::slice::from_ref(&task),
                radix,
                is_64bit,
            )
        }
        TableCmd::Remove { id } => {
            let result = crate::engine::ctfile::remove(engine, id)?;
            render_table_mutation(output, "table.remove", &result)
        }
        TableCmd::Save { path } => {
            let result = crate::engine::ctfile::save(engine, &path)?;
            render_table_file_result(output, &result)
        }
        TableCmd::Load { path } => {
            let table = crate::engine::ctfile::load(engine, &path)?;
            render_address_table(engine, output, "table.load", &table, radix)
        }
        TableCmd::ImportCt { path, strict } => {
            let report = crate::engine::ct_adapter::import(engine, &path, strict)?;
            render_ct_import(output, &report)
        }
        TableCmd::ExportCt { path, allow_lossy } => {
            let report = crate::engine::ct_adapter::export(engine, &path, allow_lossy)?;
            render_ct_export(output, &report)
        }
        TableCmd::Symbol { command } => {
            let symbols = match command {
                TableSymbolCmd::Set { name, address } => {
                    vec![crate::engine::ctfile::set_symbol(engine, &name, &address)?]
                }
                TableSymbolCmd::List => crate::engine::ctfile::list_symbols(engine)?,
                TableSymbolCmd::Remove { name } => {
                    vec![crate::engine::ctfile::remove_symbol(engine, &name)?]
                }
            };
            render_symbols(output, &symbols)
        }
    }
}

fn render_ct_import(
    output: OutputFormat,
    report: &crate::engine::ct_adapter::CtImportReport,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("table.import_ct", report);
    }
    println!(
        "Imported {}/{} entries; unsupported: {}; warnings: {}",
        report.imported_entries,
        report.total_entries,
        report.unsupported_entries.len(),
        report.warnings.len()
    );
    for entry in &report.unsupported_entries {
        println!("UNSUPPORTED\t{}\t{}", entry.description, entry.reason);
    }
    for warning in &report.warnings {
        println!("WARNING\t{warning}");
    }
    Ok(())
}

fn render_ct_export(
    output: OutputFormat,
    report: &crate::engine::ct_adapter::CtExportReport,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("table.export_ct", report);
    }
    println!(
        "Exported {} entries to {} ({})",
        report.exported_entries,
        report.path,
        if report.lossless { "lossless" } else { "lossy" }
    );
    for warning in &report.warnings {
        println!("WARNING\t{warning}");
    }
    Ok(())
}

#[derive(Serialize)]
struct DumpRow {
    address: String,
    bytes: String,
    ascii: String,
}

fn render_dump(output: OutputFormat, result: &crate::engine::dump::DumpResult) -> Result<()> {
    match output {
        OutputFormat::Json => crate::output::print_command_result("memory.dump", result),
        OutputFormat::Raw => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(&result.bytes)?;
            stdout.flush()?;
            Ok(())
        }
        OutputFormat::Table => {
            let rows: Vec<_> = result
                .bytes
                .chunks(16)
                .enumerate()
                .map(|(index, bytes)| DumpRow {
                    address: format!("0x{:X}", result.start_address + (index * 16) as u64),
                    bytes: format_bytes(bytes),
                    ascii: bytes
                        .iter()
                        .map(|byte| {
                            if byte.is_ascii_graphic() || *byte == b' ' {
                                char::from(*byte)
                            } else {
                                '.'
                            }
                        })
                        .collect(),
                })
                .collect();
            crate::output::print_results(output, &rows, &["Address", "Bytes", "ASCII"], |row| {
                vec![row.address.clone(), row.bytes.clone(), row.ascii.clone()]
            });
            Ok(())
        }
    }
}

fn render_disassembly(
    output: OutputFormat,
    instructions: &[crate::engine::disasm::InstructionView],
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("memory.disasm", instructions);
    }
    crate::output::print_results(
        output,
        instructions,
        &["Address", "Bytes", "Mnemonic", "Operands"],
        |instruction| {
            vec![
                instruction.address.clone(),
                format_bytes(&instruction.bytes),
                instruction.mnemonic.clone(),
                instruction.operands.clone(),
            ]
        },
    );
    Ok(())
}

#[derive(Serialize)]
struct TableEntryView<'a> {
    id: u64,
    parent_id: Option<u64>,
    kind: &'static str,
    description: &'a str,
    address: &'a str,
    value_type: &'a str,
    count: usize,
    value: Option<&'a str>,
    frozen: bool,
    freeze_task_id: Option<u64>,
    freeze_state: Option<String>,
    freeze_error: Option<String>,
}

#[derive(Serialize)]
struct AddressTableView<'a> {
    version: u32,
    process_name: Option<&'a str>,
    symbols: &'a std::collections::BTreeMap<String, String>,
    entries: Vec<TableEntryView<'a>>,
    scripts: &'a Vec<String>,
    metadata: &'a crate::engine::ctfile::CtMetadata,
    next_entry_id: u64,
}

fn table_entry_view<'a>(
    entry: &'a crate::engine::ctfile::CtEntry,
    freeze_task: Option<&TaskInfo>,
) -> TableEntryView<'a> {
    TableEntryView {
        id: entry.id,
        parent_id: entry.parent_id,
        kind: if entry.group { "group" } else { "value" },
        description: &entry.description,
        address: &entry.address,
        value_type: &entry.value_type,
        count: entry.count,
        value: entry.value.as_deref(),
        frozen: entry.frozen || freeze_task.is_some(),
        freeze_task_id: freeze_task.map(|task| task.id),
        freeze_state: freeze_task.map(|task| format!("{:?}", task.state).to_ascii_lowercase()),
        freeze_error: freeze_task.and_then(|task| task.last_error.clone()),
    }
}

fn render_address_table(
    engine: &crate::engine::Engine,
    output: OutputFormat,
    command: &'static str,
    table: &crate::engine::ctfile::CtTable,
    radix: ValueRadix,
) -> Result<()> {
    let freeze_tasks = engine
        .active_session()?
        .map(|session| session.table_freeze_tasks())
        .transpose()?
        .unwrap_or_default();
    let is_64bit = engine
        .active_target()?
        .map(|target| target.info().is_64bit)
        .unwrap_or(true);
    let table = if radix == ValueRadix::Auto {
        table.clone()
    } else {
        let mut copy = table.clone();
        for entry in &mut copy.entries {
            if let Some(value) = &entry.value {
                entry.value = Some(format_text_value(
                    value,
                    &entry.value_type,
                    radix,
                    is_64bit,
                )?);
            }
        }
        copy
    };
    let entries: Vec<_> = table
        .entries
        .iter()
        .map(|entry| table_entry_view(entry, freeze_tasks.get(&entry.id)))
        .collect();
    if output == OutputFormat::Json {
        let view = AddressTableView {
            version: table.version,
            process_name: table.process_name.as_deref(),
            symbols: &table.symbols,
            entries,
            scripts: &table.scripts,
            metadata: &table.metadata,
            next_entry_id: table.next_entry_id,
        };
        return crate::output::print_command_result(command, &view);
    }
    crate::output::print_results(
        output,
        &entries,
        &[
            "ID",
            "Parent",
            "Kind",
            "Description",
            "Address",
            "Type",
            "Count",
            "Value",
            "Frozen",
            "Task ID",
            "Task State",
            "Last Error",
        ],
        |entry| {
            vec![
                entry.id.to_string(),
                entry
                    .parent_id
                    .map_or_else(|| "-".into(), |id| id.to_string()),
                entry.kind.to_string(),
                entry.description.to_string(),
                if entry.kind == "group" {
                    "-"
                } else {
                    entry.address
                }
                .to_string(),
                if entry.kind == "group" {
                    "-"
                } else {
                    entry.value_type
                }
                .to_string(),
                if entry.kind == "group" {
                    "-".into()
                } else {
                    entry.count.to_string()
                },
                entry.value.unwrap_or("-").to_string(),
                entry.frozen.to_string(),
                entry
                    .freeze_task_id
                    .map_or_else(|| "-".into(), |id| id.to_string()),
                entry.freeze_state.as_deref().unwrap_or("-").to_string(),
                entry.freeze_error.as_deref().unwrap_or("-").to_string(),
            ]
        },
    );
    Ok(())
}

fn render_table_mutation(
    output: OutputFormat,
    command: &'static str,
    mutation: &crate::engine::ctfile::TableEntryMutation,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result(command, mutation);
    }
    let entry = table_entry_view(&mutation.entry, None);
    crate::output::print_results(
        output,
        std::slice::from_ref(&entry),
        &["ID", "Kind", "Description", "Address", "Type"],
        |entry| {
            vec![
                entry.id.to_string(),
                entry.kind.to_string(),
                entry.description.to_string(),
                entry.address.to_string(),
                entry.value_type.to_string(),
            ]
        },
    );
    Ok(())
}

fn render_table_file_result(
    output: OutputFormat,
    result: &crate::engine::ctfile::TableFileResult,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("table.save", result);
    }
    crate::output::print_results(
        output,
        std::slice::from_ref(result),
        &["Path", "Entries", "Symbols"],
        |result| {
            vec![
                result.path.clone(),
                result.entry_count.to_string(),
                result.symbol_count.to_string(),
            ]
        },
    );
    Ok(())
}

fn format_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn render_assembly(
    output: OutputFormat,
    result: &crate::engine::asm::AssemblyResult,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("asm", result);
    }
    crate::output::print_results(
        output,
        &result.instructions,
        &["Address", "Instruction", "Bytes"],
        |instruction| {
            vec![
                instruction.address.clone(),
                instruction.instruction.clone(),
                format_bytes(&instruction.bytes),
            ]
        },
    );
    Ok(())
}

fn parse_u64_literal(value: &str) -> Result<u64> {
    let value = value.trim();
    if value.starts_with('-') {
        bail!("Address cannot be negative");
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).context("Invalid hexadecimal address")
    } else {
        value.parse::<u64>().context("Invalid decimal address")
    }
}

fn render_symbols(
    output: OutputFormat,
    symbols: &[crate::engine::ctfile::SymbolEntry],
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("table.symbols", symbols);
    }
    crate::output::print_results(
        output,
        symbols,
        &["Name", "Expression", "Address"],
        |symbol| {
            vec![
                symbol.name.clone(),
                symbol.expression.clone(),
                symbol.resolved_address.clone(),
            ]
        },
    );
    Ok(())
}

fn require_repl(mode: ExecutionMode, command: &str, hint: &str) -> Result<()> {
    if mode == ExecutionMode::Repl {
        Ok(())
    } else {
        bail!("'{command}' is available only in the REPL; {hint}")
    }
}

fn resolve_address(engine: &crate::engine::Engine, value: &str) -> Result<usize> {
    let expression = value
        .parse::<crate::engine::address::AddressExpression>()
        .context("Invalid address expression")?;
    usize::try_from(expression.resolve(engine)?).context("Address exceeds host range")
}

fn parse_region(engine: &crate::engine::Engine, value: &str) -> Result<(usize, usize)> {
    let (start, end) = value
        .split_once("..")
        .context("Invalid region; expected START..END")?;
    let start = resolve_address(engine, start)?;
    let end = resolve_address(engine, end)?;
    if start >= end {
        bail!("Invalid region: start must be less than end");
    }
    Ok((start, end))
}

fn resolve_region(
    engine: &crate::engine::Engine,
    region: Option<String>,
    module: Option<String>,
) -> Result<Option<(usize, usize)>> {
    if let Some(module_name) = module {
        let wanted = module_name.to_ascii_lowercase();
        let matches: Vec<_> = crate::engine::process::list_modules_raw(engine)?
            .into_iter()
            .filter(|(path, _, _)| {
                std::path::Path::new(path)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case(&wanted))
            })
            .collect();
        return match matches.as_slice() {
            [(_, base, size)] => {
                let end = base.checked_add(*size).context("Module range overflow")?;
                Ok(Some((*base, end)))
            }
            [] => bail!("Module '{module_name}' was not found"),
            _ => bail!("Module name '{module_name}' is ambiguous"),
        };
    }
    region
        .as_deref()
        .map(|region| parse_region(engine, region))
        .transpose()
}

#[derive(Serialize)]
struct ScanResultView {
    address: String,
    value: String,
    value_type: String,
}

#[derive(Serialize)]
struct ScanResultsPageView {
    offset: u64,
    limit: usize,
    returned: usize,
    total: u64,
    has_more: bool,
    next_offset: Option<u64>,
    results: Vec<ScanResultView>,
}

fn render_scan_results(
    engine: &crate::engine::Engine,
    output: OutputFormat,
    offset: usize,
    limit: usize,
    radix: ValueRadix,
) -> Result<()> {
    let offset = offset as u64;
    let page = crate::engine::scan::controller::get_scan_page(engine, offset, limit)?;
    let target = crate::engine::process::get_attached(engine).context("No process attached")?;
    let end = offset
        .saturating_add(page.results.len() as u64)
        .min(page.total);
    let views: Vec<_> = page
        .results
        .iter()
        .map(|result| -> Result<ScanResultView> {
            let value = if radix == ValueRadix::Auto {
                crate::engine::memory::format_value(
                    &result.raw_bytes,
                    &result.vtype,
                    target.is_64bit,
                )
            } else {
                ValueCodec::new(target.is_64bit).decode_with_radix(
                    &result.raw_bytes,
                    result.vtype,
                    radix,
                )?
            };
            Ok(ScanResultView {
                address: format!("0x{:X}", result.address),
                value,
                value_type: result.vtype.to_string(),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    if output == OutputFormat::Json {
        let has_more = end < page.total;
        return crate::output::print_command_result(
            "scan.results",
            &ScanResultsPageView {
                offset,
                limit,
                returned: views.len(),
                total: page.total,
                has_more,
                next_offset: has_more.then_some(end),
                results: views,
            },
        );
    }
    crate::output::print_results(output, &views, &["Address", "Value", "Type"], |result| {
        vec![
            result.address.clone(),
            result.value.clone(),
            result.value_type.clone(),
        ]
    });
    if output == OutputFormat::Table {
        if page.total == 0 {
            println!("No scan results.");
        } else {
            println!("Showing results {}-{} of {}", offset + 1, end, page.total);
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct ScanStatusView {
    scan_id: String,
    generation: u64,
    operation: String,
    value_type: String,
    match_count: u64,
    complete: bool,
    scanned_regions: usize,
    skipped_regions: usize,
    error_count: usize,
    total_bytes: u64,
    scanned_bytes: u64,
    skipped_bytes: u64,
    alignment: u32,
    writable: bool,
    executable: bool,
}

#[derive(Serialize)]
struct ScanResetResult {
    reset: bool,
}

fn render_scan_reset(output: OutputFormat) -> Result<()> {
    let result = ScanResetResult { reset: true };
    match output {
        OutputFormat::Json => crate::output::print_command_result("scan.reset", &result),
        OutputFormat::Raw => {
            println!("reset");
            Ok(())
        }
        OutputFormat::Table => {
            crate::output::print_results(
                output,
                std::slice::from_ref(&result),
                &["Status"],
                |_| vec!["reset".to_string()],
            );
            Ok(())
        }
    }
}

fn render_scan_summary(
    output: OutputFormat,
    summary: &crate::engine::scan::controller::ScanSummary,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("scan.summary", summary);
    }
    if output == OutputFormat::Raw {
        println!("{}", summary.matches);
        return Ok(());
    }
    crate::output::print_results(
        output,
        std::slice::from_ref(summary),
        &[
            "Generation",
            "Operation",
            "Previous",
            "Matches",
            "Complete",
            "Skipped",
            "Errors",
        ],
        |summary| {
            vec![
                summary.generation.to_string(),
                summary.operation.clone(),
                summary
                    .previous_matches
                    .map_or_else(|| "-".to_string(), |count| count.to_string()),
                summary.matches.to_string(),
                summary.metadata.complete.to_string(),
                summary.metadata.skipped_regions.to_string(),
                summary.metadata.error_count.to_string(),
            ]
        },
    );
    Ok(())
}

fn render_scan_status(
    output: OutputFormat,
    manifest: &crate::storage::scan_store::ScanManifest,
) -> Result<()> {
    let status = ScanStatusView {
        scan_id: manifest.scan_id.clone(),
        generation: manifest.generation,
        operation: manifest.operation.clone(),
        value_type: manifest.value_type.to_string(),
        match_count: manifest.result_count,
        complete: manifest.metadata.complete,
        scanned_regions: manifest.metadata.scanned_regions,
        skipped_regions: manifest.metadata.skipped_regions,
        error_count: manifest.metadata.error_count,
        total_bytes: manifest.metadata.total_bytes,
        scanned_bytes: manifest.metadata.scanned_bytes,
        skipped_bytes: manifest.metadata.skipped_bytes,
        alignment: manifest.metadata.alignment,
        writable: manifest.parameters.writable,
        executable: manifest.parameters.executable,
    };
    if output == OutputFormat::Json {
        return crate::output::print_command_result("scan.status", &status);
    }
    crate::output::print_results(
        output,
        std::slice::from_ref(&status),
        &[
            "Scan ID",
            "Generation",
            "Operation",
            "Type",
            "Matches",
            "Complete",
            "Scanned Regions",
            "Skipped Regions",
            "Errors",
            "Writable",
            "Executable",
        ],
        |status| {
            vec![
                status.scan_id.clone(),
                status.generation.to_string(),
                status.operation.clone(),
                status.value_type.clone(),
                status.match_count.to_string(),
                status.complete.to_string(),
                status.scanned_regions.to_string(),
                status.skipped_regions.to_string(),
                status.error_count.to_string(),
                status.writable.to_string(),
                status.executable.to_string(),
            ]
        },
    );
    Ok(())
}

fn render_process_list(
    output: OutputFormat,
    processes: &[crate::engine::process::ProcessInfo],
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("process.list", processes);
    }
    crate::output::print_results(
        output,
        processes,
        &["PID", "Name", "Arch", "Path"],
        |process| {
            vec![
                process.pid.to_string(),
                process.name.clone(),
                architecture_name(process.is_64bit).to_string(),
                process.path.clone(),
            ]
        },
    );
    Ok(())
}

fn render_process_info(
    output: OutputFormat,
    info: &crate::engine::process::AttachedProcess,
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("process.status", info);
    }
    crate::output::print_results(
        output,
        std::slice::from_ref(info),
        &["PID", "Name", "Arch", "Pointer Size", "Path"],
        |process| {
            vec![
                process.pid.to_string(),
                process.name.clone(),
                architecture_name(process.is_64bit).to_string(),
                if process.is_64bit { "8" } else { "4" }.to_string(),
                process.path.clone(),
            ]
        },
    );
    Ok(())
}

#[derive(Serialize)]
struct CurrentStatusView {
    target: crate::engine::process::AttachedProcess,
    scan: Option<ScanStatusView>,
    task_count: usize,
    running_tasks: usize,
    failed_tasks: usize,
    table_entries: usize,
    active_patches: usize,
    enabled_scripts: usize,
    recoverable_operations: usize,
}

fn render_current_status(
    engine: &crate::engine::Engine,
    output: OutputFormat,
    info: &crate::engine::process::AttachedProcess,
    _radix: ValueRadix,
) -> Result<()> {
    let scan = match crate::engine::scan::controller::get_scan_manifest(engine) {
        Ok(manifest) => Some(ScanStatusView {
            scan_id: manifest.scan_id,
            generation: manifest.generation,
            operation: manifest.operation,
            value_type: manifest.value_type.to_string(),
            match_count: manifest.result_count,
            complete: manifest.metadata.complete,
            scanned_regions: manifest.metadata.scanned_regions,
            skipped_regions: manifest.metadata.skipped_regions,
            error_count: manifest.metadata.error_count,
            total_bytes: manifest.metadata.total_bytes,
            scanned_bytes: manifest.metadata.scanned_bytes,
            skipped_bytes: manifest.metadata.skipped_bytes,
            alignment: manifest.metadata.alignment,
            writable: manifest.parameters.writable,
            executable: manifest.parameters.executable,
        }),
        Err(error) if format!("{error:#}").contains("No previous scan results") => None,
        Err(error) => return Err(error),
    };
    let session = engine
        .active_session()?
        .context("No process attached. Use --process TARGET or attach in the REPL")?;
    let tasks = session.list_tasks()?;
    let patches = crate::engine::patch::list(engine)?;
    let scripts = crate::engine::auto_assembler::list_instances(engine)?;
    let recoverable = crate::engine::recovery::list(engine)?
        .into_iter()
        .filter(|plan| plan.applicable)
        .count();
    let table_entries = session
        .ct_table_snapshot()?
        .entries
        .into_iter()
        .filter(|entry| !entry.group)
        .count();
    let view = CurrentStatusView {
        target: info.clone(),
        scan,
        task_count: tasks.len(),
        running_tasks: tasks
            .iter()
            .filter(|task| task.state == TaskState::Running)
            .count(),
        failed_tasks: tasks
            .iter()
            .filter(|task| task.state == TaskState::Failed)
            .count(),
        table_entries,
        active_patches: patches
            .iter()
            .filter(|patch| {
                patch.target_status == "current"
                    && patch.record.state == crate::engine::patch::PatchState::Applied
            })
            .count(),
        enabled_scripts: scripts
            .iter()
            .filter(|script| {
                script.target == session.target().identity()
                    && script.state == crate::engine::auto_assembler::ScriptInstanceState::Enabled
            })
            .count(),
        recoverable_operations: recoverable,
    };
    if output == OutputFormat::Json {
        return crate::output::print_command_result("process.status.all", &view);
    }
    if output == OutputFormat::Raw {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            view.target.pid,
            architecture_name(view.target.is_64bit),
            view.scan
                .as_ref()
                .map_or_else(|| "-".into(), |scan| scan.match_count.to_string()),
            view.task_count,
            view.running_tasks,
            view.table_entries,
            view.active_patches,
            view.enabled_scripts
        );
        return Ok(());
    }
    crate::output::print_results(
        output,
        std::slice::from_ref(&view),
        &[
            "PID",
            "Arch",
            "Scan Matches",
            "Tasks",
            "Running",
            "Table Entries",
            "Active Patches",
            "Enabled Scripts",
            "Recoverable",
        ],
        |view| {
            vec![
                view.target.pid.to_string(),
                architecture_name(view.target.is_64bit).to_string(),
                view.scan
                    .as_ref()
                    .map_or_else(|| "-".into(), |scan| scan.match_count.to_string()),
                view.task_count.to_string(),
                view.running_tasks.to_string(),
                view.table_entries.to_string(),
                view.active_patches.to_string(),
                view.enabled_scripts.to_string(),
                view.recoverable_operations.to_string(),
            ]
        },
    );
    Ok(())
}

fn render_modules(
    output: OutputFormat,
    modules: &[crate::engine::process::ModuleInfo],
) -> Result<()> {
    if output == OutputFormat::Json {
        return crate::output::print_command_result("process.modules", modules);
    }
    crate::output::print_results(
        output,
        modules,
        &["Name", "Base", "Size", "Path"],
        |module| {
            vec![
                module.name.clone(),
                module.base_address.clone(),
                module.size.to_string(),
                module.path.clone(),
            ]
        },
    );
    Ok(())
}

fn parse_hex_bytes(value: &str) -> Result<Vec<u8>> {
    value
        .split_whitespace()
        .map(|token| {
            u8::from_str_radix(token, 16)
                .with_context(|| format!("Invalid hexadecimal byte '{token}'"))
        })
        .collect()
}

fn format_raw_value(
    bytes: &str,
    value_type: &str,
    radix: ValueRadix,
    is_64bit: bool,
) -> Result<String> {
    let value_type = ValueType::from_str(value_type)?;
    let bytes = parse_hex_bytes(bytes)?;
    ValueCodec::new(is_64bit).decode_with_radix(&bytes, value_type, radix)
}

fn format_text_value(
    value: &str,
    value_type: &str,
    radix: ValueRadix,
    is_64bit: bool,
) -> Result<String> {
    if radix == ValueRadix::Auto {
        return Ok(value.to_string());
    }
    let value_type = ValueType::from_str(value_type)?;
    let bytes = ValueCodec::new(is_64bit).encode(value, value_type)?;
    ValueCodec::new(is_64bit).decode_with_radix(&bytes, value_type, radix)
}

#[derive(Serialize)]
struct MemoryReadValueView {
    pid: u32,
    process_creation_time: u64,
    address: String,
    value_type: String,
    value: String,
    bytes: String,
    bytes_read: usize,
}

#[derive(Serialize)]
struct MemoryWriteValueView {
    pid: u32,
    process_creation_time: u64,
    address: String,
    value_type: String,
    value: String,
    bytes: String,
    bytes_written: usize,
}

fn render_memory_read(
    output: OutputFormat,
    result: &crate::engine::memory::MemoryReadResult,
    radix: ValueRadix,
    is_64bit: bool,
) -> Result<()> {
    if radix != ValueRadix::Auto {
        let value = format_raw_value(&result.bytes, &result.value_type, radix, is_64bit)?;
        let view = MemoryReadValueView {
            pid: result.pid,
            process_creation_time: result.process_creation_time,
            address: result.address.clone(),
            value_type: result.value_type.clone(),
            value,
            bytes: result.bytes.clone(),
            bytes_read: result.bytes_read,
        };
        return match output {
            OutputFormat::Json => crate::output::print_command_result("memory.read", &view),
            OutputFormat::Table => {
                crate::output::print_results(
                    output,
                    std::slice::from_ref(&view),
                    &["Address", "Type", "Value", "Bytes"],
                    |value| {
                        vec![
                            value.address.clone(),
                            value.value_type.clone(),
                            value.value.clone(),
                            value.bytes.clone(),
                        ]
                    },
                );
                Ok(())
            }
            OutputFormat::Raw => {
                println!("{}", view.value);
                Ok(())
            }
        };
    }
    match output {
        OutputFormat::Json => crate::output::print_command_result("memory.read", result),
        OutputFormat::Table => {
            crate::output::print_results(
                output,
                std::slice::from_ref(result),
                &["Address", "Type", "Value", "Bytes"],
                |result| {
                    vec![
                        result.address.clone(),
                        result.value_type.clone(),
                        result.value.clone(),
                        result.bytes.clone(),
                    ]
                },
            );
            Ok(())
        }
        OutputFormat::Raw => {
            println!("{}", result.value);
            Ok(())
        }
    }
}

fn render_memory_write(
    output: OutputFormat,
    result: &crate::engine::memory::MemoryWriteResult,
    radix: ValueRadix,
    is_64bit: bool,
) -> Result<()> {
    if radix != ValueRadix::Auto {
        let value = format_raw_value(&result.bytes, &result.value_type, radix, is_64bit)?;
        let view = MemoryWriteValueView {
            pid: result.pid,
            process_creation_time: result.process_creation_time,
            address: result.address.clone(),
            value_type: result.value_type.clone(),
            value,
            bytes: result.bytes.clone(),
            bytes_written: result.bytes_written,
        };
        return match output {
            OutputFormat::Json => crate::output::print_command_result("memory.write", &view),
            OutputFormat::Table => {
                crate::output::print_results(
                    output,
                    std::slice::from_ref(&view),
                    &["Address", "Type", "Value", "Bytes", "Written"],
                    |value| {
                        vec![
                            value.address.clone(),
                            value.value_type.clone(),
                            value.value.clone(),
                            value.bytes.clone(),
                            value.bytes_written.to_string(),
                        ]
                    },
                );
                Ok(())
            }
            OutputFormat::Raw => {
                println!("{}", view.bytes);
                Ok(())
            }
        };
    }
    match output {
        OutputFormat::Json => crate::output::print_command_result("memory.write", result),
        OutputFormat::Table => {
            crate::output::print_results(
                output,
                std::slice::from_ref(result),
                &["Address", "Type", "Value", "Bytes", "Written"],
                |result| {
                    vec![
                        result.address.clone(),
                        result.value_type.clone(),
                        result.value.clone(),
                        result.bytes.clone(),
                        result.bytes_written.to_string(),
                    ]
                },
            );
            Ok(())
        }
        OutputFormat::Raw => {
            println!("{}", result.bytes);
            Ok(())
        }
    }
}

fn architecture_name(is_64bit: bool) -> &'static str {
    if is_64bit {
        "x64"
    } else {
        "x86"
    }
}

fn parse_output_format(value: &str) -> Result<OutputFormat> {
    value.parse().map_err(anyhow::Error::msg)
}

fn build_pointer_expression(base: &str, offsets: &[String]) -> Result<String> {
    let mut expression = base.to_string();
    if offsets.is_empty() {
        return Ok(format!("[{expression}]"));
    }
    for raw_offset in offsets {
        let offset = parse_pointer_entry_offset(raw_offset)?;
        let suffix = if offset < 0 {
            format!("-0x{:X}", offset.unsigned_abs())
        } else {
            format!("+0x{offset:X}")
        };
        expression = format!("[{expression}]{suffix}");
    }
    Ok(expression)
}

fn parse_pointer_entry_offset(value: &str) -> Result<i64> {
    let value = value.trim();
    if value.is_empty() {
        bail!("pointer offsets must not be empty");
    }
    let (negative, digits) = match value.as_bytes().first() {
        Some(b'-') => (true, &value[1..]),
        Some(b'+') => (false, &value[1..]),
        _ => (false, value),
    };
    let parsed = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16)
    } else {
        digits.parse::<i64>()
    }
    .with_context(|| format!("invalid pointer offset '{value}'"))?;
    if negative {
        parsed
            .checked_neg()
            .context("pointer offset is below the supported range")
    } else {
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::{build_pointer_expression, parse_pointer_entry_offset, pointer_path_expression};

    #[test]
    fn result_limits_are_bounded() {
        assert_eq!(crate::cli::app::parse_result_limit("20").unwrap(), 20);
        assert!(crate::cli::app::parse_result_limit("0").is_err());
    }

    #[test]
    fn pointer_table_sugar_builds_relocatable_expression() {
        assert_eq!(
            build_pointer_expression("game.exe+0x100", &["0".into(), "0x18".into()]).unwrap(),
            "[[game.exe+0x100]+0x0]+0x18"
        );
        assert_eq!(build_pointer_expression("0x1000", &[]).unwrap(), "[0x1000]");
        assert_eq!(parse_pointer_entry_offset("-0x8").unwrap(), -8);
        assert!(parse_pointer_entry_offset("nope").is_err());
    }

    #[test]
    fn pointer_find_expression_is_copy_pasteable() {
        assert_eq!(
            pointer_path_expression(
                r#"D:\Cheat Engine\Tutorial-x86_64.exe"#,
                0x346CA0,
                &[0x10, 0x18, 0, -8],
            ),
            r#"[[[["Tutorial-x86_64.exe"+0x346CA0]+0x10]+0x18]+0x0]-0x8"#,
        );
    }
}
