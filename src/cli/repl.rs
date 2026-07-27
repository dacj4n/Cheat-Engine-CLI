//! Interactive REPL (Read-Eval-Print Loop) for `ce`.
//!
//! Parses command line input via clap and dispatches to the same handler
//! used by the one-shot CLI mode.

use anyhow::Result;
use rustyline::error::ReadlineError;
use rustyline::DefaultEditor;

/// Run the interactive REPL
pub fn run_repl() -> Result<()> {
    println!("Cheat Engine CLI — Interactive Mode v{}", env!("CARGO_PKG_VERSION"));
    println!("Type 'help' for commands, 'exit' or Ctrl+C to quit.");
    println!();

    let mut rl = DefaultEditor::new()?;

    // Load history
    let history_path = get_history_path();
    if let Some(parent) = std::path::Path::new(&history_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = rl.load_history(&history_path);

    loop {
        let readline = rl.readline("ce> ");
        match readline {
            Ok(line) => {
                let line = line.trim().to_string();
                if line.is_empty() {
                    continue;
                }
                if line == "exit" || line == "quit" || line == "q" {
                    println!("Goodbye.");
                    break;
                }
                if line == "help" || line == "?" {
                    print_help();
                    continue;
                }
                if line == "status" {
                    print_status();
                    continue;
                }
                if let Some(secs) = line.strip_prefix("sleep ") {
                    if let Ok(s) = secs.parse::<u64>() {
                        println!("Waiting {} seconds...", s);
                        std::thread::sleep(std::time::Duration::from_secs(s.min(30)));
                    }
                    continue;
                }
                rl.add_history_entry(&line)?;

                // Parse and execute as CLI command
                execute_repl_command(&line);
            }
            Err(ReadlineError::Interrupted) => {
                println!("^C — Type 'exit' to quit.");
                continue;
            }
            Err(ReadlineError::Eof) => {
                println!("Goodbye.");
                break;
            }
            Err(err) => {
                eprintln!("REPL error: {:?}", err);
                break;
            }
        }
    }

    // Save history
    if let Err(e) = rl.save_history(&history_path) {
        eprintln!("Warning: couldn't save history: {}", e);
    }

    Ok(())
}

/// Parse a REPL command line and execute it
fn execute_repl_command(line: &str) {
    // Split into args like shell would
    let args = shell_split(line);
    if args.is_empty() {
        return;
    }

    let result = try_execute_command(&args);
    if let Err(e) = result {
        eprintln!("Error: {}", e);
    }
}

/// Try to execute a command by parsing it with clap
fn try_execute_command(args: &[String]) -> Result<()> {
    use clap::Parser;

    // Prefix with program name to satisfy clap parsing
    let mut full_args = vec!["ce".to_string()];
    full_args.extend_from_slice(args);
    full_args.push("--output".to_string());
    full_args.push("table".to_string());

    let cli = match crate::cli::app::Cli::try_parse_from(&full_args) {
        Ok(cli) => cli,
        Err(e) => {
            // Print help or error
            let msg = e.to_string();
            if msg.contains("--help") {
                // User requested help for a subcommand, show it
                print_full_help(args);
            } else if msg.contains("error:") || msg.contains("invalid") {
                // Just print the error
                println!("{}", msg);
            } else {
                // Fallback: try plain command handler
                print_full_help(args);
            }
            return Ok(());
        }
    };

    // Dispatch command
    use super::handler::handle_cmd_internal;

    match cli.command {
        Some(cmd) => handle_cmd_internal(cmd),
        None => {
            // No subcommand matched — print help
            print_help();
            Ok(())
        }
    }
}

/// Print help for a specific command in REPL
fn print_full_help(args: &[String]) {
    use clap::Parser;
    use crate::cli::app::Cli;

    let mut full_args = vec!["ce".to_string()];
    for a in args {
        full_args.push(a.clone());
    }
    full_args.push("--help".to_string());

    // Let clap print the help
    let _ = Cli::try_parse_from(full_args);
}

/// Simple shell-like argument split
fn shell_split(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';

    for ch in line.chars() {
        if in_quotes {
            if ch == quote_char {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
        } else if ch == ' ' || ch == '\t' {
            if !current.is_empty() {
                args.push(current.clone());
                current.clear();
            }
        } else {
            current.push(ch);
        }
    }

    if !current.is_empty() {
        args.push(current);
    }

    args
}

/// Print REPL help
fn print_help() {
    println!(
        r#"
Available commands:
  ── Process ──
  list [-n NAME]                List running processes
  attach TARGET                 Attach to process by PID or name
  info                          Show attached process info
  modules [-n NAME]             List loaded modules
  reset                         Clear scan session

  ── Memory ──
  read ADDR -t TYPE             Read value from memory
  write ADDR VALUE -t TYPE      Write value to memory
  freeze ADDR VALUE -t TYPE     Freeze a value

  ── Scan ──
  scan exact VALUE -t TYPE [-m MODULE] [-r BASE..END]
  scan unknown -t TYPE
  scan next -m MODE [-v VALUE] [-t TYPE]
  scan aob PATTERN [-m MODULE]
  scan string TEXT [-u]
  scan all VALUE

  ── Code ──
  disasm ADDR -n COUNT          Disassemble
  asm "instr1" "instr2"         Assemble to bytes
  asm-write ADDR "instr; ..."   Write assembly to target
  nop ADDR COUNT                NOP bytes
  jmp ADDR TARGET               Write JMP instruction
  exec FILE|-e INLINE           Run Auto Assembler script

  ── Debug ──
  breakpoint set ADDR -t TYPE -s SIZE   Set HW breakpoint
  breakpoint list                       List breakpoints
  breakpoint remove ID                  Remove breakpoint
  int3 ADDR                             Software breakpoint
  restore                               Restore all INT3
  step                                  Single-step
  registers                             Read CPU registers
  set-reg NAME VALUE                    Set register (RAX/RBX/...)
  trace ADDR [-s SIZE] [-t TIMEOUT]     Find what writes

  ── Advanced ──
  pointer ADDR [-d DEPTH] [-o OFFSET] [--save FILE] [--resume FILE]
  dissect add NAME BASE OFFSET TYPE     Add structure field
  dissect show                          Show structure
  dissect watch [-i MS]                 Live watch
  dissect save|load PATH
  dissect clear
  compare save BASE SIZE [--extra B..S] PATH   Snapshot memory
  compare diff PATH                     Diff snapshot vs live
  compare diff-two FIRST SECOND         Diff two snapshots
  inject DLL|SHELLCODE [-m MODE]        Inject DLL/shellcode
  scanner                               Inject scanner DLL
  dump ADDR SIZE                        Hex dump

  ── Other ──
  ct add|list|freeze|save|load|rm       Cheat table operations
  speed 0.5|1.0|2.0                     Speed hack (stub)
  connect HOST:PORT                     Connect remote ceserver
  disconnect                            Disconnect remote
  status                                Show REPL status
  exit, quit, q                         Exit REPL

Types: i8,u8,i16,u16,i32,u32,i64,u64,f32,f64,bytes,string,ptr
Scan modes: exact,bigger,smaller,between,increased,decreased,changed,unchanged,increased_by,decreased_by
"#
    );
}

/// Print current REPL status
fn print_status() {
    if let Some(attached) = crate::engine::process::get_attached() {
        println!(
            "Attached: {} (PID: {}, {})",
            attached.name,
            attached.pid,
            if attached.is_64bit { "x64" } else { "x86" }
        );
        println!("  Path: {}", attached.path);
    } else {
        println!("Not attached to any process. Use 'attach PID' first.");
    }
}

/// Get the history file path
fn get_history_path() -> String {
    std::env::var("LOCALAPPDATA")
        .map(|p| format!("{}\\ce\\history.txt", p))
        .unwrap_or_else(|_| "history.txt".to_string())
}
