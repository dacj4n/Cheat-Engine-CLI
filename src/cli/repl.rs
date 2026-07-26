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
  list [--name NAME]          List running processes
  attach TARGET               Attach to process by PID or name
  info                        Show attached process info
  modules [-n NAME]            List loaded modules
  read ADDRESS -t TYPE        Read value from memory
  write ADDRESS VALUE -t TYPE Write value to memory
  freeze ADDRESS VALUE -t TYPE Freeze a value
  scan exact VALUE -t TYPE    First scan for exact value
  scan next -m MODE           Next scan (filter results)
  disasm ADDRESS -n COUNT     Disassemble instructions
  exec FILE                   Run Auto Assembler script
  status                      Show REPL status
  reset                       Clear scan session
  help                        Show this help
  breakpoint set ADDR          Set hardware breakpoint
  breakpoint list              List breakpoints
  breakpoint remove ID         Remove breakpoint
  registers                    Read CPU registers
  setreg NAME VALUE            Set register (RAX/RBX/...)
  speed 0.5|1.0|2.0            Speed hack
  exec SCRIPT.aa               Run Auto Assembler
  connect HOST:PORT            Connect remote ceserver
  disconnect                   Disconnect remote
  exit, quit, q               Exit REPL

Addresses: decimal or 0x hex. Types: i8,u8,i16,u16,i32,u32,i64,u64,f32,f64,bytes,string,ptr
Scan modes: exact,increased,decreased,changed,unchanged,bigger,smaller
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
