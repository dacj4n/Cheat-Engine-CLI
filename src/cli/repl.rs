//! Interactive command loop using the public Clap schema.

use anyhow::Result;
use clap::{CommandFactory, Parser};
use rustyline::error::ReadlineError;
use rustyline::DefaultEditor;

pub fn run_repl(engine: &crate::engine::Engine) -> Result<()> {
    println!("ce {} interactive session", env!("CARGO_PKG_VERSION"));
    println!("Use 'help' for commands and 'exit' to quit.");

    let mut editor = DefaultEditor::new()?;
    let history_path = history_path();
    if let Some(parent) = std::path::Path::new(&history_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = editor.load_history(&history_path);

    loop {
        let prompt = crate::engine::process::get_attached(engine)
            .map(|target| format!("ce[{}:{}]> ", target.name, target.pid))
            .unwrap_or_else(|| "ce> ".to_string());

        match editor.readline(&prompt) {
            Ok(line) => {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                if matches!(line, "exit" | "quit" | "q") {
                    break;
                }
                editor.add_history_entry(line)?;
                execute(engine, line);
            }
            Err(ReadlineError::Interrupted) => {
                println!("^C");
                if let Ok(Some(session)) = engine.active_session() {
                    if let Err(error) = session.stop_all_tasks() {
                        eprintln!("Could not stop session tasks: {error:#}");
                    }
                }
            }
            Err(ReadlineError::Eof) => break,
            Err(error) => {
                eprintln!("REPL error: {error}");
                break;
            }
        }
    }

    let _ = crate::engine::process::detach_process(engine);
    if let Err(error) = editor.save_history(&history_path) {
        eprintln!("Could not save REPL history: {error}");
    }
    Ok(())
}

fn execute(engine: &crate::engine::Engine, line: &str) {
    let mut args = split_arguments(line);
    if args.is_empty() {
        return;
    }

    if args[0] == "?" || args[0] == "help" {
        if args.len() == 1 {
            if let Err(error) = crate::cli::app::Cli::command().print_help() {
                eprintln!("Could not render help: {error}");
            } else {
                println!();
            }
            return;
        }
        args.remove(0);
        args.push("--help".to_string());
    }

    let mut full_args = vec!["ce".to_string()];
    full_args.extend(args);
    match crate::cli::app::Cli::try_parse_from(full_args) {
        Ok(cli) => match cli.command {
            Some(command) => {
                let radix = match cli.radix.parse() {
                    Ok(radix) => radix,
                    Err(error) => {
                        eprintln!("Error: {error:#}");
                        return;
                    }
                };
                if let Err(error) = super::handler::handle_cmd_internal(engine, command, radix) {
                    eprintln!("Error: {error:#}");
                }
            }
            None => println!(),
        },
        Err(error) => {
            let _ = error.print();
        }
    }
}

fn split_arguments(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;

    for character in line.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if let Some(delimiter) = quote {
            if character == delimiter {
                quote = None;
            } else {
                current.push(character);
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            ' ' | '\t' if !current.is_empty() => {
                args.push(std::mem::take(&mut current));
            }
            ' ' | '\t' => {}
            _ => current.push(character),
        }
    }
    if escaped {
        current.push('\\');
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

fn history_path() -> String {
    crate::state::root()
        .join("repl-history.txt")
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_split_supports_quotes_and_escapes() {
        assert_eq!(
            split_arguments(r#"scan string "hello world""#),
            vec!["scan", "string", "hello world"]
        );
        assert_eq!(split_arguments(r#"read a\ b"#), vec!["read", "a b"]);
    }
}
