//! Dependency-free completion generation for the supported Windows shell.

use std::collections::BTreeMap;
use std::io::{self, Write};

use clap::Command;

pub fn generate_powershell(
    mut command: Command,
    binary_name: &str,
    output: &mut impl Write,
) -> io::Result<()> {
    command.build();
    let mut candidates = BTreeMap::new();
    collect_candidates(&command, "", &mut candidates);

    writeln!(output, "# PowerShell completion for {binary_name}")?;
    writeln!(output, "$ceCompletions = @{{")?;
    for (path, values) in candidates {
        let values = values
            .iter()
            .map(|value| format!("'{}'", escape_powershell(value)))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(output, "    '{}' = @({values})", escape_powershell(&path))?;
    }
    writeln!(output, "}}")?;
    writeln!(
        output,
        "Register-ArgumentCompleter -Native -CommandName '{}' -ScriptBlock {{",
        escape_powershell(binary_name)
    )?;
    writeln!(
        output,
        "    param($wordToComplete, $commandAst, $cursorPosition)"
    )?;
    writeln!(output, "    $path = ''")?;
    writeln!(
        output,
        "    $elements = @($commandAst.CommandElements | Select-Object -Skip 1 | ForEach-Object {{ $_.Extent.Text }})"
    )?;
    writeln!(output, "    foreach ($element in $elements) {{")?;
    writeln!(
        output,
        "        if ($element.StartsWith('-')) {{ continue }}"
    )?;
    writeln!(
        output,
        "        $candidate = if ($path) {{ \"$path $element\" }} else {{ $element }}"
    )?;
    writeln!(
        output,
        "        if ($ceCompletions.ContainsKey($candidate)) {{ $path = $candidate }}"
    )?;
    writeln!(output, "    }}")?;
    writeln!(output, "    @($ceCompletions[$path]) |")?;
    writeln!(
        output,
        "        Where-Object {{ $_ -like \"$wordToComplete*\" }} |"
    )?;
    writeln!(
        output,
        "        ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}"
    )?;
    writeln!(output, "}}")?;
    Ok(())
}

fn collect_candidates(
    command: &Command,
    path: &str,
    candidates: &mut BTreeMap<String, Vec<String>>,
) {
    let mut values = Vec::new();
    values.extend(
        command
            .get_subcommands()
            .filter(|subcommand| !subcommand.is_hide_set())
            .map(|subcommand| subcommand.get_name().to_string()),
    );
    for argument in command
        .get_arguments()
        .filter(|argument| !argument.is_hide_set())
    {
        if let Some(long) = argument.get_long() {
            values.push(format!("--{long}"));
        }
        if let Some(short) = argument.get_short() {
            values.push(format!("-{short}"));
        }
    }
    values.sort();
    values.dedup();
    candidates.insert(path.to_string(), values);

    for subcommand in command.get_subcommands() {
        let child_path = if path.is_empty() {
            subcommand.get_name().to_string()
        } else {
            format!("{path} {}", subcommand.get_name())
        };
        collect_candidates(subcommand, &child_path, candidates);
    }
}

fn escape_powershell(value: &str) -> String {
    value.replace('\'', "''")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn generated_script_contains_nested_commands_and_global_options() {
        let mut output = Vec::new();
        generate_powershell(crate::cli::app::Cli::command(), "ce", &mut output).unwrap();
        let script = String::from_utf8(output).unwrap();
        assert!(script.contains("Register-ArgumentCompleter"));
        assert!(script.contains("'scan'"));
        assert!(script.contains("'scan results'"));
        assert!(script.contains("'trace execute'"));
        assert!(script.contains("'trace list'"));
        assert!(script.contains("'trace show'"));
        assert!(script.contains("'script check'"));
        assert!(script.contains("'script enable'"));
        assert!(script.contains("'state list'"));
        assert!(script.contains("'state prune'"));
        assert!(script.contains("'recover apply'"));
        assert!(script.contains("'--process'"));
        assert!(script.contains("'--limit'"));
    }
}
