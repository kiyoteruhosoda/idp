//! Pins how `AppState` is assembled: every statement that constructs a part, as written.
//!
//! `AppState::build` wires more than a hundred parts together, and several of them must be the
//! very same instance in more than one place (the permission cache, the tenant settings resolver,
//! the rate limiters). Building one of them twice would compile and pass most tests while the two
//! copies drift apart at runtime. So before the assembly is reshaped, this records every
//! constructing statement; moving a statement to another function keeps the record, while
//! constructing something once more, once less or with other arguments changes it.
//!
//! When the assembly changes on purpose, update `data/state_assembly.txt`; the failure message
//! prints the statements as they are now. No database is needed.

// Test code is outside the coding rules (tools/rules/check.py requires this exact list).
#![allow(
    clippy::too_many_lines,
    clippy::excessive_nesting,
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    clippy::struct_excessive_bools,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

use std::path::{Path, PathBuf};

/// The sources of the assembly: `state.rs` and, once it is split, every file under `state/`.
fn state_sources() -> Vec<String> {
    let presentation = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/presentation");
    let mut files = vec![presentation.join("state.rs")];
    let mut pending: Vec<PathBuf> = vec![presentation.join("state")];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
                && path.file_name().and_then(|n| n.to_str()) != Some("tests.rs")
            {
                files.push(path);
            }
        }
    }
    files
        .iter()
        .map(|path| std::fs::read_to_string(path).expect("read state source"))
        .collect()
}

/// Every `let` statement that constructs something (`::new(`), without whitespace, comments and
/// trailing commas, sorted. A statement runs from a `let` at the start of a line to its `;`.
fn construction_statements(sources: &[String]) -> Vec<String> {
    let mut statements = Vec::new();
    for source in sources {
        let code = source
            .split("#[cfg(test)]")
            .next()
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut offset = 0;
        while let Some(found) = code[offset..].find("let ") {
            let start = offset + found;
            let line_start = code[..start].rfind('\n').map_or(0, |i| i + 1);
            if !code[line_start..start].trim().is_empty() {
                offset = start + 4;
                continue;
            }
            let mut depth = 0i32;
            let mut end = code.len();
            for (i, c) in code[start..].char_indices() {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    ';' if depth == 0 => {
                        end = start + i;
                        break;
                    }
                    _ => {}
                }
            }
            let mut statement: String = code[start..end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            for close in [")", "]", "}", ">"] {
                statement = statement.replace(&format!(",{close}"), close);
            }
            if statement.contains("::new(") {
                statements.push(statement);
            }
            offset = end;
        }
    }
    statements.sort();
    statements
}

#[test]
fn every_part_is_constructed_as_recorded() {
    let actual = construction_statements(&state_sources());
    let expected: Vec<&str> = include_str!("data/state_assembly.txt")
        .lines()
        .filter(|line| !line.is_empty())
        .collect();
    assert!(
        actual == expected,
        "the assembly of AppState changed. If that is intended, make tests/data/state_assembly.txt read:\nBEGIN-STATE-ASSEMBLY\n{}\nEND-STATE-ASSEMBLY",
        actual.join("\n")
    );
}
