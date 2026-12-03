//! Kontor's M0 benchmarks (spec doc 13 W8). Results and conclusions are in
//! `BENCHMARKS.md`.
//!
//! ```text
//! cargo run --release -p kontor-bench -- leaf
//! cargo run --release -p kontor-bench -- engine [rows...]
//! ```

extern crate alloc;

mod engine;
mod leaf;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use std::io::Write as _;

/// Why a benchmark stopped.
#[derive(Debug)]
enum BenchError {
    /// A size model disagreed with the real encoder.
    Model,
    /// The engine failed.
    Engine,
    /// Formatting the report failed.
    Format,
    /// Bad arguments.
    Usage,
}

/// `part / whole` as a percentage with one decimal.
fn ratio(part: usize, whole: usize) -> String {
    let per_mille = part.saturating_mul(1000).checked_div(whole).unwrap_or(0);
    alloc::format!(
        "{}.{}%",
        per_mille.checked_div(10).unwrap_or(0),
        per_mille.checked_rem(10).unwrap_or(0)
    )
}

/// Appends a Markdown table; the first row is the header.
fn write_table(out: &mut String, rows: &[Vec<String>]) -> Result<(), BenchError> {
    let f = |_| BenchError::Format;
    for (i, row) in rows.iter().enumerate() {
        writeln!(out, "| {} |", row.join(" | ")).map_err(f)?;
        if i == 0 {
            let sep: Vec<&str> = row.iter().map(|_| "---").collect();
            writeln!(out, "| {} |", sep.join(" | ")).map_err(f)?;
        }
    }
    writeln!(out).map_err(f)
}

fn run(args: &[String]) -> Result<String, BenchError> {
    match args.split_first() {
        Some((cmd, rest)) if cmd == "leaf" && rest.is_empty() => leaf::run(),
        Some((cmd, rest)) if cmd == "engine" => {
            let sizes = if rest.is_empty() {
                Vec::from([1_000, 10_000, 50_000])
            } else {
                rest.iter()
                    .map(|s| s.parse().map_err(|_| BenchError::Usage))
                    .collect::<Result<Vec<usize>, _>>()?
            };
            engine::run(&sizes)
        }
        _ => Err(BenchError::Usage),
    }
}

fn main() -> std::process::ExitCode {
    #[expect(
        clippy::disallowed_methods,
        reason = "the composition root parses its arguments (D-66)"
    )]
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = run(&args);
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    match result {
        Ok(report) => match stdout.write_all(report.as_bytes()) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => std::process::ExitCode::FAILURE,
        },
        Err(BenchError::Usage) => {
            let _ = writeln!(stderr, "usage: kontor-bench leaf | engine [rows...]");
            std::process::ExitCode::from(2)
        }
        Err(e) => {
            let _ = writeln!(stderr, "benchmark failed: {e:?}");
            std::process::ExitCode::FAILURE
        }
    }
}
