//! Kontor CI helpers. Run with `cargo xtask <command>`; see `USAGE`.

mod host;
mod lints_check;
mod unsafe_check;

use std::process::ExitCode;

const USAGE: &str = "usage: cargo xtask <command>

commands:
  lints-check   every package inherits the workspace lint baseline
  unsafe-check  every unsafe_code exception is registered in UNSAFE.md";

/// Result of a check: violations found, or a failure to run it.
type Outcome = Result<Vec<String>, host::HostError>;

fn main() -> ExitCode {
    let args = host::args();
    let repo = host::Repo::from_build_location();
    let outcome = match args.first().map(String::as_str) {
        Some("lints-check") => lints_check(&repo),
        Some("unsafe-check") => unsafe_check(&repo),
        _ => {
            host::report(USAGE);
            return ExitCode::FAILURE;
        }
    };
    finish(outcome)
}

fn lints_check(repo: &host::Repo) -> Outcome {
    let manifests = repo.files_ending_with("Cargo.toml")?;
    Ok(lints_check::check(&manifests))
}

fn unsafe_check(repo: &host::Repo) -> Outcome {
    let Some(register) = repo.read("UNSAFE.md")? else {
        return Ok(vec!["UNSAFE.md is missing".into()]);
    };
    let sources = repo.files_ending_with(".rs")?;
    Ok(unsafe_check::check(&register, &sources))
}

fn finish(outcome: Outcome) -> ExitCode {
    match outcome {
        Ok(violations) if violations.is_empty() => ExitCode::SUCCESS,
        Ok(violations) => {
            for v in &violations {
                host::report(v);
            }
            ExitCode::FAILURE
        }
        Err(e) => {
            host::report(&format!("error: {e}"));
            ExitCode::FAILURE
        }
    }
}
