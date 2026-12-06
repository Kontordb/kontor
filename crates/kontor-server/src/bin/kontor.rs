//! `kontor`: a domain of one's own, on a storage node that is not trusted.
//! See the `kontor` crate's `cli` module.

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    kontor::cli::main()
}

#[cfg(not(unix))]
fn main() {}
