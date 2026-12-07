//! `kontor`: a domain of one's own, on a storage node that is not trusted.
//! See the `kontor` crate's `cli` module.

#[cfg(any(unix, windows))]
fn main() -> std::process::ExitCode {
    kontor::cli::main()
}

#[cfg(not(any(unix, windows)))]
fn main() {}
