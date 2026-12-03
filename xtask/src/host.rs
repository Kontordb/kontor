//! The xtask composition root: the only module that touches the
//! filesystem, the environment, and processes (doc 08 §1). Everything else
//! in xtask is pure and receives what it needs from here.

use std::io;
use std::path::{Path, PathBuf};

/// A text file in the repository, with its path relative to the root.
pub struct SourceFile {
    /// Path relative to the repository root, `/`-separated.
    pub path: String,
    /// File contents.
    pub contents: String,
}

/// An I/O failure, with what was being attempted.
#[derive(Debug)]
pub struct HostError {
    context: String,
    source: io::Error,
}

impl core::fmt::Display for HostError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.context, self.source)
    }
}

fn err(context: impl Into<String>) -> impl FnOnce(io::Error) -> HostError {
    let context = context.into();
    move |source| HostError { context, source }
}

/// Directories never scanned.
const SKIP_DIRS: &[&str] = &["target", ".git"];

/// Authority over one repository checkout.
pub struct Repo {
    root: PathBuf,
}

impl Repo {
    /// The repository this xtask binary was built from.
    pub fn from_build_location() -> Self {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(manifest_dir).to_path_buf();
        Self { root }
    }

    /// Every file under the root whose name ends in `suffix`, skipping
    /// build output and VCS metadata, sorted by path.
    pub fn files_ending_with(&self, suffix: &str) -> Result<Vec<SourceFile>, HostError> {
        let mut out = Vec::new();
        self.walk(&self.root, suffix, &mut out)?;
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "xtask composition root: directory listing and file reads"
    )]
    fn walk(&self, dir: &Path, suffix: &str, out: &mut Vec<SourceFile>) -> Result<(), HostError> {
        let entries = std::fs::read_dir(dir).map_err(err(format!("listing {}", dir.display())))?;
        for entry in entries {
            let entry = entry.map_err(err(format!("listing {}", dir.display())))?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let kind = entry
                .file_type()
                .map_err(err(format!("inspecting {}", path.display())))?;
            if kind.is_dir() {
                if !SKIP_DIRS.contains(&name.as_ref()) {
                    self.walk(&path, suffix, out)?;
                }
            } else if kind.is_file() && name.ends_with(suffix) {
                let contents = std::fs::read_to_string(&path)
                    .map_err(err(format!("reading {}", path.display())))?;
                out.push(SourceFile {
                    path: self.relative(&path),
                    contents,
                });
            }
        }
        Ok(())
    }

    /// Reads a file relative to the root; `None` if it does not exist.
    #[expect(
        clippy::disallowed_methods,
        reason = "xtask composition root: file reads"
    )]
    pub fn read(&self, path: &str) -> Result<Option<String>, HostError> {
        match std::fs::read_to_string(self.root.join(path)) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(err(format!("reading {path}"))(e)),
        }
    }

    /// Runs `cargo` in the repository root with inherited output; returns
    /// whether it succeeded.
    #[expect(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "xtask composition root: runs cargo, found through the CARGO variable cargo sets"
    )]
    pub fn cargo(&self, args: &[&str]) -> Result<bool, HostError> {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let status = std::process::Command::new(cargo)
            .args(args)
            .current_dir(&self.root)
            .status()
            .map_err(err(format!("running cargo {}", args.join(" "))))?;
        Ok(status.success())
    }

    fn relative(&self, path: &Path) -> String {
        let rel = path.strip_prefix(&self.root).unwrap_or(path);
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
    }
}

/// Command-line arguments after the program name.
#[expect(
    clippy::disallowed_methods,
    reason = "xtask composition root: arguments are read only here"
)]
pub fn args() -> Vec<String> {
    std::env::args().skip(1).collect()
}

/// Writes one line to standard error.
#[expect(
    clippy::print_stderr,
    reason = "xtask composition root: reports results"
)]
pub fn report(line: &str) {
    eprintln!("{line}");
}
