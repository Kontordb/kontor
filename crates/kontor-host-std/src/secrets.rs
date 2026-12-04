//! Secrets in a file, for hosts without a keychain.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;

use kontor_caps::{IoError, SecretStore};

/// A file that only its owner can read. Replaced secrets are overwritten, but
/// flash storage and some file systems keep old copies for a while: where
/// that matters, the disk has to be encrypted, or a keychain used.
pub struct FileSecrets {
    path: PathBuf,
}

impl FileSecrets {
    /// Keeps secrets at `path`, in a directory that exists.
    pub const fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

#[expect(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "this module implements the SecretStore capability over the file system (D-66)"
)]
impl FileSecrets {
    fn read(&self) -> io::Result<Vec<u8>> {
        // Read in one piece: growing the buffer would leave copies behind.
        let mut f = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let len = usize::try_from(f.metadata()?.len()).map_err(io::Error::other)?;
        let mut bytes = vec![0; len];
        f.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn write(&self, secrets: &[u8]) -> io::Result<()> {
        let new = self.path.with_extension("new");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&new)?;
        f.write_all(secrets)?;
        f.sync_all()?;
        let old = match OpenOptions::new().write(true).open(&self.path) {
            Ok(f) => Some(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        std::fs::rename(&new, &self.path)?;
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            File::open(dir)?.sync_all()?;
        }
        if let Some(mut f) = old {
            let len = usize::try_from(f.metadata()?.len()).map_err(io::Error::other)?;
            f.write_all(&vec![0; len])?;
            f.sync_all()?;
        }
        Ok(())
    }
}

impl SecretStore for FileSecrets {
    fn load(&mut self) -> Result<Vec<u8>, IoError> {
        self.read().map_err(|_| IoError::Device)
    }

    fn replace(&mut self, secrets: &[u8]) -> Result<(), IoError> {
        self.write(secrets).map_err(|_| IoError::Device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    #[expect(clippy::disallowed_methods, reason = "looks at the files it made")]
    fn only_the_newest_secrets_stay() {
        let dir = std::env::temp_dir().join(format!("kontor-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("roots");
        let mut s = FileSecrets::new(path.clone());
        assert_eq!(s.load(), Ok(Vec::new()));
        s.replace(b"first secret").unwrap();
        // Another name for the first file, to see what becomes of it.
        std::fs::hard_link(&path, dir.join("old")).unwrap();
        s.replace(b"second").unwrap();
        assert_eq!(s.load(), Ok(b"second".to_vec()));
        assert_eq!(std::fs::read(dir.join("old")).unwrap(), [0; 12]);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
