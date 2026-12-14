//! A witness's memory: one small file per log, replaced as a whole.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::PathBuf;

use kontor_caps::IoError;
use kontor_server::hex;
use kontor_witness::Heads;
use kontor_witness::tree::{Hash, leaf};

pub(crate) struct FileHeads {
    dir: PathBuf,
}

fn device(_: io::Error) -> IoError {
    IoError::Device
}

#[expect(
    clippy::disallowed_methods,
    reason = "the composition root keeps the witness's memory (D-66)"
)]
impl FileHeads {
    pub(crate) fn open(dir: PathBuf) -> io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self, origin: &str) -> PathBuf {
        self.dir.join(hex(&leaf(&[origin.as_bytes()])))
    }

    fn read(&self, origin: &str) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(self.path(origin)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn write(&self, origin: &str, bytes: &[u8]) -> io::Result<()> {
        let path = self.path(origin);
        let new = path.with_extension("new");
        let mut f = File::create(&new)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&new, &path)?;
        // Windows opens no directory as a file: this flushes it where it can.
        kontor_host_std::sync_dir(&self.dir)
    }
}

/// Size, root, and a hash of both: a damaged file is an error, not a witness
/// that has forgotten.
fn encode(size: u64, root: &Hash) -> Vec<u8> {
    let size = size.to_be_bytes();
    [&size[..], root, &leaf(&[&size, root])].concat()
}

impl Heads for FileHeads {
    async fn get(&self, origin: &str) -> Result<Option<(u64, Hash)>, IoError> {
        let Some(b) = self.read(origin).map_err(device)? else {
            return Ok(None);
        };
        let head = b.split_first_chunk().and_then(|(size, rest)| {
            let (root, _) = rest.split_first_chunk()?;
            Some((u64::from_be_bytes(*size), *root))
        });
        let (size, root) = head.ok_or(IoError::Device)?;
        if encode(size, &root) != b {
            return Err(IoError::Device);
        }
        Ok(Some((size, root)))
    }

    async fn put(&mut self, origin: &str, size: u64, root: Hash) -> Result<(), IoError> {
        self.write(origin, &encode(size, &root)).map_err(device)
    }
}
