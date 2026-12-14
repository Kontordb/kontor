//! A tiled log of anchored heads (D-16, D-54): its entries in one file, each
//! after its length, synced before an entry is acknowledged.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

use kontor_host_std::HttpWitness;
use kontor_witness::anchor::TiledLog;
use kontor_witness::note::NoteKey;

pub(crate) struct Anchors {
    log: TiledLog,
    file: File,
    /// Witnesses to ask for cosignatures, and the size each has seen.
    witnesses: Vec<(HttpWitness, u64)>,
}

#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "the composition root keeps the log's entries (D-66)"
)]
impl Anchors {
    pub(crate) fn open(dir: &Path, key: NoteKey, witnesses: Vec<HttpWitness>) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("entries");
        let mut log = TiledLog::new(key);
        let mut bytes = Vec::new();
        if path.exists() {
            File::open(&path)?.read_to_end(&mut bytes)?;
        }
        let mut rest = bytes.as_slice();
        let mut kept = 0usize;
        while let Some((n, after)) = rest.split_first_chunk::<2>() {
            let n = usize::from(u16::from_be_bytes(*n));
            let Some((entry, after)) = after.split_at_checked(n) else {
                break;
            };
            log.add(entry).ok_or(io::ErrorKind::InvalidData)?;
            kept = kept.saturating_add(2).saturating_add(n);
            rest = after;
        }
        // Not opened to append: Windows refuses to cut a file opened so.
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        // An entry cut short was never acknowledged.
        file.set_len(u64::try_from(kept).map_err(io::Error::other)?)?;
        file.seek(SeekFrom::End(0))?;
        let witnesses = witnesses.into_iter().map(|w| (w, 0)).collect();
        let mut a = Self {
            log,
            file,
            witnesses,
        };
        a.cosign();
        Ok(a)
    }

    pub(crate) fn serve(&self, path: &str) -> Option<Vec<u8>> {
        self.log.serve(path)
    }

    /// Adds an entry durably, has it cosigned, and returns its index.
    pub(crate) fn add(&mut self, entry: &[u8]) -> io::Result<u64> {
        let n = u16::try_from(entry.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let index = self.log.add(entry).ok_or(io::ErrorKind::InvalidInput)?;
        self.file
            .write_all(&[&n.to_be_bytes()[..], entry].concat())?;
        self.file.sync_data()?;
        self.cosign();
        Ok(index)
    }

    /// Asks each witness to cosign the current checkpoint. One that cannot
    /// leaves it without that cosignature, which clients that need it see.
    fn cosign(&mut self) {
        let size = self.log.checkpoint().size;
        for (w, seen) in &mut self.witnesses {
            for _ in 0..3 {
                let Some(request) = self.log.request(*seen) else {
                    break;
                };
                match w.post(request.as_bytes()) {
                    Ok((200, body)) => {
                        self.log.cosign(size, &String::from_utf8_lossy(&body));
                        *seen = size;
                        break;
                    }
                    Ok((409, body)) => {
                        let Some(n) = str::from_utf8(&body)
                            .ok()
                            .and_then(|b| b.trim().parse().ok())
                        else {
                            break;
                        };
                        *seen = n;
                    }
                    _ => break,
                }
            }
        }
    }
}
