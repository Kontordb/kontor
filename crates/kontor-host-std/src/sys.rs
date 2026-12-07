//! What differs between Unix and Windows (spec doc 17 W14).

#![expect(
    clippy::disallowed_types,
    reason = "used by the BlockStore and SecretStore capabilities (D-66)"
)]

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Fills `buf` from `f` at `offset`.
#[cfg(unix)]
pub(crate) fn read_exact_at(f: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, offset)
}

/// Writes all of `buf` to `f` at `offset`.
#[cfg(unix)]
pub(crate) fn write_all_at(f: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(f, buf, offset)
}

/// Fills `buf` from `f` at `offset`. (Windows moves the file's cursor too;
/// nothing here uses it.)
#[cfg(windows)]
pub(crate) fn read_exact_at(f: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt as _;
    while !buf.is_empty() {
        let n = f.seek_read(buf, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf = core::mem::take(&mut buf).get_mut(n..).unwrap_or_default();
        offset = offset
            .checked_add(u64::try_from(n).map_err(io::Error::other)?)
            .ok_or_else(|| io::Error::other("offset overflows"))?;
    }
    Ok(())
}

/// Writes all of `buf` to `f` at `offset`.
#[cfg(windows)]
pub(crate) fn write_all_at(f: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt as _;
    while !buf.is_empty() {
        let n = f.seek_write(buf, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        buf = buf.get(n..).unwrap_or_default();
        offset = offset
            .checked_add(u64::try_from(n).map_err(io::Error::other)?)
            .ok_or_else(|| io::Error::other("offset overflows"))?;
    }
    Ok(())
}

/// Makes the names in `dir` durable: files created or renamed there.
#[cfg(unix)]
#[expect(
    clippy::disallowed_methods,
    reason = "used by the BlockStore and SecretStore capabilities (D-66)"
)]
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Makes the names in `dir` durable. NTFS journals its metadata, and a
/// directory cannot be flushed through std, so this does nothing; the files'
/// own flushes are what count.
#[cfg(windows)]
pub(crate) fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Creates files that only their user can read: mode 0600 on Unix. On
/// Windows a new file takes its directory's access list, which in a user's
/// profile admits only that user and the administrators.
pub(crate) fn private(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(o, 0o600);
    o
}
