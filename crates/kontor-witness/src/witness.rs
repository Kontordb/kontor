//! The witness: what it accepts, and what it answers.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kontor_caps::IoError;

use crate::note::{Checkpoint, NoteKey, Verifier, hash, hash_line};
use crate::tree::{Hash, empty, extends};

/// Sends a request to a witness and returns its answer.
pub trait Cosigner {
    /// `POST /add-checkpoint`.
    async fn add_checkpoint(&mut self, request: &str) -> Result<Response, IoError>;
}

/// Durable memory of the newest head of each log.
pub trait Heads {
    /// The newest head of log `origin`.
    async fn get(&self, origin: &str) -> Result<Option<(u64, Hash)>, IoError>;

    /// Replaces it. It must be durable when this returns.
    async fn put(&mut self, origin: &str, size: u64, root: Hash) -> Result<(), IoError>;
}

/// An answer, as in HTTP.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Response {
    /// 200 with the witness's signature; 409 with the size of the newest
    /// head, if the request was based on another; 422 if the histories
    /// differ; or another error.
    pub status: u16,
    /// What goes with the status.
    pub body: String,
}

impl Response {
    const fn error(status: u16) -> Self {
        Self {
            status,
            body: String::new(),
        }
    }
}

/// A request to accept `signed`, a checkpoint with its signatures, that
/// extends the log's first `old` entries as `proof` shows.
pub fn request(old: u64, proof: &[Hash], signed: &str) -> String {
    let mut r = format!("old {old}\n");
    r.extend(proof.iter().map(hash_line));
    r.push('\n');
    r.push_str(signed);
    r
}

fn parse(request: &str) -> Option<(u64, Vec<Hash>, &str, &str)> {
    let (head, note) = request.split_once("\n\n")?;
    let (text, signatures) = note.rsplit_once("\n\n")?;
    let text = note.get(..text.len().checked_add(1)?)?;
    let mut lines = head.lines();
    let size = lines.next()?.strip_prefix("old ")?;
    let old: u64 = size.parse().ok()?;
    let proof: Vec<Hash> = lines.map(hash).collect::<Option<_>>()?;
    (format!("{old}") == size && proof.len() <= 63).then_some((old, proof, text, signatures))
}

/// A witness. It signs a head of a log only if it extends the newest one it
/// has signed.
pub struct Witness<H> {
    key: NoteKey,
    logs: Vec<Verifier>,
    heads: H,
}

impl<H: Heads> Witness<H> {
    /// A witness for `logs`.
    pub const fn new(key: NoteKey, logs: Vec<Verifier>, heads: H) -> Self {
        Self { key, logs, heads }
    }

    #[cfg(test)]
    pub(crate) const fn heads(&self) -> &H {
        &self.heads
    }

    /// Answers `request`, at `time` in seconds since 1970.
    pub async fn add_checkpoint(&mut self, request: &str, time: u64) -> Response {
        match self.check(request).await {
            Ok((new, text)) => {
                // Taking `&mut self` keeps two requests from racing here.
                let put = self.heads.put(&new.origin, new.size, new.root).await;
                if put.is_err() {
                    return Response::error(500);
                }
                Response {
                    status: 200,
                    body: self.key.cosign(text, time),
                }
            }
            Err(r) => r,
        }
    }

    async fn check<'a>(&self, request: &'a str) -> Result<(Checkpoint, &'a str), Response> {
        let bad = || Response::error(400);
        let (old, proof, text, signatures) = parse(request).ok_or_else(bad)?;
        let new = Checkpoint::parse(text).ok_or_else(bad)?;
        let mut keys = self
            .logs
            .iter()
            .filter(|l| l.name() == new.origin)
            .peekable();
        if keys.peek().is_none() {
            return Err(Response::error(404));
        }
        if !keys.any(|k| k.signed(text, signatures)) {
            return Err(Response::error(403));
        }
        if old > new.size {
            return Err(bad());
        }
        let head = self.heads.get(&new.origin).await;
        let (size, root) = head
            .map_err(|_| Response::error(500))?
            .unwrap_or_else(|| (0, empty()));
        if old != size {
            return Err(Response {
                status: 409,
                body: format!("{size}\n"),
            });
        }
        if !extends(size, &root, new.size, &new.root, &proof)
            || (new.size == 0 && new.root != empty())
        {
            return Err(Response::error(422));
        }
        Ok((new, text))
    }
}
