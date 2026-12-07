//! Anchoring a domain's log heads in a tiled transparency log (D-16, D-54).
//!
//! A domain that anchors publishes the heads its clients sign as entries of
//! a public tiled log. Anyone who later holds a checkpoint of that log can
//! check that a head is in it, and that the log only grew; witnesses cosign
//! the log's checkpoints as they cosign the domain's own. A storage node
//! that showed two clients different histories would then have to hide one
//! head from a public log that others watch.

use alloc::string::String;
use alloc::vec::Vec;

use kontor_caps::IoError;

use crate::note::{Checkpoint, NoteKey, Verifier};
use crate::tiles::{Path, Reader, Tiles, WIDTH, bundle, tile};
use crate::tree::{Hash, Tree, leaf};
use crate::witness::request;

/// The largest entry: a signed head is a few hundred bytes, and a bundle of
/// 256 such fits in what a client reads.
pub const MAX_ENTRY: usize = 2048;

/// A tiled log, as its operator keeps it.
pub struct TiledLog {
    key: NoteKey,
    tree: Tree,
    entries: Vec<Vec<u8>>,
    /// Witnesses' signature lines on the checkpoint of this size.
    cosigned: (u64, Vec<String>),
}

impl TiledLog {
    /// An empty log that signs with `key`, whose name is the log's origin.
    pub fn new(key: NoteKey) -> Self {
        Self {
            key,
            tree: Tree::new(),
            entries: Vec::new(),
            cosigned: (0, Vec::new()),
        }
    }

    /// Adds an entry, and returns where it is.
    pub fn add(&mut self, entry: &[u8]) -> Option<u64> {
        if entry.len() > MAX_ENTRY {
            return None;
        }
        let index = self.tree.size();
        self.tree.push(leaf(&[entry]));
        self.entries.push(entry.to_vec());
        Some(index)
    }

    /// The entries, in order.
    pub fn entries(&self) -> &[Vec<u8>] {
        &self.entries
    }

    /// Its checkpoint now.
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            origin: self.key.verifier().name().into(),
            size: self.tree.size(),
            root: self.tree.root(),
        }
    }

    /// Its checkpoint, signed, with the witnesses' cosignatures on it.
    pub fn signed(&self) -> String {
        let mut s = self.checkpoint().sign(&self.key);
        if self.cosigned.0 == self.tree.size() {
            for line in &self.cosigned.1 {
                s.push_str(line);
            }
        }
        s
    }

    /// A request for a witness that has seen its first `old` entries.
    pub fn request(&self, old: u64) -> Option<String> {
        let proof: Vec<Hash> = self.tree.proof(old)?;
        Some(request(old, &proof, &self.checkpoint().sign(&self.key)))
    }

    /// Keeps a witness's signature line on the checkpoint of `size`, if that
    /// is the current one.
    pub fn cosign(&mut self, size: u64, line: &str) {
        if size != self.tree.size() {
            return;
        }
        if self.cosigned.0 != size {
            self.cosigned = (size, Vec::new());
        }
        let mut line = String::from(line);
        if !line.ends_with('\n') {
            line.push('\n');
        }
        if !self.cosigned.1.contains(&line) {
            self.cosigned.1.push(line);
        }
    }

    /// What it serves at `path`: its signed checkpoint, a tile or a bundle of
    /// entries that it has.
    pub fn serve(&self, path: &str) -> Option<Vec<u8>> {
        match Path::parse(path)? {
            Path::Checkpoint => Some(self.signed().into_bytes()),
            Path::Tile {
                level,
                index,
                width,
            } => tile(&self.tree, level, index, width),
            Path::Entries { index, width } => {
                let from = usize::try_from(index.checked_mul(WIDTH)?).ok()?;
                let to = from.checked_add(usize::try_from(width).ok()?)?;
                bundle(self.entries.get(from..to)?)
            }
        }
    }
}

/// A tiled log that takes entries.
pub trait Anchors: Tiles {
    /// Adds `entry`, and returns its index once a checkpoint covers it.
    async fn add(&mut self, entry: &[u8]) -> Result<u64, IoError>;
}

/// Why an anchor is not proven.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AnchorError {
    /// The log could not be reached.
    Io(IoError),
    /// The checkpoint is not signed by the log, or not cosigned by enough of
    /// the witnesses.
    Unsigned,
    /// The checkpoint does not hold the entry.
    Missing,
    /// The checkpoint does not extend one seen before: the log forked.
    Fork,
}

impl From<IoError> for AnchorError {
    fn from(e: IoError) -> Self {
        Self::Io(e)
    }
}

/// A checkpoint that holds an entry.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Anchored {
    /// Where the entry is.
    pub index: u64,
    /// The log's checkpoint, which holds it.
    pub checkpoint: Checkpoint,
    /// The checkpoint as the log signed it, with its cosignatures.
    pub signed: String,
}

/// Who must have signed a log's checkpoints.
pub struct Signers<'a> {
    /// The log.
    pub log: &'a Verifier,
    /// Its witnesses. One named twice counts once.
    pub witnesses: &'a [Verifier],
    /// How many of them must have cosigned. Two checkpoints of two trees
    /// can each have a quorum only if `2 * quorum - witnesses` of them
    /// cosign both: with the quorum all of them, every witness would have
    /// to lie.
    pub quorum: usize,
}

impl Signers<'_> {
    /// The checkpoint, if the log signed it and enough witnesses cosigned.
    pub fn open(&self, signed: &str) -> Option<Checkpoint> {
        let cp = Checkpoint::open(signed, self.log)?;
        let (_, lines) = signed.rsplit_once("\n\n")?;
        let text = cp.text();
        let cosigned = self
            .witnesses
            .iter()
            .enumerate()
            .filter(|(i, w)| {
                !self
                    .witnesses
                    .get(..*i)
                    .is_some_and(|before| before.contains(w))
            })
            .filter(|(_, w)| w.cosigned(&text, lines).is_some())
            .count();
        (cosigned >= self.quorum).then_some(cp)
    }
}

/// Checks that the `index`th entry of the log is `entry`, in the log's
/// current checkpoint, which must extend `seen` if one was.
pub async fn check<A: Tiles>(
    log: &mut Reader<A>,
    signers: &Signers<'_>,
    index: u64,
    entry: &[u8],
    seen: Option<&Checkpoint>,
) -> Result<Anchored, AnchorError> {
    let bytes = log.tiles().fetch("checkpoint").await?;
    let signed = String::from_utf8(bytes).map_err(|_| AnchorError::Unsigned)?;
    let checkpoint = signers.open(&signed).ok_or(AnchorError::Unsigned)?;
    if let Some(seen) = seen
        && !log.extends(seen, &checkpoint).await?
    {
        return Err(AnchorError::Fork);
    }
    if !log.included(&checkpoint, index, entry).await? {
        return Err(AnchorError::Missing);
    }
    Ok(Anchored {
        index,
        checkpoint,
        signed,
    })
}

/// Adds `entry` to the log, and checks that its checkpoint holds it.
pub async fn anchor<A: Anchors>(
    log: &mut Reader<A>,
    signers: &Signers<'_>,
    entry: &[u8],
    seen: Option<&Checkpoint>,
) -> Result<Anchored, AnchorError> {
    let index = log.tiles().add(entry).await?;
    check(log, signers, index, entry, seen).await
}
