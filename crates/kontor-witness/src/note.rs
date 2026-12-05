//! Checkpoints as signed notes, and the keys that sign them.

use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::base64;
use crate::tree::Hash;

/// Ed25519 over the note's text: how a log signs.
const LOG: u8 = 1;
/// Ed25519 with a time: how a witness signs.
const COSIGNATURE: u8 = 4;

/// The public half of a key that signs notes, and its name.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Verifier {
    name: String,
    kind: u8,
    id: [u8; 4],
    key: VerifyingKey,
}

impl Verifier {
    fn new(name: &str, kind: u8, key: VerifyingKey) -> Option<Self> {
        let bad = |c: char| c.is_whitespace() || c.is_control() || c == '+';
        if name.is_empty() || name.contains(bad) {
            return None;
        }
        let mut h = Sha256::new();
        h.update(name);
        h.update([b'\n', kind]);
        h.update(key.as_bytes());
        let full: Hash = h.finalize().into();
        let [a, b, c, d, ..] = full;
        Some(Self {
            name: name.to_string(),
            kind,
            id: [a, b, c, d],
            key,
        })
    }

    /// A key written as a C2SP verifier key: its name, its key ID in hex and
    /// its type and key in base64, joined by `+`. Witnesses publish theirs so.
    pub fn parse(vkey: &str) -> Option<Self> {
        let (name, rest) = vkey.split_once('+')?;
        let (id, key) = rest.split_once('+')?;
        let bytes = base64::decode(key)?;
        let (&kind, key) = bytes.split_first()?;
        if kind != LOG && kind != COSIGNATURE {
            return None;
        }
        let key = VerifyingKey::from_bytes(key.try_into().ok()?).ok()?;
        let v = Self::new(name, kind, key)?;
        (v.hex_id() == id).then_some(v)
    }

    /// The key as a C2SP verifier key.
    pub fn to_vkey(&self) -> String {
        let key = base64::encode(&[&[self.kind][..], self.key.as_bytes()].concat());
        format!("{}+{}+{key}", self.name, self.hex_id())
    }

    fn hex_id(&self) -> String {
        self.id.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The key with which log `origin` signs.
    pub fn log(origin: &str, key: &[u8; 32]) -> Option<Self> {
        Self::new(origin, LOG, VerifyingKey::from_bytes(key).ok()?)
    }

    /// The key with which the witness called `name` signs.
    pub fn witness(name: &str, key: &[u8; 32]) -> Option<Self> {
        Self::new(name, COSIGNATURE, VerifyingKey::from_bytes(key).ok()?)
    }

    /// The name the key signs under; for a log, its origin.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What this key signed in `lines`, after its key ID: `None` if nothing.
    fn find(&self, lines: &str) -> Option<Vec<u8>> {
        lines.lines().find_map(|l| {
            let (name, sig) = l.strip_prefix("\u{2014} ")?.split_once(' ')?;
            let sig = (name == self.name).then(|| base64::decode(sig))??;
            sig.strip_prefix(&self.id).map(<[u8]>::to_vec)
        })
    }

    fn check(&self, text: &str, sig: &[u8]) -> bool {
        Signature::from_slice(sig)
            .is_ok_and(|s| self.key.verify_strict(text.as_bytes(), &s).is_ok())
    }

    /// Whether `lines` hold this log's signature on `text`.
    pub fn signed(&self, text: &str, lines: &str) -> bool {
        self.find(lines).is_some_and(|s| self.check(text, &s))
    }

    /// When this witness cosigned `text`, in seconds since 1970, if `lines`
    /// hold its signature.
    pub fn cosigned(&self, text: &str, lines: &str) -> Option<u64> {
        let sig = self.find(lines)?;
        let (time, sig) = sig.split_first_chunk()?;
        let time = u64::from_be_bytes(*time);
        self.check(&timed(text, time), sig).then_some(time)
    }
}

fn timed(text: &str, time: u64) -> String {
    format!("cosignature/v1\ntime {time}\n{text}")
}

/// A key that signs notes.
pub struct NoteKey {
    key: SigningKey,
    public: Verifier,
}

impl NoteKey {
    /// The key derived from `seed` with which log `origin` signs. Every
    /// client of the log holds it.
    pub fn log(origin: &str, seed: &[u8; 32]) -> Option<Self> {
        let key = SigningKey::from_bytes(seed);
        let public = Verifier::new(origin, LOG, key.verifying_key())?;
        Some(Self { key, public })
    }

    /// The key derived from `seed` with which the witness called `name`
    /// signs.
    pub fn witness(name: &str, seed: &[u8; 32]) -> Option<Self> {
        let key = SigningKey::from_bytes(seed);
        let public = Verifier::new(name, COSIGNATURE, key.verifying_key())?;
        Some(Self { key, public })
    }

    /// The public half.
    pub const fn verifier(&self) -> &Verifier {
        &self.public
    }

    /// The public key.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.public.key.to_bytes()
    }

    fn line(&self, time: &[u8], text: &str) -> String {
        let sig = self.key.sign(text.as_bytes()).to_bytes();
        let sig = base64::encode(&[&self.public.id, time, &sig].concat());
        format!("\u{2014} {} {sig}\n", self.public.name)
    }

    /// The line with this log's signature on `text`.
    pub fn sign(&self, text: &str) -> String {
        self.line(&[], text)
    }

    /// The line with this witness's signature on `text` at `time`.
    pub fn cosign(&self, text: &str, time: u64) -> String {
        self.line(&time.to_be_bytes(), &timed(text, time))
    }
}

/// How far a log has come.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Checkpoint {
    /// Which log.
    pub origin: String,
    /// Its size.
    pub size: u64,
    /// The root of the tree over it.
    pub root: Hash,
}

impl Checkpoint {
    /// The text to sign.
    pub fn text(&self) -> String {
        let root = base64::encode(&self.root);
        format!("{}\n{}\n{root}\n", self.origin, self.size)
    }

    /// The checkpoint with the log's signature.
    pub fn sign(&self, key: &NoteKey) -> String {
        let text = self.text();
        format!("{text}\n{}", key.sign(&text))
    }

    /// Reads a checkpoint that the log signing with `log` signed.
    pub fn open(signed: &str, log: &Verifier) -> Option<Self> {
        let (text, lines) = signed.rsplit_once("\n\n")?;
        let text = format!("{text}\n");
        let c = Self::parse(&text).filter(|c| c.origin == log.name())?;
        log.signed(&text, lines).then_some(c)
    }

    /// Reads a checkpoint's text. There are no extension lines.
    pub fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let c = Self {
            origin: lines.next()?.to_string(),
            size: lines.next()?.parse().ok()?,
            root: hash(lines.next()?)?,
        };
        (c.text() == text).then_some(c)
    }
}

/// A hash in Base64.
pub(crate) fn hash(text: &str) -> Option<Hash> {
    base64::decode(text)?.try_into().ok()
}

pub(crate) fn hash_line(h: &Hash) -> String {
    format!("{}\n", base64::encode(h))
}
