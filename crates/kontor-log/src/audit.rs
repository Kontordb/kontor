//! Who read what (D-15, D-229). A storage node appends receipts for what it
//! served to the log. They name readers by device or by pass; only the
//! domain's auditor can tell whose a pass is.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::future::Future;

use kontor_caps::PeerIdentity;
use kontor_crypto::{CipherSuite, DigestBytes, Pass};
use kontor_types::LogTime;

use crate::KvError;
use crate::codec::{Reader as Input, Writer};

/// Someone a node serves.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Reader<D> {
    /// A device the node's operator allowed.
    Device([u8; 32]),
    /// Whoever has this pass.
    Pass(D),
}

/// What one reader got since the last receipts.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Served<D> {
    /// Pages, in order.
    pub pages: Vec<D>,
    /// The first and last log frame.
    pub frames: Option<(u64, u64)>,
}

/// What a node served up to a point in time.
pub struct Receipts<S: CipherSuite> {
    /// When the last of it was.
    pub until: LogTime,
    /// By reader.
    pub served: BTreeMap<Reader<S::Digest>, Served<S::Digest>>,
}

impl<S: CipherSuite> Default for Receipts<S> {
    fn default() -> Self {
        Self {
            until: LogTime::ZERO,
            served: BTreeMap::new(),
        }
    }
}

impl<S: CipherSuite> Receipts<S> {
    fn reader(&mut self, r: Reader<S::Digest>) -> &mut Served<S::Digest> {
        self.served.entry(r).or_insert(Served {
            pages: Vec::new(),
            frames: None,
        })
    }

    /// Adds a page.
    pub fn page(&mut self, r: Reader<S::Digest>, page: S::Digest) {
        self.reader(r).pages.push(page);
    }

    /// Adds a log frame.
    pub fn frame(&mut self, r: Reader<S::Digest>, id: u64) {
        let frames = &mut self.reader(r).frames;
        let (first, last) = frames.unwrap_or((id, id));
        *frames = Some((first.min(id), last.max(id)));
    }

    /// Encoding, as logged.
    pub fn encode(&self) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&self.until.to_be_bytes()).len32(self.served.len())?;
        for (r, s) in &self.served {
            match r {
                Reader::Device(d) => w.u8(1).put(d),
                Reader::Pass(p) => w.u8(2).put(p.as_ref()),
            };
            let (first, last) = s.frames.unwrap_or((u64::MAX, 0));
            w.put(&first.to_be_bytes()).put(&last.to_be_bytes());
            w.len32(s.pages.len())?;
            for p in &s.pages {
                w.put(p.as_ref());
            }
        }
        Ok(w.finish())
    }

    /// Decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, KvError> {
        let mut r = Input::new(bytes);
        let digest = |r: &mut Input<'_>| {
            S::Digest::from_slice(r.take(<S::Digest as DigestBytes>::LEN)?).ok_or(KvError::Corrupt)
        };
        let until = LogTime::from_be_bytes(r.array()?);
        let mut served = BTreeMap::new();
        for _ in 0..r.len32()? {
            let reader = match r.u8()? {
                1 => Reader::Device(r.array()?),
                2 => Reader::Pass(digest(&mut r)?),
                _ => return Err(KvError::Corrupt),
            };
            let frames = (
                u64::from_be_bytes(r.array()?),
                u64::from_be_bytes(r.array()?),
            );
            let mut pages = Vec::new();
            for _ in 0..r.len32()? {
                pages.push(digest(&mut r)?);
            }
            let frames = (frames.0 <= frames.1).then_some(frames);
            served.insert(reader, Served { pages, frames });
        }
        r.finish()?;
        Ok(Self { until, served })
    }
}

/// A storage node that keeps receipts.
pub trait Audited<S: CipherSuite> {
    /// Who is asking: a device the operator allowed, or whoever has a pass.
    fn admit(
        &mut self,
        device: Option<PeerIdentity>,
        pass: Option<&Pass>,
    ) -> Result<Reader<S::Digest>, KvError>;

    /// Notes that a reader gets a page.
    fn served_page(
        &mut self,
        r: Reader<S::Digest>,
        page: S::Digest,
    ) -> impl Future<Output = Result<(), KvError>>;

    /// Notes that a reader gets a log frame.
    fn served_frame(
        &mut self,
        r: Reader<S::Digest>,
        id: u64,
    ) -> impl Future<Output = Result<(), KvError>>;
}
