//! Requests to a storage node and its answers, as bytes (spec doc 15 §9.2).
//!
//! A request is a tag and its fields; an answer is 0 and its fields, or an
//! error code. Pages travel without their trailing zeros. Nothing here is
//! authenticated: a client verifies what it reads from the log, and the
//! transport keeps outsiders away.

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::marker::PhantomData;

use kontor_caps::{Dialer, IoError, PeerIdentity, PeerLink};
use kontor_crypto::{CipherSuite, DigestBytes, Pass};
use kontor_page::manifest::{RebuildManifest, RebuildSignature, SignedLogManifest};
use kontor_page::page::page_hash;
use kontor_types::{LogTime, PageNo, PageSize, PartitionId};
use kontor_witness::{Cosigner, Response};

use kontor_log::KvError;
use kontor_log::audit::{self, Audited};
use kontor_log::check::PageSource;
use kontor_log::codec::{Reader, Writer};
use kontor_log::control::Entry as ControlEntry;
use kontor_log::log::{NodeApi, Rebuilt, Reclaim, Reply, padded, trimmed};
use kontor_log::store::{F_RECEIPTS, Frame};

mod copy;

pub use copy::Kept;

const HELLO: u8 = 1;
const PAGE: u8 = 2;
const TIME: u8 = 3;
const CONTROL: u8 = 4;
const ORDER: u8 = 5;
const ACCEPT: u8 = 6;
const PUT_REWRITES: u8 = 7;
const RECERTIFY: u8 = 8;
const RECLAIM: u8 = 9;
const FRAME: u8 = 10;

/// Log frames are sent until they have this many bytes, so that reading a log
/// does not take a round trip for each.
const FRAMES: usize = 1 << 20;

/// How many bytes of full pages one request may carry.
const PADDED: usize = 256 << 20;

/// Errors a client acts on, by code from 1. Any other arrives as `Corrupt`.
const ERRORS: [KvError; 14] = [
    KvError::Corrupt,
    KvError::Config,
    KvError::TooLarge,
    KvError::DataLoss,
    KvError::Missing,
    KvError::Exists,
    KvError::Unauthorized,
    KvError::RetiredEpoch,
    KvError::Duplicate,
    KvError::Conflict,
    KvError::Mismatch,
    KvError::Unrecoverable,
    KvError::Poisoned,
    KvError::Io(IoError::Device),
];

/// How often a request is sent before giving up on the connection.
const ATTEMPTS: u32 = 8;

/// Carries a request to a storage node and brings back the answer.
pub trait Transport {
    /// Sends `request` and waits for the answer. An [`KvError::Io`] means the
    /// connection broke: the node may have acted on the request or not. The
    /// next call connects again.
    fn call(&mut self, request: &[u8]) -> impl Future<Output = Result<Vec<u8>, KvError>>;
}

/// A storage node reached through a transport.
pub struct Remote<S, T> {
    transport: T,
    page_size: PageSize,
    /// Log frames received along with one that was asked for, and the
    /// position they start at.
    ahead: VecDeque<Frame>,
    ahead_from: u64,
    suite: PhantomData<S>,
}

impl<S: CipherSuite, T: Transport> Remote<S, T> {
    /// Connects, and learns the node's page size.
    pub async fn connect(mut transport: T) -> Result<Self, KvError> {
        let answer = call(&mut transport, request(HELLO)).await.0?;
        let mut r = Reader::new(&answer);
        let page_size = PageSize::from_bytes(r.u32()?).ok_or(KvError::Corrupt)?;
        r.finish()?;
        Ok(Self {
            transport,
            page_size,
            ahead: VecDeque::new(),
            ahead_from: 0,
            suite: PhantomData,
        })
    }

    async fn call(&mut self, w: Writer) -> Result<Vec<u8>, KvError> {
        call(&mut self.transport, w).await.0
    }

    /// Sends a request whose answer has no fields.
    async fn tell(&mut self, w: Writer) -> Result<(), KvError> {
        Reader::new(&self.call(w).await?).finish()?;
        Ok(())
    }

    /// Sends a request to append something to the log.
    async fn append(&mut self, w: Writer) -> Result<Reply<S>, KvError> {
        match call(&mut self.transport, w).await {
            (Ok(_), _) => Ok(Reply::Logged),
            (Err(e), true) => Ok(Reply::Unsure(e)),
            (Err(e), false) => Err(e),
        }
    }
}

/// Shows a pass with every request, instead of relying on who the node takes
/// the client for.
pub struct Passed<T> {
    /// Carries the requests.
    pub transport: T,
    /// The pass.
    pub pass: Pass,
}

impl<T: Transport> Transport for Passed<T> {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        let mut r = request.to_vec();
        if r.pop() == Some(0) {
            r.extend_from_slice(self.pass.to_bytes());
            r.push(1);
        }
        self.transport.call(&r).await
    }
}

/// Reads over one transport and writes over another. Writes are signed, so a
/// node that gets both over one connection learns who reads.
pub struct Split<R, W> {
    /// For reads.
    pub reads: R,
    /// For everything else.
    pub writes: W,
}

impl<R: Transport, W: Transport> Transport for Split<R, W> {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        match request.first() {
            Some(&(HELLO | PAGE | TIME | FRAME)) => self.reads.call(request).await,
            _ => self.writes.call(request).await,
        }
    }
}

fn request(tag: u8) -> Writer {
    let mut w = Writer::new();
    w.u8(tag);
    w
}

/// Calls one storage node over links from a dialer, connecting when needed.
pub struct Dialed<D: Dialer> {
    dialer: D,
    node: PeerIdentity,
    link: Option<D::Link>,
}

impl<D: Dialer> Dialed<D> {
    /// Calls `node`.
    pub const fn new(dialer: D, node: PeerIdentity) -> Self {
        Self {
            dialer,
            node,
            link: None,
        }
    }
}

impl<D: Dialer> Transport for Dialed<D> {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        // A link that fails is dropped here, not put back.
        let mut link = match self.link.take() {
            Some(l) => l,
            None => self.dialer.dial(self.node).await.map_err(KvError::Io)?,
        };
        link.send(request).await.map_err(KvError::Io)?;
        let answer = link.recv().await.map_err(KvError::Io)?;
        self.link = Some(link);
        Ok(answer)
    }
}

/// A witness reached over a transport. The transport must authenticate the
/// witness: an old answer, replayed, would look like a fresh one.
pub struct RemoteWitness<T>(pub T);

impl<T: Transport> Cosigner for RemoteWitness<T> {
    async fn add_checkpoint(&mut self, request: &str) -> Result<Response, IoError> {
        let answer = self.0.call(request.as_bytes()).await;
        let answer = answer.map_err(|_| IoError::Device)?;
        let decoded = answer.split_first_chunk().and_then(|(status, body)| {
            Some(Response {
                status: u16::from_be_bytes(*status),
                body: str::from_utf8(body).ok()?.into(),
            })
        });
        decoded.ok_or(IoError::Device)
    }
}

/// A witness's answer as [`RemoteWitness`] reads it.
pub fn encode_response(r: &Response) -> Vec<u8> {
    [&r.status.to_be_bytes()[..], r.body.as_bytes()].concat()
}

/// Sends a request until it is answered. Also returns whether the connection
/// broke on the way, so that the node may have acted on it before.
async fn call<T: Transport>(t: &mut T, mut w: Writer) -> (Result<Vec<u8>, KvError>, bool) {
    // No pass. `Passed` puts one here.
    w.u8(0);
    let request = w.finish();
    let mut broke = None;
    for _ in 0..ATTEMPTS {
        match t.call(&request).await {
            Ok(answer) => return (result(answer), broke.is_some()),
            Err(KvError::Io(e)) => broke = Some(e),
            Err(e) => return (Err(e), broke.is_some()),
        }
    }
    let e = broke.unwrap_or(IoError::Device);
    (Err(KvError::Io(e)), true)
}

/// The fields of an answer, or the error it reports.
fn result(mut answer: Vec<u8>) -> Result<Vec<u8>, KvError> {
    let code = *answer.first().ok_or(KvError::Corrupt)?;
    match usize::from(code).checked_sub(1) {
        None => Ok(answer.split_off(1)),
        Some(i) => Err(ERRORS.get(i).copied().unwrap_or(KvError::Corrupt)),
    }
}

fn read_list<T>(
    r: &mut Reader<'_>,
    item: impl FnMut(&mut Reader<'_>) -> Result<T, KvError>,
) -> Result<Vec<T>, KvError> {
    let n = r.len32()?;
    read_n(r, n, item)
}

fn read_n<T>(
    r: &mut Reader<'_>,
    n: usize,
    mut item: impl FnMut(&mut Reader<'_>) -> Result<T, KvError>,
) -> Result<Vec<T>, KvError> {
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(item(r)?);
    }
    Ok(out)
}

impl<S: CipherSuite, T: Transport> PageSource<S> for Remote<S, T> {
    async fn page(&mut self, h: &S::Digest) -> Result<Vec<u8>, KvError> {
        let mut w = request(PAGE);
        w.put(h.as_ref());
        let page = padded(&self.call(w).await?, self.page_size)?;
        if page_hash::<S>(&page) != *h {
            return Err(KvError::Corrupt);
        }
        Ok(page)
    }

    fn page_size(&self) -> PageSize {
        self.page_size
    }
}

impl<S: CipherSuite, T: Transport> NodeApi<S> for Remote<S, T> {
    fn live(&self) -> Result<(), KvError> {
        Ok(())
    }

    async fn time(&mut self) -> Result<LogTime, KvError> {
        let answer = self.call(request(TIME)).await?;
        let mut r = Reader::new(&answer);
        let t = LogTime::from_be_bytes(r.array()?);
        r.finish()?;
        Ok(t)
    }

    async fn append_control(&mut self, entry: ControlEntry<S>) -> Result<Reply<S>, KvError> {
        let mut w = request(CONTROL);
        w.put(&entry.encode()?);
        self.append(w).await
    }

    async fn order(
        &mut self,
        manifest: SignedLogManifest<S>,
        pages: Vec<Vec<u8>>,
    ) -> Result<Reply<S>, KvError> {
        let mut w = request(ORDER);
        w.bytes32(&manifest.encode()?)?.len32(pages.len())?;
        for p in &pages {
            w.bytes32(trimmed(p))?;
        }
        self.append(w).await
    }

    async fn accept(
        &mut self,
        p: PartitionId,
        a: Rebuilt<S>,
        b: Rebuilt<S>,
    ) -> Result<Reply<S>, KvError> {
        let mut w = request(ACCEPT);
        w.put(&p.to_bytes());
        // Both must have rebuilt the same pages, so one copy is enough.
        for x in [&a, &b] {
            w.bytes32(&x.manifest.encode()?)?
                .bytes32(&x.signature.encode())?;
        }
        w.len32(a.pages.len())?;
        for (n, bytes, _) in &a.pages {
            w.put(&n.to_be_bytes()).bytes32(trimmed(bytes))?;
        }
        self.append(w).await
    }

    async fn put_rewrites(&mut self, pages: &[&[u8]], frames: &[Vec<u8>]) -> Result<(), KvError> {
        let mut w = request(PUT_REWRITES);
        w.len32(pages.len())?;
        for p in pages {
            w.bytes32(trimmed(p))?;
        }
        w.len32(frames.len())?;
        for f in frames {
            w.bytes32(f)?;
        }
        self.tell(w).await
    }

    async fn recertify(&mut self, frame: &[u8]) -> Result<Reply<S>, KvError> {
        let mut w = request(RECERTIFY);
        w.put(frame);
        self.append(w).await
    }

    async fn reclaim(&mut self, r: &Reclaim<S>) -> Result<(), KvError> {
        let mut w = request(RECLAIM);
        w.put(&r.encode()?);
        self.tell(w).await
    }

    async fn frame(&mut self, from: u64) -> Result<Option<Frame>, KvError> {
        if from != self.ahead_from || self.ahead.is_empty() {
            self.ahead.clear();
            let mut w = request(FRAME);
            w.put(&from.to_be_bytes());
            let answer = self.call(w).await?;
            let mut r = Reader::new(&answer);
            while r.remaining() > 0 {
                let id = u64::from_be_bytes(r.array()?);
                let kind = r.u8()?;
                let payload = r.bytes32()?.to_vec();
                self.ahead.push_back(Frame { id, kind, payload });
            }
        }
        let f = self.ahead.pop_front();
        if let Some(f) = &f {
            self.ahead_from = f.id.checked_add(1).ok_or(KvError::Corrupt)?;
        }
        Ok(f)
    }
}

/// Answers one request with `node`. `device` is whom the connection proves it
/// is from, if the node's operator allows that device. Anyone else needs a
/// pass.
pub async fn serve<S, N>(node: &mut N, device: Option<PeerIdentity>, request: &[u8]) -> Vec<u8>
where
    S: CipherSuite,
    N: NodeApi<S> + Audited<S>,
{
    let mut answer = alloc::vec![0];
    // Boxed, as are the calls in it: a caller would otherwise hold the
    // futures of every kind of request on its stack.
    match Box::pin(handle(node, device, request)).await {
        Ok(body) => answer.extend_from_slice(&body),
        Err(e) => {
            let i = ERRORS.iter().position(|x| *x == e).or(match e {
                KvError::Io(_) => ERRORS.len().checked_sub(1),
                _ => Some(0),
            });
            let code = i
                .and_then(|i| u8::try_from(i.saturating_add(1)).ok())
                .unwrap_or(1);
            answer = alloc::vec![code];
        }
    }
    answer
}

/// The request and the pass shown with it.
fn split_pass(request: &[u8]) -> Result<(&[u8], Option<Pass>), KvError> {
    match request.split_last() {
        Some((0, r)) => Ok((r, None)),
        Some((1, r)) => {
            let (r, pass) = r.split_last_chunk().ok_or(KvError::Corrupt)?;
            Ok((r, Some(Pass::from_bytes(*pass))))
        }
        _ => Err(KvError::Corrupt),
    }
}

async fn handle<S, N>(
    node: &mut N,
    device: Option<PeerIdentity>,
    request: &[u8],
) -> Result<Vec<u8>, KvError>
where
    S: CipherSuite,
    N: NodeApi<S> + Audited<S>,
{
    let (request, pass) = split_pass(request)?;
    let reader = node.admit(device, pass.as_ref())?;
    let mut r = Reader::new(request);
    // A pass is for reading (D-229).
    let reads = matches!(request.first(), Some(&(HELLO | PAGE | TIME | FRAME)));
    if matches!(reader, audit::Reader::Pass(_)) && !reads {
        return Err(KvError::Unauthorized);
    }
    let size = node.page_size();
    // Pages come trimmed, and grow to full pages here: no more than a
    // message's worth in all, counted before any grows.
    let mut room = PADDED;
    let mut pages = |r: &mut Reader<'_>| {
        let n = r.len32()?;
        let bytes = n.checked_mul(size.to_usize()?).ok_or(KvError::TooLarge)?;
        room = room.checked_sub(bytes).ok_or(KvError::TooLarge)?;
        Ok::<_, KvError>(n)
    };
    let digest = |r: &mut Reader<'_>| {
        S::Digest::from_slice(r.take(<S::Digest as DigestBytes>::LEN)?).ok_or(KvError::Corrupt)
    };
    let mut out = Writer::new();
    match r.u8()? {
        HELLO => {
            r.finish()?;
            out.u32(u32::try_from(size.to_usize()?).map_err(|_| KvError::Config)?);
        }
        PAGE => {
            let h = digest(&mut r)?;
            r.finish()?;
            let page = Box::pin(node.page(&h)).await?;
            node.served_page(reader, h).await?;
            out.put(trimmed(&page));
        }
        TIME => {
            r.finish()?;
            out.put(&node.time().await?.to_be_bytes());
        }
        CONTROL => {
            let entry = ControlEntry::decode(r.rest())?;
            Box::pin(node.append_control(entry)).await?;
        }
        ORDER => {
            let manifest = SignedLogManifest::decode(r.bytes32()?)?;
            let n = pages(&mut r)?;
            let pages = read_n(&mut r, n, |r| padded(r.bytes32()?, size))?;
            r.finish()?;
            Box::pin(node.order(manifest, pages)).await?;
        }
        ACCEPT => {
            let p = PartitionId::from_bytes(r.array()?);
            let mut rebuilt = || {
                Ok::<_, KvError>(Rebuilt {
                    manifest: RebuildManifest::decode(r.bytes32()?)?,
                    signature: Box::new(RebuildSignature::decode(r.bytes32()?)?),
                    pages: Vec::new(),
                })
            };
            let (mut a, b) = (rebuilt()?, rebuilt()?);
            let n = pages(&mut r)?;
            a.pages = read_n(&mut r, n, |r| {
                let n = PageNo::from_be_bytes(r.array()?);
                let page = padded(r.bytes32()?, size)?;
                let h = page_hash::<S>(&page);
                Ok((n, page, h))
            })?;
            r.finish()?;
            Box::pin(node.accept(p, a, b)).await?;
        }
        PUT_REWRITES => {
            let n = pages(&mut r)?;
            let pages = read_n(&mut r, n, |r| padded(r.bytes32()?, size))?;
            let frames = read_list(&mut r, |r| Ok(r.bytes32()?.to_vec()))?;
            r.finish()?;
            let pages: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
            Box::pin(node.put_rewrites(&pages, &frames)).await?;
        }
        RECERTIFY => {
            Box::pin(node.recertify(r.rest())).await?;
        }
        RECLAIM => {
            Box::pin(node.reclaim(&Reclaim::decode(r.rest())?)).await?;
        }
        FRAME => {
            let mut from = u64::from_be_bytes(r.array()?);
            r.finish()?;
            let mut sent = 0usize;
            while sent < FRAMES
                && let Some(f) = Box::pin(node.frame(from)).await?
            {
                // Reading receipts would otherwise make more of them.
                if f.kind != F_RECEIPTS {
                    node.served_frame(reader, f.id).await?;
                }
                out.put(&f.id.to_be_bytes())
                    .u8(f.kind)
                    .bytes32(&f.payload)?;
                sent = sent.saturating_add(f.payload.len());
                from = f.id.checked_add(1).ok_or(KvError::TooLarge)?;
            }
        }
        _ => return Err(KvError::Corrupt),
    }
    Ok(out.finish())
}
