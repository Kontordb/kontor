//! The engine: a client and a storage node in one process.

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

use kontor_caps::{BlockStore, Entropy, WallClock};
use kontor_client::keytree::Custody;
use kontor_client::{Client, Opening, Signer};
use kontor_crypto::CipherSuite;
use kontor_log::KvError;
use kontor_log::state::Checkpoint;
use kontor_log::store::Store;
use kontor_node::Node;
use kontor_types::{DomainId, PageSize};

/// The devices an engine stores on. Each list is a set of mirrors: every
/// write goes to all of them.
pub struct Mirrors<B> {
    /// The storage node's: logs and pages, all encrypted.
    pub node: Vec<B>,
    /// The client's own: its wrapped key tree and its checkpoint.
    pub client: Vec<B>,
}

/// What recovery found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Recovery {
    /// Frames discarded as never durable (after a gap or a missing page).
    pub discarded: usize,
    /// Why replay stopped early, if it did.
    pub stopped: Option<KvError>,
}

/// The engine for one domain. Everything a [`Client`] does is done here too,
/// against a storage node in the same process.
pub struct Engine<S: CipherSuite, B, W, E> {
    client: Client<S, Node<S, B, W>, B, E>,
}

impl<S: CipherSuite, B, W, E> Deref for Engine<S, B, W, E> {
    type Target = Client<S, Node<S, B, W>, B, E>;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

impl<S: CipherSuite, B, W, E> DerefMut for Engine<S, B, W, E> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.client
    }
}

impl<S, B, W, E> Engine<S, B, W, E>
where
    S: CipherSuite,
    B: BlockStore,
    W: WallClock,
    E: Entropy,
{
    /// Creates a domain on empty storage: the key tree, and the genesis
    /// control entry signed by the first admin.
    #[expect(
        clippy::too_many_arguments,
        reason = "the capabilities and the domain's founding facts"
    )]
    pub async fn create(
        mirrors: Mirrors<B>,
        page_size: PageSize,
        clocks: Vec<W>,
        entropy: E,
        custody: Custody<S>,
        domain: DomainId,
        admins: &[&Signer<S>],
        threshold: u8,
    ) -> Result<Self, KvError> {
        let node = Node::new(Store::new(mirrors.node, page_size)?, clocks);
        let client = Client::create(
            node,
            mirrors.client,
            entropy,
            custody,
            domain,
            admins,
            threshold,
        )
        .await?;
        Ok(Self { client })
    }

    /// Opens a domain from storage: re-verifies every frame, page,
    /// signature, and chain, and checks the result against the checkpoint
    /// the client stored, and against `checkpoint` if the caller has a newer
    /// one.
    pub async fn open(
        mirrors: Mirrors<B>,
        page_size: PageSize,
        clocks: Vec<W>,
        entropy: E,
        custody: Custody<S>,
        checkpoint: Option<&Checkpoint<S::Digest>>,
    ) -> Result<(Self, Recovery), KvError> {
        let node = Node::new(Store::new(mirrors.node, page_size)?, clocks);
        let mut client = Opening::new(node, mirrors.client, entropy, custody).await?;
        let scan = client.node().scan().await?;
        let total = scan.frames.len();
        let mut applied = 0usize;
        let mut first = scan.end;
        let mut stopped = None;
        for f in scan.frames {
            let last = applied.saturating_add(1) == total;
            let r = match client.node().replay(f.id, f.kind, &f.payload, last).await {
                Ok(Some(appended)) => client.follow(appended),
                Ok(None) => Ok(()),
                Err(err) => Err(err),
            };
            if let Err(err) = r {
                if matches!(err, KvError::Io(_)) {
                    return Err(err);
                }
                first = f.id;
                stopped = Some(err);
                break;
            }
            applied = applied.saturating_add(1);
        }
        let discarded = total.saturating_sub(applied).saturating_add(scan.discarded);
        // The client checks the log before anything is written: a recovery
        // that falls short must not void the frames it could not read, which
        // may be acknowledged commits.
        client.check(checkpoint)?;
        client.node().finish_recovery(first, scan.max_id).await?;
        let client = client.finish().await?;
        Ok((Self { client }, Recovery { discarded, stopped }))
    }

    /// Times the clocks disagreed by more than the bound.
    pub const fn clock_disagreements(&self) -> u64 {
        self.client.node().clock_disagreements()
    }

    /// Pages repaired from a mirror so far.
    pub const fn repairs(&self) -> u64 {
        self.client.node().repairs()
    }
}
