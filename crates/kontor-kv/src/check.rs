//! Checking a committed transaction from its pages, without keys: what a
//! storage node does before ordering, and a client before opening it.

use alloc::vec::Vec;

use kontor_caps::BlockStore;
use kontor_crypto::CipherSuite;
use kontor_page::entry::{Entry, Limits, Sealed};
use kontor_page::log::VerifiedStatement;
use kontor_page::manifest::VerifiedLogManifest;
use kontor_page::page::{RawPage, read_transaction};
use kontor_types::{PageIndex, PageSize};

use crate::KvError;
use crate::control::Control;
use crate::store::Store;

/// Where pages come from, by hash. The caller verifies what it gets: a
/// storage node is not trusted to return the right bytes.
pub(crate) trait PageSource<S: CipherSuite> {
    /// The bytes of the page with hash `h`.
    async fn page(&mut self, h: &S::Digest) -> Result<Vec<u8>, KvError>;

    /// The size of every page.
    fn page_size(&self) -> PageSize;
}

impl<S: CipherSuite, B: BlockStore> PageSource<S> for Store<S, B> {
    async fn page(&mut self, h: &S::Digest) -> Result<Vec<u8>, KvError> {
        self.get_page(h).await
    }

    fn page_size(&self) -> PageSize {
        Self::page_size(self)
    }
}

/// A transaction's pages, verified, with its verified statement: what a
/// storage node can check without keys.
pub struct Checked<S: CipherSuite> {
    /// The author's statement.
    pub statement: VerifiedStatement<S>,
    /// The entries, still sealed.
    pub entries: Vec<Entry<Sealed<S>>>,
}

/// Reads and checks every page of the transaction `manifest` describes, and
/// its author statement. `author_ok` decides whether the author may write.
pub(crate) async fn check_pages<S: CipherSuite, N: PageSource<S>>(
    node: &mut N,
    manifest: &VerifiedLogManifest<S>,
    control: &Control<S>,
    limits: &Limits,
) -> Result<Checked<S>, KvError> {
    let m = manifest.manifest();
    let mut pages = Vec::with_capacity(m.pages.len());
    for (i, h) in m.pages.iter().enumerate() {
        let bytes = node.page(h).await?;
        let index = PageIndex::from_u32(u32::try_from(i).map_err(|_| KvError::TooLarge)?);
        pages.push(RawPage::new(bytes, node.page_size())?.verify_log(manifest, index)?);
    }
    let tx = read_transaction(manifest, &pages, limits)?;
    let author = tx.envelope.statement().author;
    let key = match control.principal(&author) {
        Some(p) => &p.key,
        None => return Err(KvError::Unauthorized),
    };
    let statement = tx.envelope.verify_with(key, manifest)?;
    Ok(Checked {
        statement,
        entries: tx.entries,
    })
}

/// Checks a transaction from its page bytes, without storage or keys:
/// what a storage node does before ordering.
pub(crate) fn check_tx<S: CipherSuite>(
    manifest: &VerifiedLogManifest<S>,
    pages: Vec<Vec<u8>>,
    page_size: PageSize,
    control: &Control<S>,
    limits: &Limits,
) -> Result<Checked<S>, KvError> {
    let mut verified = Vec::with_capacity(pages.len());
    for (i, bytes) in pages.into_iter().enumerate() {
        let index = PageIndex::from_u32(u32::try_from(i).map_err(|_| KvError::TooLarge)?);
        verified.push(RawPage::new(bytes, page_size)?.verify_log(manifest, index)?);
    }
    let tx = read_transaction(manifest, &verified, limits)?;
    let author = tx.envelope.statement().author;
    let key = &control.principal(&author).ok_or(KvError::Unauthorized)?.key;
    let statement = tx.envelope.verify_with(key, manifest)?;
    Ok(Checked {
        statement,
        entries: tx.entries,
    })
}
