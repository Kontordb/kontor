//! The 140-byte plaintext page header (spec doc 14 §9, D-171).

use kontor_crypto::{CipherSuite, SuiteId};
use kontor_types::{
    AuthorId, DomainId, Epoch, KeyspaceId, PageIndex, PageNo, PartitionId, Seq, Version,
};

use crate::FormatError;
use crate::codec::{Reader, Writer};

/// `KNTR`.
pub const MAGIC: [u8; 4] = *b"KNTR";

/// The page format this crate writes and reads.
pub const FORMAT_VERSION: u16 = 1;

/// Length of the encoded header.
pub const HEADER_LEN: usize = 140;

/// Offset of the `siv` field, the header's last 32 bytes.
pub const SIV_OFFSET: usize = 108;

/// Where a page belongs: domain, keyspace, and blinded partition.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct Location {
    /// The domain (D-47).
    pub domain: DomainId,
    /// The keyspace.
    pub keyspace: KeyspaceId,
    /// The blinded partition (D-148).
    pub partition: PartitionId,
}

/// A log page's identity: `(partition, author, seq, page_index)` (doc 14 §9).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct LogPageId {
    /// The transaction's author.
    pub author: AuthorId,
    /// The author's sequence number.
    pub seq: Seq,
    /// The page's index among the transaction's pages.
    pub page_index: PageIndex,
}

/// A tree page's identity: `(partition, page_no, version)` (doc 14 §9).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct TreePageId {
    /// The page number.
    pub page_no: PageNo,
    /// The log position the rebuild that wrote it ends at.
    pub version: Version,
}

/// Which kind of page a header describes, with the fields that kind uses.
///
/// Log pages are told apart by a non-zero author: the all-zero author ID is
/// reserved and never names an author.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PageKind {
    /// An unwrapped log page holding a transaction's envelope and entries.
    Log(LogPageId),
    /// A tree page wrapped under the structure key, with its synthetic IV.
    Tree(TreePageId, [u8; 32]),
}

/// A decoded page header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    /// The suite every key and hash of the page uses (D-93).
    pub suite: SuiteId,
    /// Where the page belongs.
    pub location: Location,
    /// The key epoch: the submission epoch for log pages, the epoch of the
    /// rebuild's end position for tree pages (D-179).
    pub epoch: Epoch,
    /// The page kind and its identity.
    pub kind: PageKind,
}

impl Header {
    /// Encodes the header.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let (author, seq, index, page_no, version, siv) = match self.kind {
            PageKind::Log(id) => (
                id.author,
                id.seq,
                id.page_index,
                PageNo::ZERO,
                Version::ZERO,
                [0; 32],
            ),
            PageKind::Tree(id, siv) => (
                AuthorId::ZERO,
                Seq::ZERO,
                PageIndex::ZERO,
                id.page_no,
                id.version,
                siv,
            ),
        };
        let mut w = Writer::with_capacity(HEADER_LEN);
        w.put(&MAGIC)
            .u16(FORMAT_VERSION)
            .put(&self.suite.to_be_bytes())
            .put(&self.location.domain.to_bytes())
            .put(&self.location.keyspace.to_bytes())
            .put(&self.location.partition.to_bytes())
            .put(&author.to_bytes())
            .put(&seq.to_be_bytes())
            .u32(index.to_u32())
            .put(&page_no.to_be_bytes())
            .put(&version.to_be_bytes())
            .put(&self.epoch.to_be_bytes())
            .put(&siv);
        let mut out = [0u8; HEADER_LEN];
        let bytes = w.finish();
        for (o, b) in out.iter_mut().zip(bytes) {
            *o = b;
        }
        out
    }

    /// The header as tree-page associated data: the encoding with the
    /// `siv` field zeroed (doc 14 §3).
    pub fn associated_data(&self) -> [u8; HEADER_LEN] {
        let mut h = *self;
        if let PageKind::Tree(id, _) = h.kind {
            h.kind = PageKind::Tree(id, [0; 32]);
        }
        h.encode()
    }

    /// Decodes and checks a header for suite `S`.
    pub fn decode<S: CipherSuite>(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        if r.array::<4>()? != MAGIC {
            return Err(FormatError::BadMagic);
        }
        if r.u16()? != FORMAT_VERSION {
            return Err(FormatError::BadVersion);
        }
        let suite = SuiteId::parse(r.u16()?).map_err(|_| FormatError::WrongSuite)?;
        if suite != S::ID {
            return Err(FormatError::WrongSuite);
        }
        let location = Location {
            domain: DomainId::from_bytes(r.array()?),
            keyspace: KeyspaceId::from_bytes(r.array()?),
            partition: PartitionId::from_bytes(r.array()?),
        };
        let author = AuthorId::from_bytes(r.array()?);
        let seq = Seq::from_be_bytes(r.array()?);
        let page_index = PageIndex::from_u32(r.u32()?);
        let page_no = PageNo::from_be_bytes(r.array()?);
        let version = Version::from_be_bytes(r.array()?);
        let epoch = Epoch::from_be_bytes(r.array()?);
        let siv: [u8; 32] = r.array()?;
        r.finish()?;
        let kind = if author == AuthorId::ZERO {
            if seq != Seq::ZERO || page_index != PageIndex::ZERO {
                return Err(FormatError::NonCanonical);
            }
            PageKind::Tree(TreePageId { page_no, version }, siv)
        } else {
            if page_no != PageNo::ZERO || version != Version::ZERO || siv != [0; 32] {
                return Err(FormatError::NonCanonical);
            }
            PageKind::Log(LogPageId {
                author,
                seq,
                page_index,
            })
        };
        Ok(Self {
            suite,
            location,
            epoch,
            kind,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kontor_crypto::{V1Aes, V1Chacha};

    fn loc() -> Location {
        Location {
            domain: DomainId::from_bytes([1; 16]),
            keyspace: KeyspaceId::from_bytes([2; 16]),
            partition: PartitionId::from_bytes([3; 16]),
        }
    }

    #[test]
    fn round_trips_and_checks() {
        let log = Header {
            suite: SuiteId::V1_CHACHA,
            location: loc(),
            epoch: Epoch::from_u64(5),
            kind: PageKind::Log(LogPageId {
                author: AuthorId::from_bytes([9; 16]),
                seq: Seq::from_u64(7),
                page_index: PageIndex::from_u32(1),
            }),
        };
        let bytes = log.encode();
        assert_eq!(bytes.len(), 140);
        assert_eq!(Header::decode::<V1Chacha>(&bytes), Ok(log));
        assert_eq!(
            Header::decode::<V1Aes>(&bytes),
            Err(FormatError::WrongSuite)
        );

        let tree = Header {
            kind: PageKind::Tree(
                TreePageId {
                    page_no: PageNo::from_u64(3),
                    version: Version::from_u64(40),
                },
                [8; 32],
            ),
            ..log
        };
        let bytes = tree.encode();
        assert_eq!(Header::decode::<V1Chacha>(&bytes), Ok(tree));
        let ad = tree.associated_data();
        assert_eq!(ad.get(SIV_OFFSET..), Some(&[0u8; 32][..]));

        // A log header carrying tree fields is rejected.
        let mut bad = log.encode();
        if let Some(b) = bad.get_mut(SIV_OFFSET) {
            *b = 1;
        }
        assert_eq!(
            Header::decode::<V1Chacha>(&bad),
            Err(FormatError::NonCanonical)
        );
        let mut bad = log.encode();
        if let Some(b) = bad.get_mut(0) {
            *b = b'X';
        }
        assert_eq!(Header::decode::<V1Chacha>(&bad), Err(FormatError::BadMagic));
    }
}
