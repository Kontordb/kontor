//! What ties a domain to others: its policy, the floor a parent domain sets
//! under it (D-23, D-48), and the keys it shares (D-22).

use alloc::vec::Vec;

use kontor_caps::Entropy;
use kontor_crypto::{CipherSuite, SigContext, sig};
use kontor_types::{DomainId, PartitionId};

use crate::KvError;
use crate::codec::{Reader, Writer};

/// A domain's policy, or the least a parent requires of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Policy {
    /// Lost keys must be recoverable (D-26).
    pub recovery: bool,
    /// An escrow party takes part in recovery. Never the parent (D-128).
    pub escrow: bool,
    /// Every operation is audited (D-15).
    pub audit: bool,
    /// Days that history is kept at least.
    pub retention: u32,
}

impl Policy {
    /// Whether this asks for at least what `floor` does.
    pub const fn meets(&self, floor: &Self) -> bool {
        self.recovery >= floor.recovery
            && self.escrow >= floor.escrow
            && self.audit >= floor.audit
            && self.retention >= floor.retention
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        w.u8(u8::from(self.recovery))
            .u8(u8::from(self.escrow))
            .u8(u8::from(self.audit))
            .u32(self.retention);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, KvError> {
        Ok(Self {
            recovery: flag(r)?,
            escrow: flag(r)?,
            audit: flag(r)?,
            retention: r.u32()?,
        })
    }
}

fn flag(r: &mut Reader<'_>) -> Result<bool, KvError> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(KvError::Corrupt),
    }
}

/// What a parent domain offers a child, signed by the parent. It takes
/// effect when an admin of the child adds it to the child's control log.
pub struct Terms<S: CipherSuite> {
    /// The parent.
    pub parent: DomainId,
    /// The child.
    pub child: DomainId,
    /// How many terms the child accepted before, from any parent, so that
    /// none can be accepted twice.
    pub number: u32,
    /// The child's floor, or `None` to end the relationship.
    pub floor: Option<Policy>,
    /// The key that signs the parent's next terms.
    pub next: sig::VerifyingKey<S>,
    signature: sig::Signature<S>,
}

impl<S: CipherSuite> Terms<S> {
    fn message(
        parent: DomainId,
        child: DomainId,
        number: u32,
        floor: Option<&Policy>,
        next: &sig::VerifyingKey<S>,
    ) -> Vec<u8> {
        let mut w = Writer::new();
        w.put(&parent.to_bytes()).put(&child.to_bytes()).u32(number);
        match floor {
            None => {
                w.u8(0);
            }
            Some(p) => p.write(w.u8(1)),
        }
        w.put(&next.to_bytes());
        w.finish()
    }

    /// Signs terms for `child`. `number` is the child's
    /// [`Control::terms`](crate::control::Control::terms).
    pub fn offer<E: Entropy>(
        parent: DomainId,
        child: DomainId,
        number: u32,
        floor: Option<Policy>,
        signer: &sig::SigningKey<S>,
        next: sig::VerifyingKey<S>,
        entropy: &mut E,
    ) -> Result<Self, KvError> {
        let m = Self::message(parent, child, number, floor.as_ref(), &next);
        Ok(Self {
            parent,
            child,
            number,
            floor,
            next,
            signature: signer.sign(entropy, SigContext::Floor, &m)?,
        })
    }

    /// Whether `key` signed this.
    pub fn verify(&self, key: &sig::VerifyingKey<S>) -> Result<(), KvError> {
        let floor = self.floor.as_ref();
        let m = Self::message(self.parent, self.child, self.number, floor, &self.next);
        Ok(key.verify(SigContext::Floor, &m, &self.signature)?)
    }

    /// Encoding, as sent to the child and as logged.
    pub fn encode(&self) -> Vec<u8> {
        let floor = self.floor.as_ref();
        let mut m = Self::message(self.parent, self.child, self.number, floor, &self.next);
        m.extend_from_slice(&self.signature.to_bytes());
        m
    }

    /// Decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(bytes);
        let t = Self::read(&mut r)?;
        r.finish()?;
        Ok(t)
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, KvError> {
        Ok(Self {
            parent: DomainId::from_bytes(r.array()?),
            child: DomainId::from_bytes(r.array()?),
            number: r.u32()?,
            floor: if flag(r)? {
                Some(Policy::read(r)?)
            } else {
                None
            },
            next: sig::VerifyingKey::from_bytes(&r.array()?)?,
            signature: sig::Signature::from_bytes(&r.array()?)?,
        })
    }
}

/// The domain above this one.
pub struct Parent<S: CipherSuite> {
    /// Which it is.
    pub domain: DomainId,
    /// The least it requires.
    pub floor: Policy,
    /// The key that signs its next terms.
    pub key: sig::VerifyingKey<S>,
}

/// A partition's keys, given to another domain.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Share<D> {
    /// The partition.
    pub partition: PartitionId,
    /// The domain that may read it.
    pub to: DomainId,
    /// The hash of the wrapped keys. The keys themselves are never logged: a
    /// storage node would keep them after they were destroyed (D-118).
    pub keys: D,
}
