//! Statements signed by their author for a delegate (spec doc 05 §7, D-86):
//! the statement in its versioned binary form, the values of its
//! parameters, the domain and the delegate it is for, when it was signed, a
//! random nonce, who signed it, and a hybrid signature (D-32) over all of
//! them. A delegate checks the signature, that the request is for it and
//! fresh, and that it has not run it before; its audit trail records the
//! hash, which differs for every request.

use alloc::vec::Vec;

use kontor_caps::Entropy;
use kontor_crypto::{CipherSuite, CryptoError, Label, SigContext, hash, sig};
use kontor_ir::version::Versioned;
use kontor_ir::{Ir, IrError, Node, Value};
use kontor_log::KvError;
use kontor_log::codec::{Reader, Writer};
use kontor_types::{AuthorId, DomainId};

use crate::client::Signer;

/// Why a signed statement is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The signature is not the author's.
    Signature,
    /// It is not a statement, or values, this build reads.
    Ir(IrError),
}

/// Whom a statement is for, and when it was signed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct For {
    /// The domain whose data it reads or writes.
    pub domain: DomainId,
    /// The delegate that may run it: no other may.
    pub delegate: AuthorId,
    /// When it was signed, in milliseconds since the Unix epoch by the
    /// author's clock. A delegate runs it only for a few minutes after.
    pub at: u64,
}

/// A statement signed by its author, with its parameters, for a delegate.
pub struct SignedIr<S: CipherSuite> {
    ir: Vec<u8>,
    author: AuthorId,
    params: Vec<u8>,
    to: For,
    nonce: [u8; 16],
    signature: sig::Signature<S>,
}

impl<S: CipherSuite> SignedIr<S> {
    /// Signs `ir`, run with `params`, as `author`, for `to`.
    pub fn sign(
        ir: &Versioned,
        params: &[Value],
        to: For,
        author: &Signer<S>,
        entropy: &mut impl Entropy,
    ) -> Result<Self, KvError> {
        let ir = ir.encode();
        let params = Node::List(params.iter().map(Ir::node).collect()).encode();
        let mut nonce = [0; 16];
        entropy.fill(&mut nonce).map_err(CryptoError::Entropy)?;
        let message = message(author.id(), &ir, &params, &to, &nonce);
        let signature = author.key().sign(entropy, SigContext::Ir, &message)?;
        Ok(Self {
            ir,
            author: author.id(),
            params,
            to,
            nonce,
            signature,
        })
    }

    /// Who signed it.
    pub const fn author(&self) -> AuthorId {
        self.author
    }

    /// Whom it is for, and when it was signed. Not checked until
    /// [`verify`](Self::verify).
    pub const fn to(&self) -> For {
        self.to
    }

    /// The nonce that tells this request from every other.
    pub const fn nonce(&self) -> [u8; 16] {
        self.nonce
    }

    /// Checks that `key`, the author's, signed it, and reads the statement
    /// and the values of its parameters.
    pub fn verify(&self, key: &sig::VerifyingKey<S>) -> Result<(Versioned, Vec<Value>), Refused> {
        let message = message(self.author, &self.ir, &self.params, &self.to, &self.nonce);
        key.verify(SigContext::Ir, &message, &self.signature)
            .map_err(|_| Refused::Signature)?;
        let statement = Versioned::decode(&self.ir).map_err(Refused::Ir)?;
        let params = match Node::decode(&self.params) {
            Ok(Node::List(vs)) => vs.iter().map(Value::read).collect::<Result<Vec<_>, _>>(),
            _ => Err(IrError::Shape),
        };
        Ok((statement, params.map_err(Refused::Ir)?))
    }

    /// What the audit log records of it.
    pub fn hash(&self) -> S::Digest {
        hash::<S>(Label::Ir, &[&self.encode()])
    }

    /// The binary form: the statement, the author, the values, whom it is
    /// for, the nonce and the signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        // The statement and its values are at most what one message carries.
        let _ = w.bytes32(&self.ir);
        w.put(&self.author.to_bytes());
        let _ = w.bytes32(&self.params);
        w.put(&self.to.domain.to_bytes())
            .put(&self.to.delegate.to_bytes())
            .put(&self.to.at.to_be_bytes())
            .put(&self.nonce)
            .put(&self.signature.to_bytes());
        w.finish()
    }

    /// Reads the binary form. The signature is not checked yet.
    pub fn decode(bytes: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(bytes);
        let ir = r.bytes32()?.to_vec();
        let author = AuthorId::from_bytes(r.array()?);
        let params = r.bytes32()?.to_vec();
        let to = For {
            domain: DomainId::from_bytes(r.array()?),
            delegate: AuthorId::from_bytes(r.array()?),
            at: u64::from_be_bytes(r.array()?),
        };
        let nonce = r.array()?;
        let signature = sig::Signature::from_bytes(&r.array()?)?;
        r.finish()?;
        Ok(Self {
            ir,
            author,
            params,
            to,
            nonce,
            signature,
        })
    }
}

/// What is signed: everything but the signature, each part of variable
/// length prefixed with its length.
fn message(author: AuthorId, ir: &[u8], params: &[u8], to: &For, nonce: &[u8; 16]) -> Vec<u8> {
    let mut w = Writer::new();
    w.put(&author.to_bytes());
    let _ = w.bytes32(ir);
    let _ = w.bytes32(params);
    w.put(&to.domain.to_bytes())
        .put(&to.delegate.to_bytes())
        .put(&to.at.to_be_bytes())
        .put(nonce);
    w.finish()
}
