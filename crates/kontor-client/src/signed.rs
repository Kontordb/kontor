//! Statements signed by their author, as delegates and validators take them
//! (spec doc 05 §7, D-86): the statement in its versioned binary form, who
//! signed it, and a hybrid signature (D-32). A delegate checks the signature
//! before it runs the statement, and the audit log records its hash.

use alloc::vec::Vec;

use kontor_caps::Entropy;
use kontor_crypto::{CipherSuite, Label, SigContext, hash, sig};
use kontor_ir::IrError;
use kontor_ir::version::Versioned;
use kontor_log::KvError;
use kontor_log::codec::{Reader, Writer};
use kontor_types::AuthorId;

use crate::client::Signer;

/// Why a signed statement is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The signature is not the author's.
    Signature,
    /// It is not a statement this build reads.
    Ir(IrError),
}

/// A statement signed by its author.
pub struct SignedIr<S: CipherSuite> {
    ir: Vec<u8>,
    author: AuthorId,
    signature: sig::Signature<S>,
}

impl<S: CipherSuite> SignedIr<S> {
    /// Signs `ir` as `author`.
    pub fn sign(
        ir: &Versioned,
        author: &Signer<S>,
        entropy: &mut impl Entropy,
    ) -> Result<Self, KvError> {
        let ir = ir.encode();
        let message = message(author.id(), &ir);
        let signature = author.key().sign(entropy, SigContext::Ir, &message)?;
        Ok(Self {
            ir,
            author: author.id(),
            signature,
        })
    }

    /// Who signed it.
    pub const fn author(&self) -> AuthorId {
        self.author
    }

    /// Checks that `key`, the author's, signed it, and reads the statement.
    pub fn verify(&self, key: &sig::VerifyingKey<S>) -> Result<Versioned, Refused> {
        let message = message(self.author, &self.ir);
        key.verify(SigContext::Ir, &message, &self.signature)
            .map_err(|_| Refused::Signature)?;
        Versioned::decode(&self.ir).map_err(Refused::Ir)
    }

    /// What the audit log records of it.
    pub fn hash(&self) -> S::Digest {
        hash::<S>(Label::Ir, &[&self.encode()])
    }

    /// The binary form: the statement, the author, the signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        // The statement is at most what one message carries.
        let _ = w.bytes32(&self.ir);
        w.put(&self.author.to_bytes())
            .put(&self.signature.to_bytes());
        w.finish()
    }

    /// Reads the binary form. The signature is not checked yet.
    pub fn decode(bytes: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(bytes);
        let ir = r.bytes32()?.to_vec();
        let author = AuthorId::from_bytes(r.array()?);
        let signature = sig::Signature::from_bytes(&r.array()?)?;
        r.finish()?;
        Ok(Self {
            ir,
            author,
            signature,
        })
    }
}

/// What is signed: the author, then the statement.
fn message(author: AuthorId, ir: &[u8]) -> Vec<u8> {
    [&author.to_bytes()[..], ir].concat()
}
