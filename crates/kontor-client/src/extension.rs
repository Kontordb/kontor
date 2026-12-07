//! Extensions (spec doc 05 §4, D-34, D-35, D-39): WebAssembly modules that
//! compute functions in queries and indexes, and run as triggers after rows
//! change.
//!
//! An extension is stored with the domain's tables, with its author's
//! verifying key and signature and what it may do. It runs only once as
//! many admins as re-certification needs have approved its hash in the
//! control log: until then, its functions and triggers fail, and so do
//! writes to a table with one of its triggers. Approvals name the module,
//! its author, its name and its capabilities together, so a module that
//! changes, or asks for more, needs approving again.
//!
//! Functions in queries compute only: they get their arguments and give a
//! value. A trigger may also run statements, as the principal whose write
//! fired it, in its table's keyspace and those it may read, and write in
//! those it may write in; and reach hosts it may reach, through the
//! application's [`Fetch`]. What it writes joins the transaction of the
//! write that fired it, signed by that principal.

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::sig::{SIGNATURE_LEN, Signature, VERIFYING_KEY_LEN, VerifyingKey};
use kontor_crypto::{CipherSuite, Label, SigContext, hash};
use kontor_ext::{Limits, Module};
use kontor_ir::{Capabilities, Extension, Ir as _, Table, Value};
use kontor_log::KvError;
use kontor_log::control::Body;
use kontor_log::log::NodeApi;
use kontor_query::Udf;

use crate::{Client, Signer};

pub use kontor_ext::{ExtError, Limits as ExtensionLimits};

/// How a trigger reaches a host it may reach (D-39). The application
/// provides it; without one, triggers reach nothing.
pub trait Fetch {
    /// Sends `body` to `url`, and gives the answer's body or why there is
    /// none. `url` is an `https` URL of a host the extension was granted,
    /// in a form every parser reads alike. Follow no redirects: the host
    /// they lead to was not granted.
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        body: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + 'a>>;
}

/// What admins approve of an extension: its name, module, author and
/// capabilities. The author signs it too.
pub fn extension_hash<S: CipherSuite>(e: &Extension) -> S::Digest {
    let name = e.name.node().encode();
    let may = e.may.node().encode();
    hash::<S>(Label::Extension, &[&name, &e.module, &e.author, &may])
}

/// Signs an extension as its author.
///
/// # Errors
///
/// If no randomness can be had.
pub fn sign_extension<S: CipherSuite>(
    author: &Signer<S>,
    name: Table,
    module: Vec<u8>,
    may: Capabilities,
    entropy: &mut impl Entropy,
) -> Result<Extension, KvError> {
    let mut e = Extension {
        name,
        module,
        author: author.verifying_key().to_bytes().to_vec(),
        signature: Vec::new(),
        may,
    };
    let h = extension_hash::<S>(&e);
    let signature = author
        .key()
        .sign(entropy, SigContext::Extension, h.as_ref())?;
    e.signature = signature.to_bytes().to_vec();
    Ok(e)
}

/// Checks the author's signature, and gives the hash admins approve.
///
/// # Errors
///
/// [`KvError::Unauthorized`] if the author did not sign it.
pub fn check_extension<S: CipherSuite>(e: &Extension) -> Result<S::Digest, KvError> {
    let key: &[u8; VERIFYING_KEY_LEN] = e
        .author
        .as_slice()
        .try_into()
        .map_err(|_| KvError::Corrupt)?;
    let key = VerifyingKey::<S>::from_bytes(key)?;
    let signature: &[u8; SIGNATURE_LEN] = e
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| KvError::Corrupt)?;
    let signature = Signature::<S>::from_bytes(signature)?;
    let h = extension_hash::<S>(e);
    key.verify(SigContext::Extension, h.as_ref(), &signature)
        .map_err(|_| KvError::Unauthorized)?;
    Ok(h)
}

impl<S, N, B, E> Client<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    /// Approves an extension as `admin` (D-35), after checking its author's
    /// signature. The control log is the record of who approved what.
    ///
    /// # Errors
    ///
    /// If the author did not sign it, `admin` is no admin, or approved it
    /// already.
    pub async fn approve_extension(
        &mut self,
        admin: &Signer<S>,
        e: &Extension,
    ) -> Result<(), KvError> {
        let h = check_extension::<S>(e)?;
        self.sign_control(admin, Body::Approve(h)).await
    }

    /// Withdraws every approval of an extension: its functions and
    /// triggers stop running.
    ///
    /// # Errors
    ///
    /// If it was not approved, or `admin` is no admin.
    pub async fn withdraw_extension(
        &mut self,
        admin: &Signer<S>,
        e: &Extension,
    ) -> Result<(), KvError> {
        self.sign_control(admin, Body::Withdraw(extension_hash::<S>(e)))
            .await
    }
}

/// A function that an approved extension computes.
pub(crate) struct ExtFn {
    pub(crate) module: Rc<Module>,
    pub(crate) export: String,
    pub(crate) limits: Limits,
}

impl Udf for ExtFn {
    fn call(&self, args: &[Value]) -> Result<Value, String> {
        self.module
            .call(&self.export, args, self.limits)
            .map_err(|e| e.to_string())
    }
}
