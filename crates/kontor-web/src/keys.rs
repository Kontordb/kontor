//! The device's keys at rest (D-91, D-92).
//!
//! With a passkey that has the WebAuthn PRF extension, each secret is
//! sealed with ChaCha20-Poly1305 under a key derived from the PRF's output
//! by HKDF-SHA256, with the device's name and its own as associated data,
//! and kept with the
//! other small files. Stolen browser storage is useless without the
//! authenticator. Without one, secrets are held in memory for the session
//! only, and never written: nothing weaker than a passkey protects keys at
//! rest.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use hkdf::Hkdf;
use kontor::Keystore;
use kontor_caps::{IoError, SecretStore};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::files::Files;

/// The first byte of a sealed secret: how it was sealed.
const VERSION: u8 = 1;

/// What the key is derived with: its purpose, and this format's version.
const INFO: &[u8] = b"kontor-web device keys v1";

/// Where sealed secrets are kept among the small files.
const PREFIX: &str = "keys/";

/// The key that seals the device's secrets, from a passkey's PRF output.
fn key(prf: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    // 32 bytes is far below HKDF-SHA256's limit, so expansion cannot fail.
    let _ = Hkdf::<Sha256>::new(Some(b"kontor-web"), prf).expand(INFO, key.as_mut_slice());
    key
}

/// What a sealed secret is bound to: the device it is of, and its name, so
/// that one cannot pass for another device's, or for another secret.
fn aad(device: &str, name: &str) -> Vec<u8> {
    let len = u32::try_from(device.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    [
        &b"kontor-web/"[..],
        &len,
        device.as_bytes(),
        name.as_bytes(),
    ]
    .concat()
}

/// Seals `secrets`, named `name`, of device `device`, under the passkey's
/// PRF output.
///
/// # Errors
///
/// If no randomness is to be had.
pub fn seal(prf: &[u8; 32], device: &str, name: &str, secrets: &[u8]) -> Result<Vec<u8>, IoError> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| IoError::Device)?;
    let cipher = ChaCha20Poly1305::new((&*key(prf)).into());
    let aad = aad(device, name);
    let sealed = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: secrets,
                aad: &aad,
            },
        )
        .map_err(|_| IoError::Device)?;
    Ok([&[VERSION][..], &nonce, &sealed].concat())
}

/// Opens what [`seal`] sealed.
///
/// # Errors
///
/// If it was sealed under another passkey, for another device or under
/// another name, was changed,
/// or is in a format this does not know.
pub fn open(
    prf: &[u8; 32],
    device: &str,
    name: &str,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, IoError> {
    let (&version, rest) = sealed.split_first().ok_or(IoError::Device)?;
    let (nonce, body) = rest.split_first_chunk::<12>().ok_or(IoError::Device)?;
    if version != VERSION {
        return Err(IoError::Device);
    }
    let cipher = ChaCha20Poly1305::new((&*key(prf)).into());
    let aad = aad(device, name);
    let plain = cipher
        .decrypt(
            &(*nonce).into(),
            Payload {
                msg: body,
                aad: &aad,
            },
        )
        .map_err(|_| IoError::Device)?;
    Ok(Zeroizing::new(plain))
}

/// The device's keystore in a browser.
#[derive(Clone)]
pub struct Keys {
    /// The passkey's PRF output, if there is a passkey.
    prf: Option<Rc<Zeroizing<[u8; 32]>>>,
    /// The device's name.
    device: Rc<str>,
    files: Files,
    /// Secrets held for this session only, without a passkey.
    memory: Rc<RefCell<BTreeMap<String, Zeroizing<Vec<u8>>>>>,
}

impl Keys {
    /// Keys of device `device`, sealed under the passkey whose PRF output
    /// is `prf`, kept in `files`; or, without one, in memory for this
    /// session only.
    pub fn new(prf: Option<[u8; 32]>, device: &str, files: Files) -> Self {
        Self {
            prf: prf.map(|p| Rc::new(Zeroizing::new(p))),
            device: device.into(),
            files,
            memory: Rc::default(),
        }
    }

    /// Whether the keys outlive the session: there is a passkey.
    pub const fn kept(&self) -> bool {
        self.prf.is_some()
    }

    /// Whether the device has keys sealed under a passkey: then, without
    /// it, none of its secrets load or are replaced.
    pub fn sealed(&self) -> bool {
        self.files.any(PREFIX)
    }
}

impl Keystore for Keys {
    fn open(&self, name: &str) -> Box<dyn SecretStore> {
        Box::new(Secret {
            keys: self.clone(),
            name: name.into(),
        })
    }
}

struct Secret {
    keys: Keys,
    name: String,
}

impl SecretStore for Secret {
    fn load(&mut self) -> Result<Vec<u8>, IoError> {
        match &self.keys.prf {
            Some(prf) => match self.keys.files.get(&[PREFIX, &self.name].concat()) {
                Some(sealed) => Ok(open(prf, &self.keys.device, &self.name, &sealed)?.to_vec()),
                None => Ok(Vec::new()),
            },
            None if self.keys.sealed() => Err(IoError::Device),
            None => Ok(self
                .keys
                .memory
                .borrow()
                .get(&self.name)
                .map(|s| s.to_vec())
                .unwrap_or_default()),
        }
    }

    fn replace(&mut self, secrets: &[u8]) -> Result<(), IoError> {
        match &self.keys.prf {
            Some(prf) => {
                let sealed = seal(prf, &self.keys.device, &self.name, secrets)?;
                self.keys.files.put(&[PREFIX, &self.name].concat(), sealed);
            }
            None if self.keys.sealed() => return Err(IoError::Device),
            None => {
                let kept = Zeroizing::new(secrets.to_vec());
                self.keys
                    .memory
                    .borrow_mut()
                    .insert(self.name.clone(), kept);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_secrets_open_only_as_sealed() {
        let (prf, other) = ([1; 32], [2; 32]);
        let sealed = seal(&prf, "a", "device", b"secret").unwrap();
        assert_eq!(
            open(&prf, "a", "device", &sealed).unwrap().as_slice(),
            b"secret"
        );
        assert!(open(&other, "a", "device", &sealed).is_err());
        assert!(open(&prf, "a", "roots", &sealed).is_err());
        // Another device's, though under the same passkey on the same site.
        assert!(open(&prf, "b", "device", &sealed).is_err());
        assert!(open(&prf, "ad", "evice", &sealed).is_err());
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(open(&prf, "a", "device", &changed).is_err());
        let mut version = sealed.clone();
        *version.first_mut().unwrap() = 2;
        assert!(open(&prf, "a", "device", &version).is_err());
        assert!(open(&prf, "a", "device", &[]).is_err());
        // A fresh nonce each time.
        assert_ne!(seal(&prf, "a", "device", b"secret").unwrap(), sealed);
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
    }

    #[test]
    fn with_a_passkey_keys_are_kept_sealed() {
        let files = Files::default();
        let keys = Keys::new(Some([3; 32]), "a", files.clone());
        assert!(keys.kept());
        let mut s = keys.open("device");
        assert!(s.load().unwrap().is_empty());
        s.replace(b"secret").unwrap();
        assert_eq!(s.load().unwrap(), b"secret");
        let saved = files.changed();
        let [(name, sealed)] = saved.as_slice() else {
            panic!("{saved:?}");
        };
        assert_eq!(name, "keys/device");
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        // Next visit, with the same passkey.
        let again = Keys::new(Some([3; 32]), "a", files.clone());
        assert_eq!(again.open("device").load().unwrap(), b"secret");
        // Another passkey opens nothing.
        assert!(
            Keys::new(Some([4; 32]), "a", files.clone())
                .open("device")
                .load()
                .is_err()
        );
        // Nor does no passkey: it would look like a device with no keys,
        // whose next `kontor key` would replace them.
        let none = Keys::new(None, "a", files.clone());
        assert!(none.sealed());
        assert!(none.open("device").load().is_err());
        assert!(none.open("device").replace(b"new").is_err());
        assert_eq!(again.open("device").load().unwrap(), b"secret");
    }

    #[test]
    fn without_a_passkey_keys_stay_in_memory() {
        let files = Files::default();
        let keys = Keys::new(None, "a", files.clone());
        assert!(!keys.kept());
        keys.open("device").replace(b"secret").unwrap();
        assert_eq!(keys.open("device").load().unwrap(), b"secret");
        assert!(files.changed().is_empty());
        assert!(files.is_empty());
        // The next session has none.
        assert!(
            Keys::new(None, "a", files)
                .open("device")
                .load()
                .unwrap()
                .is_empty()
        );
    }
}
