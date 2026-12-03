//! Secret key material (spec doc 08 §5.4).

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use kontor_caps::Entropy;

use crate::CryptoError;

/// 32 bytes of secret key material.
///
/// Not `Clone`, `Copy`, `Debug`, or serializable; zeroized on drop;
/// compared in constant time. The bytes are readable only inside this
/// crate.
pub struct Secret32([u8; 32]);

impl Secret32 {
    /// Fresh random key material.
    pub fn generate<E: Entropy>(entropy: &mut E) -> Result<Self, CryptoError> {
        let mut bytes = [0u8; 32];
        entropy.fill(&mut bytes).map_err(CryptoError::Entropy)?;
        Ok(Self(bytes))
    }

    /// Key material with these bytes, for keys received in wrapped or
    /// test-vector form. The caller should zeroize its copy.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Constant-time equality.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }

    pub(crate) const fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for Secret32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
