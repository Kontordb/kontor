//! Splitting a recovery key among holders (D-10, D-228): Shamir's scheme
//! over GF(256), and the keys each holder has. Nested splits express any
//! policy of "k of these".

use alloc::string::String;
use alloc::vec::Vec;

use kontor_caps::Entropy;
use subtle::{ConditionallySelectable as _, ConstantTimeEq as _};
use zeroize::{Zeroize, Zeroizing};

use crate::kem::{self, DecapsKey, EncapsKey};
use crate::suite::IN;
use crate::{CipherSuite, CryptoError, Label, Secret32, WrapKey, sig};

/// Multiplication in GF(256) with the AES polynomial, in constant time.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    for _ in 0..8 {
        out ^= a & 0u8.wrapping_sub(b & 1);
        let high = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & high);
        b >>= 1;
    }
    out
}

/// The inverse: `a^254`.
fn inverse(a: u8) -> u8 {
    let mut out = 1;
    for _ in 0..7 {
        out = mul(mul(out, out), a);
    }
    mul(out, out)
}

impl<S: CipherSuite> WrapKey<S> {
    /// Splits this key into `n` shares. Any `k` of them give it back, and
    /// fewer say nothing about it. Share `i` counts from 0.
    pub fn split<E: Entropy>(
        &self,
        k: u8,
        n: u8,
        entropy: &mut E,
    ) -> Result<Vec<Self>, CryptoError> {
        if k == 0 || k > n || n == u8::MAX {
            return Err(CryptoError::Malformed);
        }
        let mut coefficients = Vec::new();
        for _ in 1..k {
            coefficients.push(Secret32::generate(entropy)?);
        }
        let mut shares = Vec::new();
        for x in 1..=n {
            let mut y = Zeroizing::new([0u8; 32]);
            let all = coefficients.iter().rev().chain([self.secret()]);
            for c in all {
                for (y, c) in y.iter_mut().zip(c.expose()) {
                    *y = mul(*y, x) ^ c;
                }
            }
            shares.push(Self::from_secret(Secret32::from_bytes(*y)));
        }
        Ok(shares)
    }

    /// The key that `k` or more shares, with their numbers, come from. Too
    /// few or wrong ones give another key.
    pub fn combine(shares: &[(u8, &Self)]) -> Result<Self, CryptoError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        for (i, (n, share)) in shares.iter().enumerate() {
            let x = n.checked_add(1).ok_or(CryptoError::Malformed)?;
            let mut weight = 1;
            for (j, (m, _)) in shares.iter().enumerate() {
                if i == j {
                    continue;
                }
                let other = m.checked_add(1).ok_or(CryptoError::Malformed)?;
                if other == x {
                    return Err(CryptoError::Malformed);
                }
                weight = mul(weight, mul(other, inverse(other ^ x)));
            }
            for (s, y) in secret.iter_mut().zip(share.secret().expose()) {
                *s ^= mul(*y, weight);
            }
        }
        Ok(Self::from_secret(Secret32::from_bytes(*secret)))
    }

    /// A key pair that only holders of this key have: others can add to what
    /// it protects, but not read it.
    pub fn inbox(&self) -> (DecapsKey, EncapsKey) {
        let mut seed = Zeroizing::new([0u8; 64]);
        let keys = [self.secret().expose()];
        S::kdf(IN, &keys, Label::RecoveryInbox, &[], seed.as_mut_slice());
        kem::generate_from_seed(*seed)
    }
}

/// What a device, trustee, escrow party or printed code holds to take part in
/// recovery. All of it comes from one secret, which can be written down.
pub struct HolderKey<S> {
    /// Opens the holder's share.
    pub open: DecapsKey,
    /// Seals a share to the holder.
    pub seal: EncapsKey,
    /// Signs what the holder approves.
    pub sign: sig::SigningKey<S>,
}

/// Crockford's Base32, without letters that are easily misread.
const DIGITS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

impl<S: CipherSuite> HolderKey<S> {
    fn new(secret: &Secret32) -> Self {
        let mut seeds = Zeroizing::new([0u8; 128]);
        let keys = [secret.expose()];
        S::kdf(IN, &keys, Label::Holder, &[], seeds.as_mut_slice());
        let part = |range: core::ops::Range<usize>| seeds.get(range).unwrap_or_default();
        let mut kem_seed = Zeroizing::new([0u8; 64]);
        let mut ed = Zeroizing::new([0u8; 32]);
        let mut ml = Zeroizing::new([0u8; 32]);
        kem_seed.copy_from_slice(part(0..64));
        ed.copy_from_slice(part(64..96));
        ml.copy_from_slice(part(96..128));
        let (open, seal) = kem::generate_from_seed(*kem_seed);
        Self {
            open,
            seal,
            sign: sig::generate_from_seeds(&ed, *ml),
        }
    }

    /// A new holder's keys, and the code to keep them by.
    pub fn generate<E: Entropy>(entropy: &mut E) -> Result<(Self, Zeroizing<String>), CryptoError> {
        let secret = Secret32::generate(entropy)?;
        let mut bytes = Zeroizing::new(secret.expose().to_vec());
        bytes.extend(check::<S>(&secret));
        Ok((Self::new(&secret), write_code(&bytes)))
    }

    /// The keys a code stands for. Spaces, dashes and case do not matter, and
    /// a mistyped code is refused.
    pub fn from_code(code: &str) -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new(read_code(code).ok_or(CryptoError::Malformed)?);
        let (secret, sum) = bytes
            .split_first_chunk_mut::<32>()
            .ok_or(CryptoError::Malformed)?;
        let s = Secret32::from_bytes(*secret);
        secret.zeroize();
        if bool::from(sum.ct_eq(&check::<S>(&s))) {
            Ok(Self::new(&s))
        } else {
            Err(CryptoError::Malformed)
        }
    }
}

/// Three bytes, so that the code has 56 digits, and one typing error in
/// sixteen million goes unnoticed.
fn check<S: CipherSuite>(secret: &Secret32) -> [u8; 3] {
    let h = S::prf(IN, secret.expose(), Label::HolderCheck, &[]);
    [h[0], h[1], h[2]]
}

/// The digit for `v`. Looks at all of them: which one is secret.
fn digit(v: u8) -> u8 {
    let mut out = 0;
    for (i, d) in (0..).zip(DIGITS) {
        out.conditional_assign(d, v.ct_eq(&i));
    }
    out
}

/// What a typed digit stands for, likewise.
fn value(c: u8) -> Option<u8> {
    let mut c = c.to_ascii_uppercase();
    for (typed, meant) in [(b'O', b'0'), (b'I', b'1'), (b'L', b'1')] {
        c.conditional_assign(&meant, c.ct_eq(&typed));
    }
    let mut out = u8::MAX;
    for (i, d) in (0..).zip(DIGITS) {
        out.conditional_assign(&i, c.ct_eq(d));
    }
    (out != u8::MAX).then_some(out)
}

fn write_code(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(70));
    let mut n = 0u32;
    for group in bytes.chunks(5) {
        let mut v = 0u64;
        for b in group {
            v = v << 8 | u64::from(*b);
        }
        for i in (0..8u32).rev() {
            if n > 0 && n.is_multiple_of(4) {
                out.push('-');
            }
            n = n.saturating_add(1);
            let d = u8::try_from(v >> i.saturating_mul(5) & 31).unwrap_or(0);
            out.push(char::from(digit(d)));
        }
    }
    out
}

fn read_code(code: &str) -> Option<Vec<u8>> {
    let mut digits = Zeroizing::new(Vec::with_capacity(56));
    for c in code.chars().filter(|c| !matches!(c, '-' | ' ' | '\n')) {
        digits.push(value(u8::try_from(c).ok()?)?);
    }
    if digits.len() != 56 {
        return None;
    }
    let mut out = Vec::with_capacity(35);
    for group in digits.chunks(8) {
        let v = group.iter().fold(0u64, |v, d| v << 5 | u64::from(*d));
        out.extend_from_slice(v.to_be_bytes().get(3..)?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::V1Chacha;
    use kontor_sim::{SimEntropy, SimRng};

    type Key = WrapKey<V1Chacha>;

    #[test]
    fn field_matches_aes() {
        // FIPS 197 §4.2.
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert_eq!(mul(0x57, 0x13), 0xfe);
        for a in 1..=255 {
            assert_eq!(mul(a, inverse(a)), 1);
        }
    }

    #[test]
    fn exactly_the_threshold_suffices() {
        let mut e = SimEntropy::new(SimRng::from_seed(1));
        for n in 1..=6u8 {
            for k in 1..=n {
                let key = Key::generate(&mut e).unwrap();
                let shares = key.split(k, n, &mut e).unwrap();
                for chosen in 1u32..1 << n {
                    let some: Vec<_> = (0..n)
                        .filter(|i| chosen >> i & 1 == 1)
                        .map(|i| (i, shares.get(usize::from(i)).unwrap()))
                        .collect();
                    let got = Key::combine(&some).unwrap();
                    let enough = chosen.count_ones() >= u32::from(k);
                    assert_eq!(got.ct_eq(&key), enough, "{k} of {n}, {chosen:b}");
                }
            }
        }
        let key = Key::generate(&mut e).unwrap();
        assert!(key.split(0, 3, &mut e).is_err());
        assert!(key.split(4, 3, &mut e).is_err());
        assert!(Key::combine(&[(1, &key), (1, &key)]).is_err());
    }

    #[test]
    fn codes_can_be_typed_back() {
        let mut e = SimEntropy::new(SimRng::from_seed(2));
        let (key, code) = HolderKey::<V1Chacha>::generate(&mut e).unwrap();
        assert_eq!(code.len(), 69);
        let public = key.sign.verifying_key().to_bytes();
        let sloppy = code.to_lowercase().replace('-', " ").replace('0', "o");
        for typed in [code.as_str(), &sloppy] {
            let again = HolderKey::<V1Chacha>::from_code(typed).unwrap();
            assert_eq!(again.sign.verifying_key().to_bytes(), public);
            assert_eq!(again.seal.to_bytes(), key.seal.to_bytes());
        }
        let first = if code.starts_with('7') { "8" } else { "7" };
        for bad in [
            [first, &code[1..]].concat(),
            code[1..].into(),
            String::new(),
        ] {
            assert!(HolderKey::<V1Chacha>::from_code(&bad).is_err());
        }
    }
}
