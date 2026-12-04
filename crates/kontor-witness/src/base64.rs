//! Standard Base64 (RFC 4648 §4), padded and canonical.

use alloc::string::String;
use alloc::vec::Vec;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let at = |i: usize| c.get(i).copied().map_or(0, u32::from);
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4usize {
            let six = bits >> [18u32, 12, 6, 0].get(i).copied().unwrap_or(0) & 63;
            let digit = usize::try_from(six).ok().and_then(|s| ALPHABET.get(s));
            let digit = digit.copied().map_or('=', char::from);
            out.push(if i > c.len() { '=' } else { digit });
        }
    }
    out
}

pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for c in text.as_bytes().chunks(4) {
        let mut bits = 0u32;
        for b in c {
            let six = ALPHABET.iter().position(|a| a == b).unwrap_or(0);
            bits = bits << 6 | u32::try_from(six).ok()?;
        }
        let [_, a, b, d] = bits.to_be_bytes();
        let n = match c {
            [_, _, b'=', b'='] => 1,
            [_, _, _, b'='] => 2,
            _ => 3,
        };
        out.extend_from_slice([a, b, d].get(..n)?);
    }
    // Whatever the loop let through does not encode back to the same text.
    (encode(&out) == text).then_some(out)
}
