//! Injective encoding of labelled inputs.
//!
//! Every hash, PRF, KDF, and signature input is a label from the registry
//! ([`Label`](crate::Label)) followed by parts. Each element is written as
//! its length (`u64`, big-endian) then its bytes, so distinct inputs never
//! encode to the same bytes, even when parts have variable length (spec
//! doc 09 §6).

/// Feeds the encoding of `label` and `parts` to `sink`, piece by piece, so
/// large parts are never copied.
pub(crate) fn encode(label: &[u8], parts: &[&[u8]], sink: &mut dyn FnMut(&[u8])) {
    element(label, sink);
    for part in parts {
        element(part, sink);
    }
}

fn element(bytes: &[u8], sink: &mut dyn FnMut(&[u8])) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    sink(&len.to_be_bytes());
    sink(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn flat(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(label, parts, &mut |b| out.extend_from_slice(b));
        out
    }

    #[test]
    fn boundaries_are_unambiguous() {
        assert_ne!(flat(b"l", &[b"ab", b"c"]), flat(b"l", &[b"a", b"bc"]));
        assert_ne!(flat(b"la", &[b"b"]), flat(b"l", &[b"ab"]));
        assert_ne!(flat(b"l", &[b""]), flat(b"l", &[]));
    }

    #[test]
    fn layout() {
        assert_eq!(
            flat(b"ab", &[b"c"]),
            [
                0, 0, 0, 0, 0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0, 0, 0, 0, 1, b'c'
            ]
        );
    }
}
