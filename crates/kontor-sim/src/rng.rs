//! The simulator's seeded pseudo-random generator.

/// A probability in parts per million.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct PerMillion(u32);

impl PerMillion {
    /// Never happens.
    pub const NEVER: Self = Self(0);
    /// Always happens.
    pub const ALWAYS: Self = Self(1_000_000);

    /// `parts` in a million, if at most a million.
    pub const fn new(parts: u32) -> Option<Self> {
        if parts <= 1_000_000 {
            Some(Self(parts))
        } else {
            None
        }
    }

    /// Parts per million.
    pub const fn parts(self) -> u32 {
        self.0
    }
}

/// xoshiro256** seeded through SplitMix64. Fast and reproducible; **not**
/// cryptographically secure, which is fine for choosing schedules and
/// faults but means simulated keys are not secret.
#[derive(Debug)]
pub struct SimRng {
    s0: u64,
    s1: u64,
    s2: u64,
    s3: u64,
}

impl SimRng {
    /// A generator determined entirely by `seed`.
    pub fn from_seed(seed: u64) -> Self {
        let mut sm = seed;
        let s0 = splitmix64(&mut sm);
        let s1 = splitmix64(&mut sm);
        let s2 = splitmix64(&mut sm);
        let s3 = splitmix64(&mut sm);
        Self { s0, s1, s2, s3 }
    }

    /// An independent generator seeded from this one, so components draw
    /// from separate streams and adding draws to one does not shift another.
    pub fn fork(&mut self) -> Self {
        Self::from_seed(self.next_u64())
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s1.wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s1.wrapping_shl(17);
        self.s2 ^= self.s0;
        self.s3 ^= self.s1;
        self.s1 ^= self.s2;
        self.s0 ^= self.s3;
        self.s2 ^= t;
        self.s3 = self.s3.rotate_left(45);
        result
    }

    /// A uniform value in `0..n`, or 0 if `n` is 0.
    pub fn below(&mut self, n: u64) -> u64 {
        let Some(rem) = u64::MAX.checked_rem(n) else {
            return 0;
        };
        // Reject the top partial block so every residue is equally likely.
        let zone = u64::MAX.saturating_sub(rem);
        loop {
            let x = self.next_u64();
            if x < zone {
                return x.checked_rem(n).unwrap_or(0);
            }
        }
    }

    /// A uniform index in `0..len`, or 0 if `len` is 0.
    pub fn index(&mut self, len: usize) -> usize {
        let n = u64::try_from(len).unwrap_or(u64::MAX);
        usize::try_from(self.below(n)).unwrap_or(0)
    }

    /// True with probability `p`.
    pub fn chance(&mut self, p: PerMillion) -> bool {
        self.below(1_000_000) < u64::from(p.0)
    }

    /// Fills `buf` with random bytes.
    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            if let Some(src) = bytes.get(..chunk.len()) {
                chunk.copy_from_slice(src);
            }
        }
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ z.wrapping_shr(30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ z.wrapping_shr(27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ z.wrapping_shr(31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_stream() {
        let mut a = SimRng::from_seed(42);
        let mut b = SimRng::from_seed(42);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        assert_ne!(
            SimRng::from_seed(1).next_u64(),
            SimRng::from_seed(2).next_u64()
        );
    }

    #[test]
    fn below_stays_in_range_and_covers_it() {
        let mut rng = SimRng::from_seed(7);
        let mut seen = [false; 5];
        for _ in 0..1000 {
            let v = rng.below(5);
            assert!(v < 5);
            *seen.get_mut(usize::try_from(v).unwrap()).unwrap() = true;
        }
        assert!(seen.iter().all(|s| *s));
        assert_eq!(rng.below(0), 0);
    }

    #[test]
    fn chance_extremes() {
        let mut rng = SimRng::from_seed(3);
        assert!((0..100).all(|_| rng.chance(PerMillion::ALWAYS)));
        assert!((0..100).all(|_| !rng.chance(PerMillion::NEVER)));
        assert_eq!(PerMillion::new(1_000_001), None);
    }

    #[test]
    fn fill_handles_partial_chunks() {
        let mut rng = SimRng::from_seed(9);
        let mut buf = [0u8; 13];
        rng.fill(&mut buf);
        assert!(buf.iter().any(|b| *b != 0));
    }
}
