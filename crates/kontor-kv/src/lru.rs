//! A bounded map that drops its least recently used entries, for the
//! engine's caches of verified, decrypted data.

use alloc::collections::BTreeMap;

/// At most `cap` entries; inserting past that drops the least recently
/// used. A capacity of 0 holds nothing.
pub(crate) struct Lru<K, V> {
    cap: usize,
    tick: u64,
    /// Each value, and the tick it was last used.
    map: BTreeMap<K, (V, u64)>,
    /// Keys by the tick they were last used, oldest first.
    order: BTreeMap<u64, K>,
}

impl<K: Ord + Clone, V: Clone> Lru<K, V> {
    /// An empty cache holding at most `cap` entries.
    pub(crate) const fn new(cap: usize) -> Self {
        Self {
            cap,
            tick: 0,
            map: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// The value for `key`, now the most recently used.
    pub(crate) fn get(&mut self, key: &K) -> Option<V> {
        let tick = self.next_tick();
        let (v, used) = self.map.get_mut(key)?;
        self.order.remove(used);
        *used = tick;
        self.order.insert(tick, key.clone());
        Some(v.clone())
    }

    /// Stores `value` for `key`, dropping the least recently used entries
    /// beyond the capacity.
    pub(crate) fn put(&mut self, key: K, value: V) {
        if self.cap == 0 {
            return;
        }
        let tick = self.next_tick();
        if let Some((_, used)) = self.map.insert(key.clone(), (value, tick)) {
            self.order.remove(&used);
        }
        self.order.insert(tick, key);
        while self.map.len() > self.cap {
            let Some((_, old)) = self.order.pop_first() else {
                break;
            };
            self.map.remove(&old);
        }
    }

    /// Changes the capacity, dropping the least recently used entries
    /// beyond it.
    pub(crate) fn resize(&mut self, cap: usize) {
        self.cap = cap;
        while self.map.len() > self.cap {
            let Some((_, old)) = self.order.pop_first() else {
                break;
            };
            self.map.remove(&old);
        }
    }

    /// Drops every entry.
    pub(crate) fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    /// Entries held.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::Lru;

    #[test]
    fn drops_the_least_recently_used() {
        let mut c = Lru::new(2);
        c.put(1, 'a');
        c.put(2, 'b');
        assert_eq!(c.get(&1), Some('a'));
        c.put(3, 'c');
        assert_eq!(c.get(&2), None);
        assert_eq!(c.get(&1), Some('a'));
        assert_eq!(c.get(&3), Some('c'));
        c.put(3, 'd');
        assert_eq!(c.len(), 2);
        assert_eq!(c.get(&3), Some('d'));
        c.clear();
        assert_eq!(c.get(&1), None);
        c.put(1, 'a');
        c.put(2, 'b');
        c.resize(1);
        assert_eq!(c.len(), 1);
        assert_eq!(c.get(&2), Some('b'));
        let mut none = Lru::new(0);
        none.put(1, 'a');
        assert_eq!(none.get(&1), None);
    }
}
