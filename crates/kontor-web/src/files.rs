//! The device's small files: its settings, its anchor checkpoint, and its
//! keys, wrapped (D-91). They are read when the device is loaded and kept
//! in memory; what changes is written back after each command.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

/// Small files by name, and which changed since they were last saved.
#[derive(Clone, Default)]
pub struct Files(Rc<RefCell<Kept>>);

#[derive(Default)]
struct Kept {
    files: BTreeMap<String, Vec<u8>>,
    changed: BTreeSet<String>,
}

impl Files {
    /// The files as they were saved.
    pub fn loaded(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self(Rc::new(RefCell::new(Kept {
            files,
            changed: BTreeSet::new(),
        })))
    }

    /// Whether there is a file whose name starts with `prefix`.
    pub fn any(&self, prefix: &str) -> bool {
        let k = self.0.borrow();
        let mut after = k.files.range::<str, _>((
            core::ops::Bound::Included(prefix),
            core::ops::Bound::Unbounded,
        ));
        after.next().is_some_and(|(n, _)| n.starts_with(prefix))
    }

    /// The file of that name, if there is one.
    pub fn get(&self, name: &str) -> Option<Vec<u8>> {
        self.0.borrow().files.get(name).cloned()
    }

    /// Replaces the file of that name.
    pub fn put(&self, name: &str, bytes: Vec<u8>) {
        let mut k = self.0.borrow_mut();
        k.files.insert(name.into(), bytes);
        k.changed.insert(name.into());
    }

    /// The files that changed since this was last asked, as they are now.
    pub fn changed(&self) -> Vec<(String, Vec<u8>)> {
        let mut k = self.0.borrow_mut();
        let names = core::mem::take(&mut k.changed);
        names
            .into_iter()
            .filter_map(|n| Some((n.clone(), k.files.get(&n)?.clone())))
            .collect()
    }

    /// Whether there are files at all: a device was set up here.
    pub fn is_empty(&self) -> bool {
        self.0.borrow().files.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_are_given_once() {
        let f = Files::loaded(BTreeMap::from([("a".into(), b"1".to_vec())]));
        assert_eq!(f.get("a").unwrap(), b"1");
        assert!(f.changed().is_empty());
        f.put("b", b"2".to_vec());
        f.put("a", b"3".to_vec());
        f.put("a", b"4".to_vec());
        assert_eq!(
            f.changed(),
            [("a".into(), b"4".to_vec()), ("b".into(), b"2".to_vec())]
        );
        assert!(f.changed().is_empty());
        assert!(!f.is_empty());
    }
}
