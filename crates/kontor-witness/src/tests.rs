use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::future::Future;

use kontor_caps::IoError;
use kontor_exec::{Executor, Fifo};

use crate::note::{Checkpoint, NoteKey, Verifier};
use crate::tree::{Hash, Tree, empty, extends, leaf};
use crate::{Heads, Response, Witness, base64, request};

fn hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// The roots of the trees that Certificate Transparency implementations test
/// against.
#[test]
fn roots_match_certificate_transparency() {
    let leaves: [&[u8]; 8] = [
        b"",
        &[0x00],
        &[0x10],
        &[0x20, 0x21],
        &[0x30, 0x31],
        &[0x40, 0x41, 0x42, 0x43],
        &[0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57],
        &[
            0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x6e, 0x6f,
        ],
    ];
    let mut t = Tree::new();
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert_eq!(hex(&t.root()), empty);
    t.push(leaf(&[leaves[0]]));
    let one = "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d";
    assert_eq!(hex(&t.root()), one);
    for l in &leaves[1..] {
        t.push(leaf(&[l]));
    }
    let all = "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328";
    assert_eq!(hex(&t.root()), all);
}

fn tree(n: u8, salt: u8) -> Tree {
    let mut t = Tree::new();
    for i in 0..n {
        t.push(leaf(&[&[i], &[salt]]));
    }
    t
}

#[test]
fn proofs_show_growth_and_nothing_else() {
    for n in 0..=40u8 {
        let new = tree(n, 0);
        for m in 0..=n {
            let old = tree(m, 0);
            let proof = new.proof(m.into()).unwrap();
            let shows =
                |root: &Hash, proof: &[Hash]| extends(m.into(), &old.root(), n.into(), root, proof);
            assert!(shows(&new.root(), &proof), "{m} to {n}");
            if m > 0 {
                assert!(!shows(&tree(n, 1).root(), &proof), "{m} to {n}");
                let other = tree(m, 1).root();
                assert!(!extends(m.into(), &other, n.into(), &new.root(), &proof));
                let mut long = proof.clone();
                long.push([0; 32]);
                assert!(!shows(&new.root(), &long));
            }
            if let Some((_, short)) = proof.split_last() {
                assert!(!shows(&new.root(), short));
            }
        }
        assert_eq!(new.proof(u64::from(n) + 1), None);
    }
}

/// The example in the signed-note specification.
#[test]
fn verifies_the_specified_note() {
    let vkey = base64::decode("AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k").unwrap();
    let key = vkey.strip_prefix(&[1]).unwrap().try_into().unwrap();
    let key = Verifier::log("example.com/foo", &key).unwrap();
    let line = "\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";
    assert!(key.signed("This is an example message.\n", line));
    assert!(!key.signed("This is another message.\n", line));
}

#[test]
fn base64_is_canonical() {
    for n in 0..20u8 {
        let b: Vec<u8> = (0..n).map(|i| i.wrapping_mul(73)).collect();
        assert_eq!(base64::decode(&base64::encode(&b)), Some(b));
    }
    for bad in [
        "A", "AA", "AAA", "AB==", "AA=A", "A===", "====", "AA==AA==", "A A=", "é===",
    ] {
        assert_eq!(base64::decode(bad), None, "{bad}");
    }
}

#[derive(Default)]
struct Memory {
    head: Option<(u64, Hash)>,
    full: Cell<bool>,
}

impl Heads for Memory {
    async fn get(&self, _: &str) -> Result<Option<(u64, Hash)>, IoError> {
        Ok(self.head)
    }

    async fn put(&mut self, _: &str, size: u64, root: Hash) -> Result<(), IoError> {
        if self.full.get() {
            return Err(IoError::Full);
        }
        self.head = Some((size, root));
        Ok(())
    }
}

fn run<T: 'static>(f: impl Future<Output = T> + 'static) -> T {
    Executor::new(Fifo).run(f).unwrap().unwrap()
}

#[test]
fn a_witness_signs_one_history() {
    let log = || NoteKey::log("kontor.test/a", &[1; 32]).unwrap();
    let key = NoteKey::witness("witness.test", &[2; 32]).unwrap();
    let public = key.verifier().clone();
    let logs = vec![log().verifier().clone()];
    let ask = move |key: &NoteKey, old: u64, t: &Tree, proof: &Tree| {
        let c = Checkpoint {
            origin: key.verifier().name().into(),
            size: t.size(),
            root: t.root(),
        };
        let text = c.text();
        let signed = format!("{text}\n{}", key.sign(&text));
        (request(old, &proof.proof(old).unwrap(), &signed), text)
    };
    run(async move {
        let mut w = Witness::new(key, logs, Memory::default());
        let k = log();
        let status = |r: Response| (r.status, r.body);

        // Growing, and signing the same head again.
        for (old, new) in [(0, 0), (0, 5), (5, 5), (5, 12)] {
            let t = tree(new, 0);
            let (r, text) = ask(&k, old, &t, &t);
            let a = w.add_checkpoint(&r, 77).await;
            assert_eq!(a.status, 200, "{old} to {new}");
            assert_eq!(public.cosigned(&text, &a.body), Some(77));
            assert_eq!(public.cosigned("other\n", &a.body), None);
        }
        // An older head, or one based on it.
        let (r, _) = ask(&k, 5, &tree(5, 0), &tree(5, 0));
        assert_eq!(status(w.add_checkpoint(&r, 0).await), (409, "12\n".into()));
        // Another history, as long and longer.
        for n in [12, 20] {
            let t = tree(n, 1);
            let (r, _) = ask(&k, 12, &t, &t);
            assert_eq!(w.add_checkpoint(&r, 0).await.status, 422);
        }
        // Signed by someone else, and for another log.
        let t = tree(13, 0);
        let (r, _) = ask(
            &NoteKey::log("kontor.test/a", &[9; 32]).unwrap(),
            12,
            &t,
            &t,
        );
        assert_eq!(w.add_checkpoint(&r, 0).await.status, 403);
        let (r, _) = ask(
            &NoteKey::log("kontor.test/b", &[1; 32]).unwrap(),
            12,
            &t,
            &t,
        );
        assert_eq!(w.add_checkpoint(&r, 0).await.status, 404);
        for bad in ["", "old 1", "old 01\n\na\n1\n\n\n", "old 12\n\n\n\n"] {
            assert_eq!(w.add_checkpoint(bad, 0).await.status, 400, "{bad:?}");
        }
        // Nothing is signed that would not be remembered.
        let (r, _) = ask(&k, 12, &t, &t);
        w.heads().full.set(true);
        assert_eq!(w.add_checkpoint(&r, 0).await.status, 500);
        w.heads().full.set(false);
        assert_eq!(w.add_checkpoint(&r, 0).await.status, 200);
    });
    assert_eq!(hex(&empty()).len(), 64);
}

/// Verifier keys read back as they were written, and only with their own ID.
#[test]
fn verifier_keys_round_trip() {
    let w = NoteKey::witness("witness.example/w1", &[3; 32]).unwrap();
    let vkey = w.verifier().to_vkey();
    assert_eq!(Verifier::parse(&vkey).as_ref(), Some(w.verifier()));
    let l = NoteKey::log("example.com/log", &[4; 32]).unwrap();
    assert_eq!(
        Verifier::parse(&l.verifier().to_vkey()).as_ref(),
        Some(l.verifier())
    );
    let (name, rest) = vkey.split_once('+').unwrap();
    let (_, key) = rest.split_once('+').unwrap();
    assert_eq!(Verifier::parse(&format!("{name}+00000000+{key}")), None);
    assert_eq!(Verifier::parse(&format!("other+{rest}")), None);
}
