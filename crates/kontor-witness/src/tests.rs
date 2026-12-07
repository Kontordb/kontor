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

#[expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "tests: a panic is a failure"
)]
mod tiled {
    use super::*;
    use crate::tiles::{Path, Reader, Tiles, WIDTH, bundle, includes, tile, unbundle};

    fn unhex(s: &str) -> Hash {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap(), 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    /// Serves a tree's tiles and entries; `bad` changes one byte of one
    /// path's bytes.
    struct Served<'a> {
        tree: &'a Tree,
        entries: &'a [Vec<u8>],
        bad: Option<(String, usize)>,
        fetched: usize,
    }

    impl Tiles for Served<'_> {
        async fn fetch(&mut self, path: &str) -> Result<Vec<u8>, IoError> {
            self.fetched += 1;
            let mut b = match Path::parse(path).ok_or(IoError::OutOfRange)? {
                Path::Tile {
                    level,
                    index,
                    width,
                } => tile(self.tree, level, index, width).ok_or(IoError::OutOfRange)?,
                Path::Entries { index, width } => {
                    let from = usize::try_from(index * WIDTH).unwrap();
                    let to = from + usize::try_from(width).unwrap();
                    bundle(self.entries.get(from..to).ok_or(IoError::OutOfRange)?).unwrap()
                }
                Path::Checkpoint => return Err(IoError::OutOfRange),
            };
            if let Some((p, at)) = &self.bad
                && p == path
                && let Some(x) = b.get_mut(*at)
            {
                *x ^= 1;
            }
            Ok(b)
        }
    }

    /// Runs a future that never waits.
    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = core::pin::pin!(f);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            core::task::Poll::Ready(t) => t,
            core::task::Poll::Pending => panic!("it waited"),
        }
    }

    fn log(n: u64) -> (Tree, Vec<Vec<u8>>) {
        let mut t = Tree::new();
        let mut entries = Vec::new();
        for i in 0..n {
            let e = format!("entry {i}").into_bytes();
            t.push(leaf(&[&e]));
            entries.push(e);
        }
        (t, entries)
    }

    fn checkpoint(t: &Tree) -> Checkpoint {
        Checkpoint {
            origin: "example.com/log".into(),
            size: t.size(),
            root: t.root(),
        }
    }

    #[test]
    fn paths_are_written_as_c2sp_writes_them() {
        let cases = [
            (
                Path::Tile {
                    level: 0,
                    index: 1_234_067,
                    width: 256,
                },
                "tile/0/x001/x234/067",
            ),
            (
                Path::Tile {
                    level: 1,
                    index: 0,
                    width: 5,
                },
                "tile/1/000.p/5",
            ),
            (
                Path::Entries {
                    index: 1000,
                    width: 256,
                },
                "tile/entries/x001/000",
            ),
            (Path::Checkpoint, "checkpoint"),
        ];
        for (p, text) in cases {
            assert_eq!(p.text(), text);
            assert_eq!(Path::parse(text), Some(p));
        }
        for bad in [
            "tile/0/1",
            "tile/0/x000/001",
            "tile/0/000.p/256",
            "tile/0/000.p/0",
            "tile/x/000",
        ] {
            assert_eq!(Path::parse(bad), None, "{bad}");
        }
        let entries = vec![vec![1, 2], Vec::new(), vec![3]];
        assert_eq!(unbundle(&bundle(&entries).unwrap()), Some(entries));
        assert_eq!(unbundle(&[0, 2, 1]), None);
    }

    /// The inclusion proofs of Certificate Transparency's tests.
    #[test]
    fn inclusion_matches_certificate_transparency() {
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
        for l in leaves {
            t.push(leaf(&[l]));
        }
        let proof = [
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
        ]
        .map(unhex);
        assert!(includes(0, 8, &leaf(&[b""]), &proof, &t.root()));
        assert!(!includes(1, 8, &leaf(&[b""]), &proof, &t.root()));
    }

    #[test]
    fn proofs_read_from_tiles() {
        for n in [1u64, 2, 3, 7, 8, 255, 256, 257, 600, 65_537] {
            let (t, entries) = log(n);
            let cp = checkpoint(&t);
            let mut r = Reader::new(Served {
                tree: &t,
                entries: &entries,
                bad: None,
                fetched: 0,
            });
            let picks = [0, 1, n / 2, n.saturating_sub(2), n - 1];
            for i in picks.into_iter().filter(|i| *i < n) {
                let e = run(r.entry(n, i)).unwrap().unwrap();
                assert_eq!(e, format!("entry {i}").into_bytes());
                assert!(run(r.included(&cp, i, &e)).unwrap(), "{i} of {n}");
                assert!(!run(r.included(&cp, i, b"other")).unwrap());
                if i + 1 < n {
                    assert!(!run(r.included(&cp, i + 1, &e)).unwrap());
                }
            }
            // Each older tree is extended, with the hashes a tree proves it
            // with itself.
            for old in [0, 1, n / 3, n.saturating_sub(1), n] {
                let mut older = Tree::new();
                for e in entries.iter().take(usize::try_from(old).unwrap()) {
                    older.push(leaf(&[e]));
                }
                let was = checkpoint(&older);
                assert!(run(r.extends(&was, &cp)).unwrap(), "{old} of {n}");
                let mut wrong = was.clone();
                wrong.root[0] ^= 1;
                if old > 0 {
                    assert!(!run(r.extends(&wrong, &cp)).unwrap());
                }
            }
        }
    }

    /// Changing any byte of a hash that a proof reads breaks the proof; a
    /// changed tile never proves what is not so.
    #[test]
    fn changed_tiles_prove_nothing() {
        let (t, entries) = log(600);
        let cp = checkpoint(&t);
        // The proof of entry 400 reads every hash of the second tile but its
        // own leaf's, the 144th.
        let own = 144 * 32..145 * 32;
        for at in 0..256 * 32 {
            let mut r = Reader::new(Served {
                tree: &t,
                entries: &entries,
                bad: Some(("tile/0/001".into(), at)),
                fetched: 0,
            });
            let proved = run(r.included(&cp, 400, &entries[400])).unwrap();
            assert_eq!(proved, own.contains(&at), "byte {at}");
            assert!(!run(r.included(&cp, 400, b"other")).unwrap());
        }
        let mut older = Tree::new();
        for e in entries.iter().take(300) {
            older.push(leaf(&[e]));
        }
        let was = checkpoint(&older);
        let mut broken = 0;
        for at in (0..88 * 32).step_by(5) {
            let mut r = Reader::new(Served {
                tree: &t,
                entries: &entries,
                bad: Some(("tile/0/002.p/88".into(), at)),
                fetched: 0,
            });
            if !run(r.extends(&was, &cp)).unwrap() {
                broken += 1;
            }
        }
        // That tile holds leaves 512 to 599, all in one hash of the proof.
        assert_eq!(broken, (0..88 * 32).step_by(5).count());
    }
}

#[expect(
    clippy::arithmetic_side_effects,
    reason = "tests: a panic is a failure"
)]
mod anchored {
    use super::*;
    use crate::anchor::{AnchorError, Anchors, Signers, TiledLog, anchor, check};
    use crate::tiles::{Reader, Tiles};

    /// A log in memory, cosigned by a witness after each entry; `lie`
    /// answers an index other than the entry's.
    struct Local {
        log: TiledLog,
        witness: Witness<Memory>,
        lie: bool,
    }

    impl Tiles for Local {
        async fn fetch(&mut self, path: &str) -> Result<Vec<u8>, IoError> {
            self.log.serve(path).ok_or(IoError::OutOfRange)
        }
    }

    impl Anchors for Local {
        async fn add(&mut self, entry: &[u8]) -> Result<u64, IoError> {
            let index = self.log.add(entry).ok_or(IoError::Full)?;
            let old = self.witness.heads().head.map_or(0, |(n, _)| n);
            let request = self.log.request(old).unwrap();
            let answer = self.witness.add_checkpoint(&request, 1_700_000_000).await;
            assert_eq!(answer.status, 200, "{}", answer.body);
            let size = self.log.checkpoint().size;
            self.log.cosign(size, &answer.body);
            Ok(if self.lie { index + 1 } else { index })
        }
    }

    fn keys() -> (NoteKey, NoteKey) {
        (
            NoteKey::log("anchors.example/log", &[5; 32]).unwrap(),
            NoteKey::witness("witness.example/w", &[6; 32]).unwrap(),
        )
    }

    fn local(lie: bool) -> (Local, Verifier, Verifier) {
        let (log, witness) = keys();
        let (lv, wv) = (log.verifier().clone(), witness.verifier().clone());
        let w = Witness::new(witness, vec![lv.clone()], Memory::default());
        (
            Local {
                log: TiledLog::new(log),
                witness: w,
                lie,
            },
            lv,
            wv,
        )
    }

    fn now<T>(f: impl Future<Output = T>) -> T {
        let mut f = core::pin::pin!(f);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            core::task::Poll::Ready(t) => t,
            core::task::Poll::Pending => panic!("it waited"),
        }
    }

    #[test]
    fn heads_are_anchored_and_checked() {
        let (l, lv, wv) = local(false);
        let mut r = Reader::new(l);
        let witnesses = [wv.clone()];
        let signers = Signers {
            log: &lv,
            witnesses: &witnesses,
            quorum: 1,
        };
        let mut seen = None;
        for i in 0..300u64 {
            let entry = format!("head {i}").into_bytes();
            let a = now(anchor(&mut r, &signers, &entry, seen.as_ref())).unwrap();
            assert_eq!(a.index, i);
            seen = Some(a.checkpoint);
        }
        // Anyone checks an entry against a later checkpoint.
        let a = now(check(&mut r, &signers, 7, b"head 7", seen.as_ref())).unwrap();
        assert_eq!(a.checkpoint.size, 300);
        assert_eq!(
            now(check(&mut r, &signers, 7, b"head 8", None)),
            Err(AnchorError::Missing)
        );
        // Two witnesses needed, one cosigned.
        let other = NoteKey::witness("witness.example/x", &[7; 32]).unwrap();
        let two = [wv, other.verifier().clone()];
        let strict = Signers {
            log: &lv,
            witnesses: &two,
            quorum: 2,
        };
        assert_eq!(
            now(check(&mut r, &strict, 7, b"head 7", None)),
            Err(AnchorError::Unsigned)
        );
        // The one that cosigned, named twice, counts once.
        let twice = [two[0].clone(), two[0].clone()];
        let twice = Signers {
            log: &lv,
            witnesses: &twice,
            quorum: 2,
        };
        assert_eq!(
            now(check(&mut r, &twice, 7, b"head 7", None)),
            Err(AnchorError::Unsigned)
        );
        // Another key signs nothing of this log's.
        let stranger = NoteKey::log("anchors.example/log", &[8; 32]).unwrap();
        let forged = Signers {
            log: stranger.verifier(),
            witnesses: &[],
            quorum: 0,
        };
        assert_eq!(
            now(check(&mut r, &forged, 7, b"head 7", None)),
            Err(AnchorError::Unsigned)
        );
    }

    /// A log that shows another history than one seen is caught, and one
    /// that answers the wrong index is too.
    #[test]
    fn forks_and_lies_are_caught() {
        let (a, lv, wv) = local(false);
        let witnesses = [wv];
        let signers = Signers {
            log: &lv,
            witnesses: &witnesses,
            quorum: 1,
        };
        let mut r = Reader::new(a);
        let mut seen = None;
        for i in 0..5 {
            let entry = format!("head {i}").into_bytes();
            seen = Some(
                now(anchor(&mut r, &signers, &entry, seen.as_ref()))
                    .unwrap()
                    .checkpoint,
            );
        }
        // The same log key, another history, its own witness.
        let (b, _, _) = local(false);
        let mut other = Reader::new(b);
        for i in 0..9 {
            let entry = format!("other {i}").into_bytes();
            now(anchor(&mut other, &signers, &entry, None)).unwrap();
        }
        assert_eq!(
            now(check(&mut other, &signers, 2, b"other 2", seen.as_ref())),
            Err(AnchorError::Fork)
        );
        let (liar, _, _) = local(true);
        let mut liar = Reader::new(liar);
        now(anchor(&mut liar, &signers, b"first", None)).ok();
        assert_eq!(
            now(anchor(&mut liar, &signers, b"second", None)),
            Err(AnchorError::Missing)
        );
    }

    #[test]
    fn the_log_serves_what_it_has() {
        let (mut l, lv, _) = local(false);
        assert!(l.log.serve("tile/0/000.p/1").is_none());
        l.log.add(b"x").unwrap();
        assert!(l.log.serve("tile/0/000.p/1").is_some());
        assert!(l.log.serve("tile/0/000.p/2").is_none());
        assert!(l.log.serve("tile/0/000").is_none());
        assert!(l.log.serve("tile/entries/000.p/1").is_some());
        assert!(l.log.serve("../etc/passwd").is_none());
        assert!(l.log.add(&vec![0; 2049]).is_none());
        let cp = String::from_utf8(l.log.serve("checkpoint").unwrap()).unwrap();
        assert!(Checkpoint::open(&cp, &lv).is_some());
    }
}
