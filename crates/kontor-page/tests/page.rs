//! End-to-end behaviour of the page format across suites.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::arithmetic_side_effects,
    reason = "test-only crate: a panic is a test failure (D-76); indices and sizes are bounded by the test"
)]

use kontor_crypto::{
    Blind, BlindingKey, CipherSuite, DigestBytes, EpochKey, SubjectSecret, V1Aes, V1Chacha, V1Fips,
    sig,
};
use kontor_page::FormatError;
use kontor_page::entry::{Content, Limits, Op, Record, SubjectRef, seal_merged};
use kontor_page::header::{Header, Location, PageKind, TreePageId};
use kontor_page::log::{SignedStatement, TxKind};
use kontor_page::manifest::{
    AcceptedRoot, LogLink, RebuildManifest, RebuildSignature, Recert, SignedLogManifest,
    SignedRecert, Verdict,
};
use kontor_page::page::{RawPage, read_transaction, seal_tree_page};
use kontor_page::tree::{ChildRef, LeafEntry, LeafValue, Node};
use kontor_page::txn::{RecordSpec, TxMeta, assemble, commit_and_sign, commit_own, repack};
use kontor_sim::{SimEntropy, SimRng};
use kontor_types::{
    AuthorId, ControlPos, DomainId, Epoch, KeyspaceId, LogTime, PageIndex, PageNo, PageSize,
    PartitionId, Seq, Version,
};

fn entropy(seed: u64) -> SimEntropy {
    SimEntropy::new(SimRng::from_seed(seed))
}

const LOC: Location = Location {
    domain: DomainId::from_bytes([1; 16]),
    keyspace: KeyspaceId::from_bytes([2; 16]),
    partition: PartitionId::from_bytes([3; 16]),
};
const ALICE: AuthorId = AuthorId::from_bytes([0xa1; 16]);
const BOB: AuthorId = AuthorId::from_bytes([0xb0; 16]);
const CAROL: AuthorId = AuthorId::from_bytes([0xc0; 16]);

fn put(key: &[u8], value: &[u8]) -> Record {
    Record {
        op: Op::Put,
        key: key.to_vec(),
        value: value.to_vec(),
    }
}

struct Fixture<S: CipherSuite> {
    e: SimEntropy,
    epoch_key: EpochKey<S>,
    blinding: BlindingKey<S>,
    subject: SubjectSecret<S>,
    alice: sig::SigningKey<S>,
    bob: sig::SigningKey<S>,
    carol: sig::SigningKey<S>,
    limits: Limits,
}

fn fixture<S: CipherSuite>(page_size: PageSize) -> Fixture<S> {
    let mut e = entropy(7);
    Fixture {
        epoch_key: EpochKey::generate(&mut e).unwrap(),
        blinding: BlindingKey::generate(&mut e).unwrap(),
        subject: SubjectSecret::generate(&mut e).unwrap(),
        alice: sig::generate(&mut e).unwrap(),
        bob: sig::generate(&mut e).unwrap(),
        carol: sig::generate(&mut e).unwrap(),
        limits: Limits::new(page_size).unwrap(),
        e,
    }
}

fn round_trip<S: CipherSuite>(page_size: PageSize, records: usize, value_len: usize) {
    let mut f = fixture::<S>(page_size);
    let epoch = Epoch::from_u64(4);
    // Sealed in delegation window 7 (D-126).
    let ne = f.epoch_key.entry_key(LOC.partition);
    let n = ne.window(7);
    let ns = n.for_subject(&f.subject);
    let sref = SubjectRef {
        tag: [5; 16],
        generation: 0,
    };
    let specs: Vec<RecordSpec<'_, S>> = (0..records)
        .map(|i| {
            let key = format!("row-{i:04}").into_bytes();
            let value = vec![u8::try_from(i % 251).unwrap(); value_len];
            RecordSpec {
                record: put(&key, &value),
                subject: (i % 3 == 1).then_some((sref, &ns)),
            }
        })
        .collect();
    let mut write_set: Vec<[u8; 32]> = specs
        .iter()
        .map(|s| f.blinding.blind(Blind::Row, &s.record.key))
        .collect();
    write_set.sort_unstable();
    let meta = TxMeta {
        location: LOC,
        author: ALICE,
        seq: Seq::from_u64(1),
        kind: TxKind::Serializable,
        read_version: Version::from_u64(10),
        read_set: Vec::new(),
        write_set,
    };
    let expected: Vec<Record> = specs.iter().map(|s| s.record.clone()).collect();
    let (envelope, committed) = commit_and_sign(&meta, specs, &f.alice, &mut f.e).unwrap();
    let tx = assemble(
        envelope,
        &committed,
        LOC,
        (epoch, 7),
        &n,
        (BOB, &f.bob),
        &f.limits,
        &mut f.e,
    )
    .unwrap();
    if page_size == PageSize::MIN {
        assert!(
            tx.pages.len() >= 3,
            "expected the transaction to span pages"
        );
    }

    // Storage-node view: decode the manifest and check the submitter.
    let encoded = tx.manifest.encode().unwrap();
    let manifest = SignedLogManifest::<S>::decode(&encoded).unwrap();
    assert!(
        SignedLogManifest::<S>::decode(&encoded)
            .unwrap()
            .verify(&f.alice.verifying_key())
            .is_err()
    );
    let manifest = manifest.verify(&f.bob.verifying_key()).unwrap();

    // Reader view: verify every page, then the transaction.
    let pages: Vec<_> = tx
        .pages
        .iter()
        .enumerate()
        .map(|(i, (bytes, _))| {
            RawPage::new(bytes.clone(), page_size)
                .unwrap()
                .verify_log(&manifest, PageIndex::from_u32(u32::try_from(i).unwrap()))
                .unwrap()
        })
        .collect();
    let read = read_transaction(&manifest, &pages, &f.limits).unwrap();
    let statement = read.envelope.verify(&f.alice.verifying_key()).unwrap();
    assert_eq!(read.entries.len(), records);
    // Neither another window's key nor the epoch's opens an entry.
    let wrong = [ne.window(8), ne.window(6)];
    for k in wrong.iter().chain([&ne]) {
        for entry in read_transaction(&manifest, &pages, &f.limits)
            .unwrap()
            .entries
        {
            assert!(entry.open(k).is_err());
        }
    }
    for (entry, want) in read.entries.into_iter().zip(&expected) {
        let opened = entry.open(&n).unwrap();
        let opened = if opened.needs_subject_key() {
            assert_eq!(opened.subject(), Some(sref));
            opened.open_subject(&ns).unwrap()
        } else {
            opened
        };
        let verified = opened.verify(&statement).unwrap();
        assert_eq!(verified.content(), &Content::Record(want.clone()));
    }

    // A tampered page fails its hash.
    let mut bad = tx.pages[0].0.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        RawPage::new(bad, page_size)
            .unwrap()
            .verify_log(&manifest, PageIndex::ZERO)
            .err(),
        Some(FormatError::HashMismatch)
    );
    // A page offered at the wrong index fails.
    if tx.pages.len() > 1 {
        assert!(
            RawPage::new(tx.pages[1].0.clone(), page_size)
                .unwrap()
                .verify_log(&manifest, PageIndex::ZERO)
                .is_err()
        );
    }
}

#[test]
fn log_round_trip_all_suites() {
    round_trip::<V1Chacha>(PageSize::DEFAULT, 5, 40);
    round_trip::<V1Aes>(PageSize::DEFAULT, 5, 40);
    round_trip::<V1Fips>(PageSize::DEFAULT, 5, 40);
}

/// D-226: a transaction its author submits itself has one signature, the
/// author's submitter statement, and keeps proof of authorship when its
/// pages are re-encrypted and resubmitted by someone else.
#[test]
fn self_submitted_transactions() {
    type S = V1Chacha;
    let page_size = PageSize::DEFAULT;
    let mut f = fixture::<S>(page_size);
    let epoch = Epoch::from_u64(1);
    let n = f.epoch_key.entry_key(LOC.partition);
    let meta = TxMeta {
        location: LOC,
        author: ALICE,
        seq: Seq::from_u64(1),
        kind: TxKind::Serializable,
        read_version: Version::ZERO,
        read_set: Vec::new(),
        write_set: vec![f.blinding.blind(Blind::Row, b"k")],
    };
    let specs = || {
        vec![RecordSpec::<S> {
            record: put(b"k", b"v"),
            subject: None,
        }]
    };
    let (own, committed) = commit_own(&meta, specs(), &mut f.e).unwrap();
    let (signed, _) = commit_and_sign(&meta, specs(), &f.alice, &mut f.e).unwrap();
    assert!(own.is_self_submitted());
    // The envelope is smaller by the signature.
    let saved = signed.encode().unwrap().len() - own.encode().unwrap().len();
    assert!(saved > 3000, "saved {saved}");
    // Only the author can submit it.
    let built = |env: SignedStatement<S>, who: (AuthorId, &sig::SigningKey<S>), e: &mut _| {
        assemble(env, &committed, LOC, (epoch, 0), &n, who, &f.limits, e)
    };
    assert!(built(own.clone(), (BOB, &f.bob), &mut f.e).is_err());
    let tx = built(own.clone(), (ALICE, &f.alice), &mut f.e).unwrap();
    let read = |tx: &kontor_page::txn::BuiltTx<S>, submitter: &sig::SigningKey<S>| {
        let m = SignedLogManifest::<S>::decode(&tx.manifest.encode().unwrap())
            .unwrap()
            .verify(&submitter.verifying_key())
            .unwrap();
        let pages: Vec<_> = tx
            .pages
            .iter()
            .enumerate()
            .map(|(i, (bytes, _))| {
                RawPage::new(bytes.clone(), page_size)
                    .unwrap()
                    .verify_log(&m, PageIndex::from_u32(u32::try_from(i).unwrap()))
                    .unwrap()
            })
            .collect();
        let read = read_transaction(&m, &pages, &f.limits).unwrap();
        (m, read)
    };
    let (m, r) = read(&tx, &f.alice);
    // No signature of its own: verify alone refuses, the manifest proves it.
    assert!(r.envelope.clone().verify(&f.alice.verifying_key()).is_err());
    let statement = r
        .envelope
        .clone()
        .verify_with(&f.alice.verifying_key(), &m)
        .unwrap();
    assert_eq!(statement.statement().author, ALICE);

    // Re-encryption by a re-keyer keeps the author's submitter statement.
    let n2 = EpochKey::<S>::generate(&mut f.e)
        .unwrap()
        .entry_key(LOC.partition);
    let cts: Vec<_> = r
        .entries
        .iter()
        .map(|e| e.reseal(&n, &n2, None).unwrap())
        .collect();
    let carried = m.signed().carry().unwrap();
    assert!(carried.is_some());
    let repacked = |carried, e: &mut _| {
        repack(
            own.clone(),
            &cts,
            LOC,
            (Epoch::from_u64(2), 0),
            (BOB, &f.bob),
            carried,
            &f.limits,
            e,
        )
    };
    assert!(repacked(None, &mut f.e).is_err());
    let tx2 = repacked(carried, &mut f.e).unwrap();
    let (m2, r2) = read(&tx2, &f.bob);
    assert!(m2.signed().author_proof().is_some());
    r2.envelope
        .clone()
        .verify_with(&f.alice.verifying_key(), &m2)
        .unwrap();
    // The proof is the author's: another key does not verify it.
    assert!(
        r2.envelope
            .clone()
            .verify_with(&f.carol.verifying_key(), &m2)
            .is_err()
    );
    // And it is carried on through a second re-encryption.
    assert!(m2.signed().carry().unwrap().is_some());
}

#[test]
fn log_spans_pages() {
    // Small pages: the 3.4 KB envelope alone fills most of a 4 KiB page,
    // and large entries force one or two per page.
    round_trip::<V1Chacha>(PageSize::MIN, 9, 1500);
    round_trip::<V1Fips>(PageSize::MIN, 17, 200);
}

#[test]
fn oversized_records_are_rejected() {
    let mut f = fixture::<V1Chacha>(PageSize::MIN);
    let n = f.epoch_key.entry_key(LOC.partition);
    let meta = TxMeta {
        location: LOC,
        author: ALICE,
        seq: Seq::from_u64(1),
        kind: TxKind::Serializable,
        read_version: Version::ZERO,
        read_set: Vec::new(),
        write_set: Vec::new(),
    };
    let specs = vec![RecordSpec {
        record: put(b"k", &[0; 4000]),
        subject: None,
    }];
    let (env, committed) = commit_and_sign(&meta, specs, &f.alice, &mut f.e).unwrap();
    assert_eq!(
        assemble(
            env,
            &committed,
            LOC,
            (Epoch::ZERO, 0),
            &n,
            (ALICE, &f.alice),
            &f.limits,
            &mut f.e
        )
        .err(),
        Some(FormatError::TooLarge)
    );
}

fn tree<S: CipherSuite>() {
    let page_size = PageSize::DEFAULT;
    let mut f = fixture::<S>(page_size);
    let epoch = Epoch::from_u64(2);
    let n = f.epoch_key.entry_key(LOC.partition);
    let sk = f.epoch_key.structure_key(LOC.partition);
    let meta = TxMeta {
        location: LOC,
        author: ALICE,
        seq: Seq::from_u64(3),
        kind: TxKind::Serializable,
        read_version: Version::ZERO,
        read_set: Vec::new(),
        write_set: Vec::new(),
    };
    let specs = vec![
        RecordSpec {
            record: put(b"apple", b"red"),
            subject: None,
        },
        RecordSpec {
            record: put(b"banana", b"yellow"),
            subject: None,
        },
    ];
    let (env, committed) = commit_and_sign(&meta, specs, &f.alice, &mut f.e).unwrap();
    let tx = assemble(
        env,
        &committed,
        LOC,
        (epoch, 0),
        &n,
        (ALICE, &f.alice),
        &f.limits,
        &mut f.e,
    )
    .unwrap();
    let manifest = tx.manifest.verify(&f.alice.verifying_key()).unwrap();
    let pages: Vec<_> = tx
        .pages
        .iter()
        .enumerate()
        .map(|(i, (b, _))| {
            RawPage::new(b.clone(), page_size)
                .unwrap()
                .verify_log(&manifest, PageIndex::from_u32(u32::try_from(i).unwrap()))
                .unwrap()
        })
        .collect();
    let read = read_transaction(&manifest, &pages, &f.limits).unwrap();
    let statement = read.envelope.verify(&f.alice.verifying_key()).unwrap();

    // A rebuild ending at position 1 copies the entries verbatim.
    let end = Version::from_u64(1);
    let mut leaf_entries: Vec<LeafEntry> = read
        .entries
        .iter()
        .zip([b"apple".as_slice(), b"banana"])
        .map(|(e, k)| {
            let kontor_page::entry::Origin::Log(addr) = e.origin() else {
                panic!()
            };
            LeafEntry {
                key: k.to_vec(),
                value: LeafValue::Record {
                    addr: *addr,
                    position: end,
                    sealed: e.ciphertext().clone(),
                },
            }
        })
        .collect();
    let row_id = f.blinding.blind(Blind::Row, b"count");
    leaf_entries.push(LeafEntry {
        key: b"count".to_vec(),
        value: LeafValue::Merged {
            epoch,
            position: end,
            row_id,
            subject: None,
            sealed: seal_merged(&n, LOC.partition, &row_id, end, &7i64.to_be_bytes()).unwrap(),
        },
    });
    let leaf_header = Header {
        suite: S::ID,
        location: LOC,
        epoch,
        kind: PageKind::Tree(
            TreePageId {
                page_no: PageNo::from_u64(1),
                version: end,
            },
            [0; 32],
        ),
    };
    let (leaf_page, leaf_hash) = seal_tree_page(
        &sk,
        &leaf_header,
        &Node::Leaf(leaf_entries.clone()),
        &f.limits,
    )
    .unwrap();
    // Deterministic: the same inputs give the same page (D-179).
    assert_eq!(
        seal_tree_page(
            &sk,
            &leaf_header,
            &Node::Leaf(leaf_entries.clone()),
            &f.limits
        )
        .unwrap()
        .1,
        leaf_hash
    );
    let leaf_ref = ChildRef {
        page_no: PageNo::from_u64(1),
        version: end,
        hash: leaf_hash,
    };
    let root_node = Node::Internal {
        level: 1,
        children: vec![(Vec::new(), leaf_ref)],
    };
    let root_header = Header {
        kind: PageKind::Tree(
            TreePageId {
                page_no: PageNo::ZERO,
                version: end,
            },
            [0; 32],
        ),
        ..leaf_header
    };
    let (root_page, root_hash) = seal_tree_page(&sk, &root_header, &root_node, &f.limits).unwrap();

    let link = LogLink {
        position: end,
        log_time: LogTime::from_u64(1_700_000_000_000),
        control: ControlPos::ZERO,
        manifest: *manifest.hash(),
        prev: S::Digest::ZERO,
    };
    assert_eq!(LogLink::decode(&link.encode()).unwrap(), link);
    let rebuild = RebuildManifest {
        location: LOC,
        prev: S::Digest::ZERO,
        start: Version::ZERO,
        end,
        epoch,
        chain: link.chain::<S>(),
        root: Some(ChildRef {
            page_no: PageNo::ZERO,
            version: end,
            hash: root_hash,
        }),
        next_page: PageNo::from_u64(2),
        pages: vec![(PageNo::ZERO, root_hash), (PageNo::from_u64(1), leaf_hash)],
        lineage: vec![([1; 32], vec![[2; 32], [3; 32]])],
        verdicts: vec![(end, Verdict::Applied)],
    };
    assert_eq!(
        RebuildManifest::decode(&rebuild.encode().unwrap()).unwrap(),
        rebuild
    );
    let sb = RebuildSignature::sign(&rebuild, BOB, &f.bob, &mut f.e).unwrap();
    let sc = RebuildSignature::sign(&rebuild, CAROL, &f.carol, &mut f.e).unwrap();
    let (bv, cv) = (f.bob.verifying_key(), f.carol.verifying_key());
    // One rebuilder is not enough, and keys must match.
    assert!(AcceptedRoot::accept(rebuild.clone(), [(&sb, &bv), (&sb, &bv)]).is_err());
    assert!(AcceptedRoot::accept(rebuild.clone(), [(&sb, &bv), (&sc, &bv)]).is_err());
    let accepted = AcceptedRoot::accept(rebuild, [(&sb, &bv), (&sc, &cv)]).unwrap();

    // Walk the tree from the accepted root.
    let root = RawPage::new(root_page, page_size)
        .unwrap()
        .verify_root(&accepted)
        .unwrap()
        .open(&sk)
        .unwrap();
    let Node::Internal { children, .. } = root.node() else {
        panic!()
    };
    let child = children[0].1;
    // A child page swapped for another fails.
    assert!(
        RawPage::new(tx.pages[0].0.clone(), page_size)
            .unwrap()
            .verify_child(&root, &child)
            .is_err()
    );
    let leaf = RawPage::new(leaf_page, page_size)
        .unwrap()
        .verify_child(&root, &child)
        .unwrap();
    // A wrong structure key cannot open it.
    let other = EpochKey::<S>::generate(&mut f.e)
        .unwrap()
        .structure_key(LOC.partition);
    assert!(
        RawPage::new(leaf.bytes().to_vec(), page_size)
            .unwrap()
            .verify_child(&root, &child)
            .unwrap()
            .open(&other)
            .is_err()
    );
    let leaf = leaf.open(&sk).unwrap();
    // An opened page can be reused (from a cache) only where it was
    // verified: as this root's root, and as this child of this parent.
    assert!(root.is_root_of(&accepted));
    assert!(!leaf.is_root_of(&accepted));
    assert!(leaf.is_child_of(&root, &child));
    assert!(!root.is_child_of(&root, &child));
    assert!(!leaf.is_child_of(&leaf, &child));
    let moved = ChildRef {
        page_no: PageNo::from_u64(5),
        ..child
    };
    assert!(!leaf.is_child_of(&root, &moved));
    let mut entries = leaf.entries().into_iter();
    let apple = entries
        .next()
        .unwrap()
        .open(&n)
        .unwrap()
        .verify(&statement)
        .unwrap();
    assert_eq!(apple.content(), &Content::Record(put(b"apple", b"red")));
    let banana = entries
        .next()
        .unwrap()
        .open(&n)
        .unwrap()
        .verify(&statement)
        .unwrap();
    assert_eq!(
        banana.content(),
        &Content::Record(put(b"banana", b"yellow"))
    );
    let count = entries.next().unwrap().open(&n).unwrap();
    let count = count.verify_merged(&accepted).unwrap();
    assert_eq!(
        count.content(),
        &Content::Merged(7i64.to_be_bytes().to_vec())
    );

    // A rebuilder that moves a record to another key is caught, even when
    // its tree is accepted (here: both rebuilders collude).
    leaf_entries[0].key = b"aardvark".to_vec();
    let (moved, moved_hash) =
        seal_tree_page(&sk, &leaf_header, &Node::Leaf(leaf_entries), &f.limits).unwrap();
    let fake_ref = ChildRef {
        hash: moved_hash,
        ..child
    };
    let fake_root = Node::Internal {
        level: 1,
        children: vec![(Vec::new(), fake_ref)],
    };
    let (fr, frh) = seal_tree_page(&sk, &root_header, &fake_root, &f.limits).unwrap();
    let mut m = accepted.manifest().clone();
    m.root = Some(ChildRef {
        page_no: PageNo::ZERO,
        version: end,
        hash: frh,
    });
    let s1 = RebuildSignature::sign(&m, BOB, &f.bob, &mut f.e).unwrap();
    let s2 = RebuildSignature::sign(&m, CAROL, &f.carol, &mut f.e).unwrap();
    let acc = AcceptedRoot::accept(m, [(&s1, &bv), (&s2, &cv)]).unwrap();
    let r = RawPage::new(fr, page_size)
        .unwrap()
        .verify_root(&acc)
        .unwrap()
        .open(&sk)
        .unwrap();
    let l = RawPage::new(moved, page_size)
        .unwrap()
        .verify_child(&r, &fake_ref)
        .unwrap()
        .open(&sk)
        .unwrap();
    let e = l.entries().into_iter().next().unwrap();
    assert_eq!(
        e.open(&n).unwrap().verify(&statement).err(),
        Some(FormatError::Provenance)
    );
}

#[test]
fn tree_all_suites() {
    tree::<V1Chacha>();
    tree::<V1Aes>();
    tree::<V1Fips>();
}

#[test]
fn recert_needs_threshold() {
    let mut f = fixture::<V1Chacha>(PageSize::DEFAULT);
    let mut r = SignedRecert {
        recert: Recert {
            location: LOC,
            reason: 1,
            roots: vec![([1; 32], [2; 32])],
            log: Vec::new(),
        },
        signatures: Vec::new(),
    };
    let (a, b, c) = (
        f.alice.verifying_key(),
        f.bob.verifying_key(),
        f.carol.verifying_key(),
    );
    let admins = [(ALICE, &a), (BOB, &b), (CAROL, &c)];
    r.sign(ALICE, &f.alice, &mut f.e).unwrap();
    assert!(r.verify(&admins, 2).is_err());
    r.sign(ALICE, &f.alice, &mut f.e).unwrap();
    assert!(
        r.verify(&admins, 2).is_err(),
        "the same admin twice is one signer"
    );
    r.sign(CAROL, &f.bob, &mut f.e).unwrap();
    assert!(
        r.verify(&admins, 2).is_err(),
        "a signature under the wrong key does not count"
    );
    r.sign(BOB, &f.bob, &mut f.e).unwrap();
    assert!(r.verify(&admins, 2).is_ok());
}

#[test]
fn statement_rejects_unsorted_sets() {
    let mut f = fixture::<V1Chacha>(PageSize::DEFAULT);
    let meta = TxMeta {
        location: LOC,
        author: ALICE,
        seq: Seq::from_u64(1),
        kind: TxKind::Serializable,
        read_version: Version::ZERO,
        read_set: vec![[2; 32], [1; 32]],
        write_set: Vec::new(),
    };
    let specs = vec![RecordSpec {
        record: put(b"k", b"v"),
        subject: None,
    }];
    assert_eq!(
        commit_and_sign::<V1Chacha, _>(&meta, specs, &f.alice, &mut f.e).err(),
        Some(FormatError::NonCanonical)
    );
    let _ = SignedStatement::<V1Chacha>::decode(&[]);
}
