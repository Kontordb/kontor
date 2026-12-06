//! Stable-toolchain fuzz smoke test: mutates valid encodings with a seeded
//! generator and checks the decoder properties in `kontor_page::fuzz`.
//! Coverage-guided fuzzing runs nightly (`fuzz/`).

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test-only crate: a panic is a test failure (D-76); indices and sizes are bounded by the test"
)]

use kontor_crypto::{CipherSuite, DigestBytes, EpochKey, V1Chacha, V1Fips, sig};
use kontor_page::entry::{Limits, Op, Record};
use kontor_page::fuzz::{Target, check};
use kontor_page::header::{Header, Location, PageKind, TreePageId};
use kontor_page::log::TxKind;
use kontor_page::manifest::{LogLink, RebuildManifest, Verdict};
use kontor_page::tree::{ChildRef, Node};
use kontor_page::txn::{RecordSpec, TxMeta, assemble, commit_and_sign};
use kontor_sim::{SimEntropy, SimRng};
use kontor_types::{
    AuthorId, ControlPos, DomainId, Epoch, KeyspaceId, LogTime, PageNo, PageSize, PartitionId, Seq,
    Version,
};

const LOC: Location = Location {
    domain: DomainId::from_bytes([1; 16]),
    keyspace: KeyspaceId::from_bytes([2; 16]),
    partition: PartitionId::from_bytes([3; 16]),
};

fn corpus<S: CipherSuite>(limits: &Limits) -> Vec<(Target, Vec<u8>)> {
    let mut e = SimEntropy::new(SimRng::from_seed(1));
    let author = sig::generate::<S, _>(&mut e).unwrap();
    let n = EpochKey::<S>::generate(&mut e)
        .unwrap()
        .entry_key(LOC.partition);
    let meta = TxMeta {
        location: LOC,
        author: AuthorId::from_bytes([9; 16]),
        seq: Seq::from_u64(1),
        kind: TxKind::Serializable,
        read_version: Version::from_u64(3),
        read_set: vec![[1; 32]],
        write_set: vec![[2; 32], [3; 32]],
    };
    let rec = Record {
        op: Op::Put,
        key: b"key".to_vec(),
        value: b"value".to_vec(),
    };
    let specs = vec![RecordSpec {
        record: rec.clone(),
        subject: None,
    }];
    let (env, committed) = commit_and_sign(&meta, specs, &author, &mut e).unwrap();
    let tx = assemble(
        env,
        &committed,
        LOC,
        (Epoch::ZERO, 0),
        &n,
        (meta.author, &author),
        limits,
        &mut e,
    )
    .unwrap();
    let header = Header {
        suite: S::ID,
        location: LOC,
        epoch: Epoch::from_u64(1),
        kind: PageKind::Tree(
            TreePageId {
                page_no: PageNo::from_u64(4),
                version: Version::from_u64(5),
            },
            [7; 32],
        ),
    };
    let child = ChildRef {
        page_no: PageNo::from_u64(1),
        version: Version::from_u64(2),
        hash: S::Digest::ZERO,
    };
    let node = Node::Internal {
        level: 1,
        children: vec![(Vec::new(), child), (b"m".to_vec(), child)],
    };
    let rebuild = RebuildManifest {
        location: LOC,
        prev: S::Digest::ZERO,
        start: Version::ZERO,
        end: Version::from_u64(2),
        epoch: Epoch::ZERO,
        chain: S::Digest::ZERO,
        root: Some(child),
        next_page: PageNo::from_u64(3),
        pages: vec![(PageNo::from_u64(1), S::Digest::ZERO)],
        lineage: vec![([4; 32], vec![[5; 32]])],
        verdicts: vec![(Version::from_u64(1), Verdict::Mismatch)],
    };
    let link = LogLink {
        position: Version::from_u64(1),
        log_time: LogTime::from_u64(5),
        control: ControlPos::from_u64(2),
        manifest: S::Digest::ZERO,
        prev: S::Digest::ZERO,
    };
    vec![
        (Target::Header, header.encode().to_vec()),
        (Target::Node, node.encode(256).unwrap()),
        (Target::LogBody, tx.pages[0].0[140..].to_vec()),
        (Target::Envelope, tx.envelope.encode().unwrap()),
        (Target::LogManifest, tx.manifest.encode().unwrap()),
        (Target::RebuildManifest, rebuild.encode().unwrap()),
        (Target::LogLink, link.encode()),
        (Target::Record, rec.encode().unwrap()),
    ]
}

fn mutate(rng: &mut SimRng, data: &mut Vec<u8>) {
    match rng.below(5) {
        0 if !data.is_empty() => {
            let i = rng.index(data.len());
            data[i] ^= 1 << rng.below(8);
        }
        1 if !data.is_empty() => {
            let i = rng.index(data.len());
            data.truncate(i);
        }
        2 => {
            let i = rng.index(data.len().saturating_add(1));
            data.insert(i, u8::try_from(rng.below(256)).unwrap());
        }
        3 if data.len() >= 4 => {
            // Overwrite a length-like field with a large value.
            let i = rng.index(data.len() - 3);
            data[i..i + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        }
        _ => {
            let n = rng.index(64);
            let mut extra = vec![0; n];
            rng.fill(&mut extra);
            data.extend_from_slice(&extra);
        }
    }
}

fn run<S: CipherSuite>(iterations: u32) {
    let limits = Limits::new(PageSize::MIN).unwrap();
    let corpus = corpus::<S>(&limits);
    for (target, seed) in &corpus {
        // Valid seeds decode and round-trip.
        check::<S>(*target, seed, &limits).unwrap();
    }
    let mut rng = SimRng::from_seed(99);
    for _ in 0..iterations {
        let (target, seed) = &corpus[rng.index(corpus.len())];
        let mut data = seed.clone();
        for _ in 0..=rng.below(4) {
            mutate(&mut rng, &mut data);
        }
        if let Err(e) = check::<S>(*target, &data, &limits) {
            panic!("{target:?}: {e}: {data:02x?}");
        }
    }
}

#[test]
fn decoders_survive_mutation() {
    run::<V1Chacha>(20_000);
    run::<V1Fips>(5_000);
}
