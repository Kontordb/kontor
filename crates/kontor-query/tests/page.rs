//! Compressed column pages read back what was packed, and are smaller.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

use kontor_ir::{Float, Table, Value};
use kontor_query::page::{chunk_of, pack, page_key, unpack};
use kontor_query::{Catalog, Place, write_row};
use kontor_types::{DomainId, PartitionId};

/// A small deterministic generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 11
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn catalog(sql: &str) -> Catalog {
    let mut c = Catalog::default();
    let place = Place {
        domain: DomainId::from_bytes([0; 16]),
        partition: PartitionId::from_bytes([0; 16]),
    };
    for s in ["CREATE KEYSPACE m", sql] {
        c.apply(&kontor_sql::parse(s).unwrap(), Some(place))
            .unwrap();
    }
    c
}

#[test]
fn pages_read_back() {
    let c = catalog(
        "CREATE TABLE m.r (at TIMESTAMP, dev TEXT, temp DOUBLE PRECISION, n INT, ok BOOLEAN, note TEXT, d DECIMAL(10, 2), PRIMARY KEY (at, dev)) \
         TIME SERIES (at) EVERY INTERVAL '1 day'",
    );
    let t = c
        .table(&Table {
            keyspace: "m".into(),
            name: "r".into(),
        })
        .unwrap();
    for seed in 1..40u64 {
        let mut rng = Rng(seed);
        let n = usize::try_from(rng.below(1024) + 1).unwrap();
        let day: i64 = 86_400_000_000;
        let start = 19_000 * day;
        let mut rows = Vec::new();
        let mut temp = 20.0f64;
        for i in 0..n {
            let at = start
                + i64::try_from(i).unwrap() * 10_000_000 * i64::try_from(seed % 3 + 1).unwrap();
            temp += (f64::from(u32::try_from(rng.below(100)).unwrap()) - 50.0) / 100.0;
            let null = |rng: &mut Rng, v: Value| if rng.below(10) == 0 { Value::Null } else { v };
            let (a, b, d) = (rng.below(1000), rng.below(2), rng.below(10_000));
            let row = vec![
                Value::Timestamp(at),
                Value::Text(format!("dev{}", rng.below(4))),
                null(
                    &mut rng,
                    Value::Float(Float::new((temp * 100.0).round() / 100.0)),
                ),
                null(&mut rng, Value::Int(i64::try_from(a).unwrap() - 500)),
                null(&mut rng, Value::Bool(b == 0)),
                if seed % 2 == 0 {
                    Value::Text(format!("{}", rng.next()))
                } else {
                    Value::Null
                },
                null(
                    &mut rng,
                    Value::Decimal(kontor_ir::Decimal::new(i128::from(d), 2).unwrap()),
                ),
            ];
            rows.push(write_row(t, &row));
        }
        rows.sort();
        rows.dedup_by(|a, b| a.0 == b.0);
        let page = pack(t, &rows).expect("packs");
        assert_eq!(unpack(t, &page).unwrap(), rows, "seed {seed}");
        let raw: usize = rows.iter().map(|(k, v)| k.len() + v.len()).sum();
        // Unless a column is all different texts.
        if rows.len() > 100 && seed % 2 == 1 {
            assert!(
                page.len() * 5 < raw * 2,
                "seed {seed}: {} of {raw}",
                page.len()
            );
        }
        // A page's key is in its chunk, and says so.
        let chunk = chunk_of(t, &rows[0].0).unwrap();
        assert!(!chunk.1);
        let k = page_key(t, chunk.0, 3).unwrap();
        assert_eq!(chunk_of(t, &k), Some((chunk.0, true)));
        assert!(
            rows.iter()
                .all(|(r, _)| r[..k.len() - 3] == k[..k.len() - 3] || r > &k)
        );
    }
    // Corrupt pages are refused, not misread.
    let rows = vec![write_row(
        t,
        &[
            Value::Timestamp(0),
            Value::Text("a".into()),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
        ],
    )];
    let page = pack(t, &rows).unwrap();
    for i in 0..page.len() {
        let mut bad = page.clone();
        bad[i] ^= 0x55;
        if let Ok(back) = unpack(t, &bad) {
            assert_ne!(back, rows, "byte {i}");
        }
        assert!(unpack(t, &page[..i]).is_err(), "cut at {i}");
    }
}
