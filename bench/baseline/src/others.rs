//! The established stores, each set up for durable commits in `durable`
//! mode and with syncing off in `memory` mode.

use std::path::Path;
use std::time::Instant;

use crate::{Measured, Mode, Res, SCAN, TXN, Workload, du, fresh};

fn check(v: Option<impl AsRef<[u8]>>) -> Res<()> {
    match v {
        Some(v) if v.as_ref().len() == 128 => Ok(()),
        _ => Err("read returned the wrong value".into()),
    }
}

/// SQLite: WAL journal, `synchronous=FULL` (an fsync per commit) or `OFF`.
pub fn sqlite(dir: &Path, mode: Mode, w: &Workload) -> Res<Measured> {
    let d = fresh(dir, "sqlite")?;
    let mut c = rusqlite::Connection::open(d.join("db"))?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.pragma_update(
        None,
        "synchronous",
        if mode == Mode::Durable { "FULL" } else { "OFF" },
    )?;
    c.execute(
        "CREATE TABLE kv (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID",
        [],
    )?;
    let mut m = Measured::default();
    for batch in w.rows.chunks(TXN) {
        let start = Instant::now();
        let tx = c.transaction()?;
        {
            let mut s = tx.prepare_cached("INSERT OR REPLACE INTO kv (k, v) VALUES (?1, ?2)")?;
            for (k, v) in batch {
                s.execute((k, v))?;
            }
        }
        tx.commit()?;
        m.commit(start);
    }
    let mut get = c.prepare("SELECT v FROM kv WHERE k = ?1")?;
    let start = Instant::now();
    for k in &w.reads {
        let v: Option<Vec<u8>> = get.query_row([k], |r| r.get(0)).ok();
        check(v)?;
    }
    m.reads = start.elapsed();
    let mut scan = c.prepare("SELECT k, v FROM kv WHERE k >= ?1 ORDER BY k LIMIT ?2")?;
    let start = Instant::now();
    let n = scan
        .query_map((&w.scan_from, SCAN as i64), |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?
        .count();
    m.scan = start.elapsed();
    m.scanned = n;
    drop(get);
    drop(scan);
    c.pragma_update(None, "wal_checkpoint", "TRUNCATE")?;
    m.bytes = du(&d);
    Ok(m)
}

/// RocksDB: a write batch per transaction, `sync` on the write in durable
/// mode; compression off (values are random).
pub fn rocks(dir: &Path, mode: Mode, w: &Workload) -> Res<Measured> {
    let d = fresh(dir, "rocksdb")?;
    let mut opts = rocksdb::Options::default();
    opts.create_if_missing(true);
    opts.set_compression_type(rocksdb::DBCompressionType::None);
    let db = rocksdb::DB::open(&opts, &d)?;
    let mut wo = rocksdb::WriteOptions::default();
    wo.set_sync(mode == Mode::Durable);
    wo.disable_wal(false);
    let mut m = Measured::default();
    for batch in w.rows.chunks(TXN) {
        let start = Instant::now();
        let mut b = rocksdb::WriteBatch::default();
        for (k, v) in batch {
            b.put(k, v);
        }
        db.write_opt(b, &wo)?;
        m.commit(start);
    }
    let start = Instant::now();
    for k in &w.reads {
        check(db.get(k)?)?;
    }
    m.reads = start.elapsed();
    let start = Instant::now();
    let it = db.iterator(rocksdb::IteratorMode::From(
        &w.scan_from,
        rocksdb::Direction::Forward,
    ));
    let mut n = 0;
    for item in it.take(SCAN) {
        let (_k, v) = item?;
        std::hint::black_box(v);
        n += 1;
    }
    m.scan = start.elapsed();
    m.scanned = n;
    db.flush()?;
    drop(db);
    m.bytes = du(&d);
    Ok(m)
}

/// LMDB: a write transaction per commit; `NO_SYNC` in memory mode.
pub fn lmdb(dir: &Path, mode: Mode, w: &Workload) -> Res<Measured> {
    use heed::types::Bytes;
    let d = fresh(dir, "lmdb")?;
    let mut o = heed::EnvOpenOptions::new();
    o.map_size(8 << 30).max_dbs(1);
    if mode == Mode::Memory {
        // SAFETY: the benchmark never needs this store after a crash.
        unsafe {
            o.flags(heed::EnvFlags::NO_SYNC | heed::EnvFlags::NO_META_SYNC);
        }
    }
    // SAFETY: the environment is opened once, by this process only.
    let env = unsafe { o.open(&d)? };
    let wtxn = env.write_txn()?;
    let db: heed::Database<Bytes, Bytes> = env
        .create_databases_and_commit(wtxn, |wdo, wtxn| -> Res<_> {
            Ok(heed::CommitOrAbort::<_, ()>::Commit(
                wdo.create_database::<Bytes, Bytes>(wtxn, None)?,
            ))
        })?
        .unwrap_commit();
    let mut m = Measured::default();
    for batch in w.rows.chunks(TXN) {
        let start = Instant::now();
        let mut t = env.write_txn()?;
        for (k, v) in batch {
            db.put(&mut t, k, v)?;
        }
        t.commit()?;
        m.commit(start);
    }
    let r = env.read_txn()?;
    let start = Instant::now();
    for k in &w.reads {
        check(db.get(&r, k)?)?;
    }
    m.reads = start.elapsed();
    let start = Instant::now();
    let mut n = 0;
    let from: (std::ops::Bound<&[u8]>, std::ops::Bound<&[u8]>) = (
        std::ops::Bound::Included(w.scan_from.as_slice()),
        std::ops::Bound::Unbounded,
    );
    for item in db.range(&r, &from)?.take(SCAN) {
        let (_k, v) = item?;
        std::hint::black_box(v);
        n += 1;
    }
    m.scan = start.elapsed();
    m.scanned = n;
    drop(r);
    m.bytes = du(&d);
    Ok(m)
}

/// redb: immediate durability, or none in memory mode.
pub fn redb(dir: &Path, mode: Mode, w: &Workload) -> Res<Measured> {
    use redb::{ReadableDatabase as _, ReadableTable as _, TableDefinition};
    const T: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
    let d = fresh(dir, "redb")?;
    let db = redb::Database::create(d.join("db"))?;
    let mut m = Measured::default();
    for batch in w.rows.chunks(TXN) {
        let start = Instant::now();
        let mut t = db.begin_write()?;
        if mode == Mode::Memory {
            t.set_durability(redb::Durability::None)?;
        }
        {
            let mut table = t.open_table(T)?;
            for (k, v) in batch {
                table.insert(k.as_slice(), v.as_slice())?;
            }
        }
        t.commit()?;
        m.commit(start);
    }
    let r = db.begin_read()?;
    let table = r.open_table(T)?;
    let start = Instant::now();
    for k in &w.reads {
        check(table.get(k.as_slice())?.map(|v| v.value().to_vec()))?;
    }
    m.reads = start.elapsed();
    let start = Instant::now();
    let mut n = 0;
    for item in table.range(w.scan_from.as_slice()..)?.take(SCAN) {
        let (_k, v) = item?;
        std::hint::black_box(v.value().len());
        n += 1;
    }
    m.scan = start.elapsed();
    m.scanned = n;
    drop(table);
    drop(r);
    drop(db);
    m.bytes = du(&d);
    Ok(m)
}
