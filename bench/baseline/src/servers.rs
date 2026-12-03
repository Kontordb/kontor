//! Server databases, reached over localhost from one client: PostgreSQL
//! (one node) and etcd (three nodes, Raft). `run.sh` starts them in docker
//! with their data on the same disk as everything else; in memory mode
//! they run with fsync off.

use std::time::Instant;

use crate::{Measured, Res, SCAN, TXN, Workload};

const PG: &str = "host=127.0.0.1 port=55432 user=postgres password=bench dbname=postgres";
pub const ETCD: [&str; 3] = ["127.0.0.1:23791", "127.0.0.1:23792", "127.0.0.1:23793"];

/// PostgreSQL: one transaction per commit, a prepared insert per row.
pub fn postgres(w: &Workload) -> Res<Measured> {
    let mut c = postgres::Client::connect(PG, postgres::NoTls)?;
    c.batch_execute(
        "DROP TABLE IF EXISTS kv; CREATE TABLE kv (k bytea PRIMARY KEY, v bytea NOT NULL)",
    )?;
    let ins = c.prepare(
        "INSERT INTO kv (k, v) VALUES ($1, $2) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v",
    )?;
    let mut m = Measured::default();
    for batch in w.rows.chunks(TXN) {
        let start = Instant::now();
        let mut t = c.transaction()?;
        for (k, v) in batch {
            t.execute(&ins, &[k, v])?;
        }
        t.commit()?;
        m.commit(start);
    }
    let get = c.prepare("SELECT v FROM kv WHERE k = $1")?;
    let start = Instant::now();
    for k in &w.reads {
        let row = c.query_opt(&get, &[k])?;
        let v: Option<Vec<u8>> = row.map(|r| r.get(0));
        if v.map(|v| v.len()) != Some(128) {
            return Err("postgres: wrong value".into());
        }
    }
    m.reads = start.elapsed();
    let scan = c.prepare("SELECT k, v FROM kv WHERE k >= $1 ORDER BY k LIMIT $2")?;
    let start = Instant::now();
    let rows = c.query(&scan, &[&w.scan_from, &(SCAN as i64)])?;
    m.scan = start.elapsed();
    m.scanned = rows.len();
    c.batch_execute("VACUUM kv")?;
    let size: i64 = c
        .query_one("SELECT pg_total_relation_size('kv')", &[])?
        .get(0);
    m.bytes = size as u64;
    Ok(m)
}

/// etcd: one Txn of puts per commit, linearizable reads (the default).
pub fn etcd(w: &Workload) -> Res<Measured> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        use etcd_client::{Client, DeleteOptions, GetOptions, Txn, TxnOp};
        let mut c = Client::connect(ETCD, None).await?;
        c.delete(vec![0u8], Some(DeleteOptions::new().with_from_key()))
            .await?;
        let mut m = Measured::default();
        for batch in w.rows.chunks(TXN) {
            let start = Instant::now();
            let ops: Vec<TxnOp> = batch
                .iter()
                .map(|(k, v)| TxnOp::put(k.clone(), v.clone(), None))
                .collect();
            c.txn(Txn::new().and_then(ops)).await?;
            m.commit(start);
        }
        let start = Instant::now();
        for k in &w.reads {
            let r = c.get(k.clone(), None).await?;
            if r.kvs().first().map(|kv| kv.value().len()) != Some(128) {
                return Err::<Measured, Box<dyn std::error::Error>>("etcd: wrong value".into());
            }
        }
        m.reads = start.elapsed();
        let start = Instant::now();
        let mut o = GetOptions::new().with_limit(SCAN as i64);
        o = match &w.scan_to {
            Some(to) => o.with_range(to.clone()),
            None => o.with_from_key(),
        };
        let r = c.get(w.scan_from.clone(), Some(o)).await?;
        m.scan = start.elapsed();
        m.scanned = r.kvs().len();
        let mut total = 0u64;
        for ep in ETCD {
            let mut one = Client::connect([ep], None).await?;
            total += one.status().await?.db_size() as u64;
        }
        m.bytes = total;
        Ok(m)
    })
}
