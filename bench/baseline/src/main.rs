//! Kontor against established embedded databases on one workload.
//!
//! ```text
//! cargo run --release -- <data dir> durable 10000 100000
//! cargo run --release -- <data dir> memory 10000 100000
//! ```
//!
//! The workload, for every store: load `rows` rows in transactions of 16
//! puts (random 46-byte keys, random 128-byte values), each transaction
//! committed on its own; then point reads of random loaded keys, and a scan
//! of 1,000 consecutive rows. Random values keep compression from
//! helping anyone; Kontor's are encrypted anyway.
//!
//! `durable` commits every transaction with `fsync` (or its equivalent)
//! on the file system at `<data dir>`. `memory` turns syncing off for the
//! other stores and runs Kontor on the simulator's in-memory disks, which
//! leaves CPU cost alone.

use std::error::Error;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

mod kontor;
mod others;
mod servers;

type Res<T> = Result<T, Box<dyn Error>>;

/// Puts per transaction.
pub const TXN: usize = 16;
/// Point reads measured.
pub const READS: usize = 10_000;
/// Rows in the measured scan.
pub const SCAN: usize = 1_000;

/// A deterministic generator (xorshift64*), so every store sees the same
/// keys and values.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn fill(&mut self, b: &mut [u8]) {
        for c in b.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
    }
}

/// The rows to load, in load order, and the keys to read.
pub struct Workload {
    pub rows: Vec<(Vec<u8>, Vec<u8>)>,
    pub reads: Vec<Vec<u8>>,
    /// The lowest key of the scan.
    pub scan_from: Vec<u8>,
    /// The key just past the scan, if any.
    pub scan_to: Option<Vec<u8>>,
}

impl Workload {
    fn new(n: usize) -> Self {
        let mut rng = Rng::new(n as u64);
        let rows: Vec<(Vec<u8>, Vec<u8>)> = (0..n)
            .map(|_| {
                let mut id = [0u8; 16];
                rng.fill(&mut id);
                let mut k = b"t00001/orders/".to_vec();
                for b in id {
                    write!(HexSink(&mut k), "{b:02x}").ok();
                }
                let mut v = vec![0u8; 128];
                rng.fill(&mut v);
                (k, v)
            })
            .collect();
        let reads = (0..READS)
            .map(|_| rows[(rng.next() % n as u64) as usize].0.clone())
            .collect();
        let mut sorted: Vec<&Vec<u8>> = rows.iter().map(|(k, _)| k).collect();
        sorted.sort();
        let at = n.saturating_sub(SCAN) / 2;
        let scan_from = sorted[at].clone();
        let scan_to = sorted.get(at + SCAN).map(|k| (*k).clone());
        Self {
            rows,
            reads,
            scan_from,
            scan_to,
        }
    }
}

struct HexSink<'a>(&'a mut Vec<u8>);
impl std::fmt::Write for HexSink<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// What one store measured.
#[derive(Default)]
pub struct Measured {
    pub load: Duration,
    pub commits: usize,
    /// Commit latencies, for percentiles.
    pub latencies: Vec<Duration>,
    pub reads: Duration,
    pub scan: Duration,
    pub scanned: usize,
    pub bytes: u64,
    /// Kontor only: the rebuild that precedes its reads.
    pub rebuild: Option<Duration>,
}

impl Measured {
    pub fn commit(&mut self, start: Instant) {
        let d = start.elapsed();
        self.latencies.push(d);
        self.load += d;
        self.commits += 1;
    }
}

/// Whether commits are durable.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Durable,
    Memory,
}

/// Bytes of files under `p`.
pub fn du(p: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    };
    rd.flatten()
        .map(|e| {
            let p = e.path();
            if p.is_dir() {
                du(&p)
            } else {
                e.metadata().map(|m| m.len()).unwrap_or(0)
            }
        })
        .sum()
}

pub fn fresh(dir: &Path, name: &str) -> Res<PathBuf> {
    let d = dir.join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

fn us(d: Duration, n: usize) -> String {
    format!("{:.1}", d.as_secs_f64() * 1e6 / n.max(1) as f64)
}

fn pct(l: &mut [Duration], p: f64) -> String {
    l.sort();
    let i = ((l.len() as f64 - 1.0) * p).round() as usize;
    l.get(i)
        .map(|d| format!("{:.0}", d.as_secs_f64() * 1e6))
        .unwrap_or_default()
}

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (servers, args) = match args.split_first() {
        Some((f, rest)) if f == "--servers" => (true, rest.to_vec()),
        _ => (false, args.clone()),
    };
    let [dir, mode, sizes @ ..] = args.as_slice() else {
        return Err(
            "usage: kontor-baseline [--servers] <data dir> durable|memory <rows>...".into(),
        );
    };
    let mode = match mode.as_str() {
        "durable" => Mode::Durable,
        "memory" => Mode::Memory,
        _ => return Err("mode is durable or memory".into()),
    };
    let dir = PathBuf::from(dir);
    let mut out = String::new();
    for n in sizes {
        let n: usize = n.parse()?;
        let w = Workload::new(n);
        writeln!(
            out,
            "\n### {n} rows, {} mode\n",
            if mode == Mode::Durable {
                "durable"
            } else {
                "memory"
            }
        )?;
        writeln!(
            out,
            "| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of {SCAN} rows us | disk MiB | rebuild s |"
        )?;
        writeln!(out, "|---|---:|---:|---:|---:|---:|---:|---:|---:|")?;
        let mut runs: Vec<(&str, Box<dyn Fn() -> Res<Measured>>)> = vec![
            ("SQLite (WAL)", Box::new(|| others::sqlite(&dir, mode, &w))),
            ("RocksDB", Box::new(|| others::rocks(&dir, mode, &w))),
            ("LMDB", Box::new(|| others::lmdb(&dir, mode, &w))),
            ("redb", Box::new(|| others::redb(&dir, mode, &w))),
        ];
        if servers {
            runs.push(("PostgreSQL 17, 1 node", Box::new(|| servers::postgres(&w))));
            runs.push(("etcd 3.6, 3 nodes", Box::new(|| servers::etcd(&w))));
        }
        runs.push((
            "Kontor engine, 1 mirror",
            Box::new(|| kontor::run(&dir, mode, &w, 1)),
        ));
        runs.push((
            "Kontor engine, 2 mirrors",
            Box::new(|| kontor::run(&dir, mode, &w, 2)),
        ));
        for (name, run) in runs {
            eprintln!("{name}, {n} rows");
            let mut m = run()?;
            let rate = m.commits as f64 * TXN as f64 / m.load.as_secs_f64();
            writeln!(
                out,
                "| {name} | {rate:.0} | {} | {} | {} | {} | {} | {:.1} | {} |",
                us(m.load, m.commits),
                pct(&mut m.latencies, 0.5),
                pct(&mut m.latencies, 0.99),
                us(m.reads, READS),
                us(m.scan, 1),
                m.bytes as f64 / (1 << 20) as f64,
                m.rebuild
                    .map(|d| format!("{:.2}", d.as_secs_f64()))
                    .unwrap_or_else(|| "-".into()),
            )?;
            if m.scanned != SCAN.min(n) {
                return Err(format!("{name}: scanned {} rows", m.scanned).into());
            }
        }
    }
    print!("{out}");
    Ok(())
}
