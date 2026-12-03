# Baseline: Kontor against established databases

Kontor is a networked database: clients hold the keys and do the
cryptography, and untrusted storage nodes store, order and replicate.
Only the single-process engine exists so far (M0), with client and
storage in one process and no network. So this baseline has two tiers:

- **Embedded engines** (SQLite, RocksDB, LMDB, redb): the storage engines
  server databases are built on. Comparing against these is fair today,
  and shows what Kontor's cryptography and verification cost per
  operation.
- **Servers** (PostgreSQL 17 on one node, etcd 3.6 on three Raft nodes),
  reached over localhost: the product-level targets. Their rows include a
  network round trip and Kontor's do not, until M1 adds the network.

```
bench/baseline/run.sh <data dir> 10000 100000
```

`run.sh` starts the servers in docker with their data bind-mounted from
the data directory, so every store writes to the same disk, then runs
`kontor-baseline` in both modes. This is its own workspace (like `lints/`
and `fuzz/`), so the other databases stay out of Kontor's vetted
dependencies.

## Workload

Every store sees the same rows:

- **Load:** rows are written in transactions of 16 puts (random 46-byte
  keys, random 128-byte values), each transaction committed on its own.
  Values are random, so compression helps no one (Kontor's are encrypted
  anyway).
- **Point reads:** 10,000 reads of random loaded keys.
- **Scan:** 1,000 consecutive rows.

There are two modes:

- **Durable:** every commit is synced: `fsync` or the store's equivalent
  (SQLite `synchronous=FULL` with WAL, RocksDB `sync` writes, LMDB and
  redb defaults, PostgreSQL defaults, etcd defaults). Kontor runs on
  `FileBlockStore`.
- **Memory:** syncing is off for the other stores (PostgreSQL `fsync=off`,
  etcd `--unsafe-no-fsync`), and Kontor runs on the simulator's in-memory
  disks. This leaves CPU and protocol cost.

Machine: AMD Ryzen AI 7 PRO 350 (16 threads), WD Green SN350 NVMe SSD, Linux 7.2, docker
29 (rootless). Each number is a single run, and the p99s and load rates of
the disk-bound rows are noisy.

## What the rows measure

- Kontor's rows are its engine alone: V1Chacha, 16 KiB pages, two-of-three
  admins. Each commit is signed with a hybrid Ed25519 + ML-DSA-65 key and
  verified, its records are encrypted, and it is acknowledged only after a
  sync. Reads are verified from the tree root, after a rebuild of the
  loaded rows (rebuild time in its own column). "2 mirrors" writes every
  page to two directories on the same disk.
- PostgreSQL inserts each row with a prepared statement (16 round trips a
  transaction). Its disk figure is the table and its index, without the
  WAL.
- etcd writes one Txn of 16 puts per commit. Its reads are linearizable
  (the default), so each goes through the leader. Its disk figure is the
  sum of the three members' databases.

## Results

Measured on one machine, after the engine gained its cache of opened tree
pages (the first run, without it, is summarised under "Before the page
cache"). Durable figures vary by tens of percent between runs, because
the sync dominates them; memory-mode figures are steadier.

### 10000 rows, durable mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 9674 | 1653.9 | 886 | 6153 | 0.8 | 81.0 | 2.1 | - |
| RocksDB | 11895 | 1345.1 | 739 | 4463 | 0.6 | 152.2 | 1.7 | - |
| LMDB | 2842 | 5630.0 | 4693 | 16381 | 0.3 | 20.8 | 2.9 | - |
| redb | 4350 | 3678.2 | 1264 | 6968 | 0.3 | 51.9 | 4.2 | - |
| PostgreSQL 17, 1 node | 13858 | 1154.5 | 1084 | 2313 | 21.5 | 928.6 | 3.0 | - |
| etcd 3.6, 3 nodes | 6134 | 2608.3 | 1728 | 6421 | 161.8 | 2080.0 | 7.5 | - |
| Kontor engine, 1 mirror | 5945 | 2691.3 | 1997 | 7224 | 9.9 | 5344.5 | 28.5 | 0.27 |
| Kontor engine, 2 mirrors | 4213 | 3797.8 | 2315 | 17648 | 10.4 | 5332.6 | 57.0 | 0.26 |

### 100000 rows, durable mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 6356 | 2517.1 | 1047 | 17066 | 2.1 | 131.7 | 20.3 | - |
| RocksDB | 10852 | 1474.4 | 1217 | 6637 | 3.0 | 730.8 | 16.5 | - |
| LMDB | 5049 | 3168.9 | 2257 | 11475 | 0.9 | 79.8 | 26.8 | - |
| redb | 2468 | 6483.4 | 4726 | 33639 | 1.5 | 109.1 | 34.0 | - |
| PostgreSQL 17, 1 node | 6226 | 2569.8 | 1428 | 8707 | 20.5 | 889.7 | 29.1 | - |
| etcd 3.6, 3 nodes | 3795 | 4216.3 | 1987 | 26891 | 190.9 | 2407.3 | 84.1 | - |
| Kontor engine, 1 mirror | 6437 | 2485.8 | 1549 | 7129 | 53.4 | 8292.8 | 283.4 | 3.67 |
| Kontor engine, 2 mirrors | 3625 | 4414.3 | 2530 | 22525 | 73.0 | 10654.3 | 566.8 | 9.35 |

### 10000 rows, memory mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 125807 | 127.2 | 106 | 654 | 1.3 | 332.1 | 2.1 | - |
| RocksDB | 706869 | 22.6 | 18 | 52 | 0.8 | 280.4 | 1.7 | - |
| LMDB | 395824 | 40.4 | 40 | 76 | 0.3 | 25.7 | 2.9 | - |
| redb | 269683 | 59.3 | 47 | 578 | 0.3 | 54.3 | 4.3 | - |
| PostgreSQL 17, 1 node | 18324 | 873.2 | 656 | 2989 | 49.5 | 2546.1 | 3.0 | - |
| etcd 3.6, 3 nodes | 20767 | 770.4 | 608 | 2629 | 415.3 | 2279.0 | 7.5 | - |
| Kontor engine, 1 mirror | 17854 | 896.1 | 857 | 1595 | 12.4 | 6774.0 | 28.5 | 0.29 |
| Kontor engine, 2 mirrors | 17660 | 906.0 | 860 | 1647 | 15.9 | 7011.4 | 57.0 | 0.29 |

### 100000 rows, memory mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 67497 | 237.0 | 150 | 2631 | 2.8 | 182.1 | 20.3 | - |
| RocksDB | 588260 | 27.2 | 27 | 49 | 2.0 | 413.4 | 16.5 | - |
| LMDB | 219744 | 72.8 | 69 | 159 | 0.7 | 78.8 | 26.8 | - |
| redb | 216794 | 73.8 | 68 | 146 | 0.8 | 67.7 | 34.0 | - |
| PostgreSQL 17, 1 node | 18036 | 887.1 | 679 | 3263 | 40.6 | 1434.9 | 29.1 | - |
| etcd 3.6, 3 nodes | 11426 | 1400.3 | 595 | 2836 | 406.5 | 1964.7 | 84.1 | - |
| Kontor engine, 1 mirror | 22790 | 702.1 | 675 | 1123 | 51.8 | 8596.8 | 283.4 | 3.62 |
| Kontor engine, 2 mirrors | 25368 | 630.7 | 608 | 944 | 51.9 | 8705.2 | 566.8 | 3.67 |

## What it shows

**Commits are in the servers' range; the CPU goes to signatures.**
Durable commits take 2.5 to 4.4 ms, against 1.2 to 4.2 ms for the
servers: the sync dominates everyone. Without syncing, a Kontor commit
costs about 630 to 900 us of CPU. That is 30 to 50 times RocksDB, and
close to PostgreSQL and etcd, whose memory-mode commits varied from 450
to 1,400 us across runs (network included). Most of Kontor's is the
hybrid signature and its verification, which the design requires: every
author signs every transaction (D-167).

**Point reads are 10 to 75 us: between PostgreSQL and etcd.** That is
10 to 70 times the embedded engines (0.2 to 2 us), against PostgreSQL's
20 to 50 us and etcd's 160 to 420 us. The engine keeps up to 1,024
verified, decrypted tree pages, so a read fetches, hashes and decrypts
only the pages it misses. At 10,000 rows the whole tree fits and a read
costs 10 to 15 us; at 100,000 rows (about 5,600 tree pages) the internal
pages stay cached and most leaves do not, so a read costs 50 to 75 us.
What remains is the leaf (when missed), decrypting the entry, and
checking it against its author's signed statement through the
commitment tree.

**Scans cost 5 to 11 us per row**, 3 to 10 times PostgreSQL. Each row of
a scan is checked against its own transaction's signed statement, and
with random keys almost every row comes from a different transaction:
one not read before costs a log-page read and a hybrid signature
verification. The engine keeps what 65,536 verified statements per
partition vouch for (about 100 bytes each), so a warm scan skips that;
what remains is decrypting and checking each entry.

**Space is about 10 times the others.** 100,000 rows (17 MB of keys and
values) take 283 MiB on each mirror. Of that:

- 98 MiB are commit frames. Each holds 3.65 KB (mostly the submitter's
  hybrid signature) but takes a whole 16 KiB slot.
- 98 MiB are log pages: one 16 KiB page per transaction, 13.1 KB used
  (the author's signed statement, then 16 entries of about 600 bytes).
- 87 MiB are tree pages. The tree overhead is
covered in `crates/kontor-bench/BENCHMARKS.md`.

**Rebuilds:** 2.7 to 4.4 s for 100,000 rows, two members plus acceptance.

### Before the page cache

The first run, without the cache, measured point reads of 160 to 200 us
(level with etcd) and scans of about 9 us per row: every read fetched,
hashed and decrypted every page from the root to the leaf. Commits and
space were as above.
