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

### 10000 rows, durable mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 8711 | 1836.7 | 904 | 5930 | 0.9 | 79.9 | 2.1 | - |
| RocksDB | 15580 | 1027.0 | 752 | 5166 | 0.5 | 121.7 | 1.7 | - |
| LMDB | 2944 | 5435.3 | 5058 | 12538 | 0.2 | 19.0 | 2.9 | - |
| redb | 4568 | 3502.9 | 1905 | 7474 | 0.4 | 52.9 | 4.2 | - |
| PostgreSQL 17, 1 node | 9125 | 1753.5 | 1240 | 8550 | 22.4 | 897.5 | 3.0 | - |
| etcd 3.6, 3 nodes | 9333 | 1714.4 | 1650 | 4826 | 277.7 | 1978.5 | 7.5 | - |
| Kontor engine, 1 mirror | 2810 | 5693.1 | 1812 | 19750 | 186.5 | 8971.9 | 28.5 | 0.25 |
| Kontor engine, 2 mirrors | 2185 | 7323.6 | 5731 | 18629 | 170.9 | 9022.4 | 57.0 | 0.31 |

### 100000 rows, durable mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 6603 | 2423.2 | 1000 | 16868 | 1.4 | 94.0 | 20.3 | - |
| RocksDB | 19159 | 835.1 | 733 | 2361 | 1.1 | 180.7 | 16.5 | - |
| LMDB | 3800 | 4210.0 | 2478 | 41260 | 0.8 | 70.2 | 26.8 | - |
| redb | 3027 | 5285.2 | 4579 | 10929 | 1.2 | 78.7 | 34.0 | - |
| PostgreSQL 17, 1 node | 7726 | 2070.9 | 1278 | 6383 | 28.5 | 1194.6 | 29.1 | - |
| etcd 3.6, 3 nodes | 3190 | 5014.9 | 2521 | 30969 | 200.5 | 2031.9 | 84.1 | - |
| Kontor engine, 1 mirror | 6453 | 2479.7 | 1679 | 6277 | 159.6 | 9795.0 | 283.4 | 4.36 |
| Kontor engine, 2 mirrors | 3453 | 4634.1 | 2728 | 23453 | 158.2 | 9090.7 | 566.8 | 4.03 |

### 10000 rows, memory mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 195660 | 81.8 | 73 | 395 | 0.8 | 141.6 | 2.1 | - |
| RocksDB | 1215188 | 13.2 | 13 | 19 | 0.5 | 111.1 | 1.7 | - |
| LMDB | 617864 | 25.9 | 24 | 56 | 0.2 | 11.8 | 2.9 | - |
| redb | 336269 | 47.6 | 42 | 105 | 0.2 | 45.1 | 4.3 | - |
| PostgreSQL 17, 1 node | 39048 | 409.8 | 379 | 846 | 23.1 | 804.6 | 3.0 | - |
| etcd 3.6, 3 nodes | 19582 | 817.1 | 642 | 2616 | 275.0 | 1646.0 | 7.5 | - |
| Kontor engine, 1 mirror | 23307 | 686.5 | 663 | 1012 | 160.9 | 8388.6 | 28.5 | 0.22 |
| Kontor engine, 2 mirrors | 23313 | 686.3 | 666 | 939 | 177.9 | 8490.5 | 57.0 | 0.23 |

### 100000 rows, memory mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 28887 | 553.9 | 127 | 6433 | 1.7 | 100.5 | 20.3 | - |
| RocksDB | 957023 | 16.7 | 15 | 35 | 1.1 | 195.1 | 16.5 | - |
| LMDB | 53528 | 298.9 | 146 | 2653 | 0.6 | 43.1 | 26.8 | - |
| redb | 343215 | 46.6 | 46 | 81 | 0.8 | 58.4 | 34.0 | - |
| PostgreSQL 17, 1 node | 24952 | 641.2 | 497 | 2875 | 25.2 | 946.4 | 29.1 | - |
| etcd 3.6, 3 nodes | 18075 | 885.2 | 366 | 1543 | 210.1 | 2270.7 | 84.1 | - |
| Kontor engine, 1 mirror | 21101 | 758.3 | 703 | 1435 | 160.9 | 8983.9 | 283.4 | 2.72 |
| Kontor engine, 2 mirrors | 20599 | 776.7 | 714 | 1465 | 200.4 | 9998.2 | 566.8 | 3.21 |

## What it shows

**Commits are in the servers' range; the CPU goes to signatures.**
Durable commits take 2.5 to 7.3 ms, against 0.8 to 5.4 ms for the others: the
sync dominates everyone. Without syncing, a Kontor commit costs about
700 to 780 us of CPU. That is 50 times RocksDB, but close to PostgreSQL (400 to
640 us, network included) and etcd (820 to 890 us). Most of it is the
hybrid signature and its verification, which the design requires: every
author signs every transaction (D-167).

**Reads are 150 times slower than embedded engines, and level with
etcd.** A point read takes 160 to 200 us, against 0.2 to 1.7 us for the
embedded engines, 22 to 28 us for PostgreSQL and 200 to 280 us for etcd.
The engine caches no pages: every read fetches, hashes and decrypts each
page from the root to the leaf, then decrypts the entry. Caching verified,
decrypted pages would remove most of that, since a page is immutable and
named by its hash. This is the first thing to fix.

**Scans cost about 9 us per row**, 10 times PostgreSQL. This has the same
cause, plus the decryption of each entry.

**Space is about 10 times the others.** 100,000 rows (17 MB of keys and
values) take 283 MiB on each mirror. Of that:

- 98 MiB are commit frames. Each holds a few hundred bytes but takes a
  whole 16 KiB slot.
- 98 MiB are log pages: one 16 KiB page per transaction, less than half
  full.
- 87 MiB are tree pages.

Frames could share slots, or be written alongside the log page they
commit. Log pages are full-size because pages are fixed-size (D-51), and
a 16-row transaction fills less than half of one. The tree overhead is
covered in `crates/kontor-bench/BENCHMARKS.md`.

**Rebuilds:** 2.7 to 4.4 s for 100,000 rows, two members plus acceptance.
