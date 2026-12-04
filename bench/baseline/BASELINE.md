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

Measured on a Claude cloud machine (4 cores of an Intel Xeon, 15 GiB, no
swap), at commit `8fe7258`, rather than a shared workstation: earlier
runs on the workstation swung by tens of percent between runs. The
durable tables below are from one run; the memory-mode runs of the same
session agree with the summary under "What it shows".

### 10000 rows, durable mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 42776 | 374.0 | 293 | 2832 | 1.2 | 145.2 | 2.1 | - |
| RocksDB | 102390 | 156.3 | 161 | 222 | 0.5 | 146.6 | 1.7 | - |
| LMDB | 35668 | 448.6 | 453 | 696 | 0.3 | 24.2 | 2.9 | - |
| redb | 30686 | 521.4 | 516 | 893 | 0.4 | 97.2 | 4.2 | - |
| PostgreSQL 17, 1 node | 8975 | 1782.8 | 1720 | 2829 | 83.6 | 1085.1 | 3.0 | - |
| etcd 3.6, 3 nodes | 12818 | 1248.2 | 1187 | 2885 | 607.2 | 2193.1 | 7.5 | - |
| Kontor engine, 1 mirror | 21687 | 737.8 | 695 | 1408 | 9.8 | 5570.4 | 18.7 | 0.21 |
| Kontor engine, 2 mirrors | 15350 | 1042.4 | 982 | 1757 | 9.8 | 5521.2 | 37.4 | 0.20 |

### 100000 rows, durable mode

| store | load, rows/s | commit mean us | p50 | p99 | point read us | scan of 1000 rows us | disk MiB | rebuild s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SQLite (WAL) | 30010 | 533.2 | 326 | 8382 | 2.4 | 152.0 | 20.3 | - |
| RocksDB | 98327 | 162.7 | 157 | 269 | 1.6 | 340.8 | 16.5 | - |
| LMDB | 26283 | 608.8 | 594 | 980 | 0.6 | 44.3 | 26.8 | - |
| redb | 22665 | 705.9 | 699 | 1260 | 1.0 | 95.4 | 34.0 | - |
| PostgreSQL 17, 1 node | 8610 | 1858.2 | 1791 | 2865 | 87.6 | 1488.7 | 29.1 | - |
| etcd 3.6, 3 nodes | 14363 | 1114.0 | 1059 | 2818 | 600.1 | 2631.8 | 84.1 | - |
| Kontor engine, 1 mirror | 21087 | 758.8 | 710 | 1299 | 34.3 | 7099.2 | 185.8 | 3.12 |
| Kontor engine, 2 mirrors | 16087 | 994.6 | 951 | 1626 | 35.6 | 7565.7 | 371.5 | 3.21 |

## What it shows

Kontor's rows have no network hop and the servers' do (until M1), so
against PostgreSQL and etcd the fair reading is "same order or not".

**Commits beat both servers.** A durable commit takes 0.74 to 1.04 ms,
against 1.8 ms for PostgreSQL and 1.1 to 1.2 ms for etcd, and 0.16 to
0.7 ms for the embedded engines. Without syncing, a commit costs about
400 us of CPU, most of it the author's hybrid signature and its
verification (D-167). An author submitting its own transaction signs
once (D-226), which took about 30% off.

**Point reads are 10 to 36 us**, against PostgreSQL's 84 to 88 us and
etcd's 600 us, and 0.3 to 2.4 us for the embedded engines. The engine
keeps up to 4,096 verified, decrypted tree pages (64 MiB of 16 KiB
pages; `Engine::set_page_cache` changes it). At 10,000 rows the whole
tree fits; at 100,000 rows (about 5,600 tree pages) most do, and a read
costs about 35 us. What remains is decrypting the entry and checking it
against its author's signed statement through the commitment tree.

**Scans cost 5.5 to 7.6 us per row**, 4 to 5 times PostgreSQL and 2.5 to
3 times etcd. Nearly all of it is the check doc 14 §5 requires of every
row: the entry's synthetic-IV decryption under `N_e` (about 31,000
instructions: the AEAD, the PRF and two key derivations) and its
commitment's Merkle path against the transaction's root (about 11,000).
Byte-identical speedups of the primitives were tried and gained nothing;
closing this gap would take a spec change, such as trusting the
cross-checked tree for record rows as for merged values, which would
weaken provenance to "two rebuilders agree".

**Space is 6 to 11 times the others.** 100,000 rows (17 MB of keys and
values) take 186 MiB on each mirror:

- 98 MiB are commit frames, one 16 KiB slot per transaction of 16 rows.
  Each carries the manifest (3.65 KB, mostly the submitter's hybrid
  signature) and the transaction's log page, trailing padding trimmed
  (about 9.7 KB: the statement, then 16 entries of about 600 bytes).
- 87 MiB are tree pages. The tree overhead is covered in
  `crates/kontor-bench/BENCHMARKS.md`.

**Rebuilds:** about 3.1 to 3.2 s for 100,000 rows, two members plus
acceptance.

### Earlier runs

On the workstation, before these changes, Kontor measured: durable
commits of 2.5 to 4.4 ms (the workstation's sync is slower than the
cloud machine's), point reads of 50 to 75 us at 100,000 rows with a
1,024-page cache, scans of 8 to 11 us per row, 283 MiB per mirror (log
pages in their own slots, and two signatures per transaction), and
rebuilds of 3.7 to 4.4 s.

### Before the page cache

The first run, without the cache, measured point reads of 160 to 200 us
(level with etcd) and scans of about 9 us per row: every read fetched,
hashed and decrypted every page from the root to the leaf. Commits and
space were as in the earlier runs above.
