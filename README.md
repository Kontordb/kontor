# Kontor

The next-generation database: clients hold the keys and run the queries;
storage nodes store, order, replicate, and verify encrypted data they cannot
read, and stay correct even when some of them are malicious.

This repository is the code. The specification lives in
[Kontordb/spec](https://github.com/Kontordb/spec); commits reference its
decision IDs (`D-n`).

Status: milestone **M0** (foundations, internal), following
[spec doc 13](https://github.com/Kontordb/spec/blob/master/docs/13-m0-plan.md).
Nothing here is usable yet.

## Crates

| Crate | `std`? | Purpose |
|-------|--------|---------|
| `kontor-types` | `no_std` | Newtypes for identifiers, positions, and units (D-71) |
| `kontor-caps` | `no_std` | Capability traits: the only source of authority (D-66, D-109 to D-114) |
| `kontor-exec` | `no_std` | Deterministic single-threaded executor, one per core (D-38, D-114) |
| `kontor-crypto` | `no_std` | Cipher suites: ML-KEM-1024, hybrid Ed25519 + ML-DSA-65 signatures, synthetic-IV AEAD, hashing, key derivation (spec docs 09, 14) |
| `kontor-page` | `no_std` | Page format: header, tree and log page codecs, entries, manifests, verification typestate (spec docs 10, 14 §9; `FORMAT.md`) |
| `kontor-log` | `no_std` | What a storage node and its clients share: verified log state, conflict resolution over blinded IDs, frames, mirrored storage (spec docs 03, 15 §9) |
| `kontor-mls` | `std` | Group key management for a domain's members: OpenMLS with Kontor's cryptography |
| `kontor-node` | `no_std` | Storage node: orders, stores and recovers the logs without holding any key (spec doc 15 §9) |
| `kontor-wire` | `no_std` | Messages between a client and a storage node, and both ends of the exchange (spec doc 15 §9) |
| `kontor-witness` | `no_std` | Witnesses that keep a storage node from showing old or different histories (C2SP protocol; spec doc 03 §2.2) |
| `kontor-ir` | `no_std` | The public query representation, a draft, with its binary and text forms (spec doc 05 §7) |
| `kontor-sql` | `no_std` | Parser for key-value and core relational SQL (spec doc 05, D-199) |
| `kontor-query` | `no_std` | Plans queries with their tables' policies, and runs them on decrypted rows |
| `kontor-client` | `no_std` | Client: keys, encryption, verified reads, deterministic cross-checked rebuilds, subjects and shreds, offline writes, re-keying (spec docs 04, 14, 15 §9) |
| `kontor-kv` | `no_std` | Single-process engine: a client and a storage node in one, with crash recovery (`ENGINE.md`) |
| `kontor-host-std` | `std` | Capabilities on a Unix host: file-backed `BlockStore` with `fsync` durability, OS entropy, system clocks; the composition root's building blocks (D-67) |
| `kontor-server` | `std` | The storage node as a program, reached over TLS 1.3 with a hybrid post-quantum key exchange |
| `kontor-sim` | `std` | Deterministic simulator: seeded schedule, virtual time, fault-injecting disk (D-36) |
| `kontor-bench` | `std` | M0 benchmarks: leaf encoding experiments (Q-10.1) and engine costs (Q-14.1); results in `BENCHMARKS.md` |
| `xtask` | `std` | CI helpers: Defended Rust checks |
| `lints/` (`kontor-lints`) | nightly | `dylint` lint rejecting interior-mutable statics and `thread_local!` everywhere (D-75); run with `cargo dylint --path lints --all` |

Core crates are `#![no_std]`; `cargo xtask no-std` builds them for
`thumbv7em-none-eabi` and `wasm32-unknown-unknown`, where `std` does not
exist.

## Defended Rust

All code follows the Defended Rust discipline
([spec doc 08](https://github.com/Kontordb/spec/blob/master/docs/08-defended-rust.md)):
no ambient authority, `no_std` engine crates, justified `unsafe` only,
vetted dependencies, and no hidden panics. The lint baseline is
`[workspace.lints]` in `Cargo.toml` plus `clippy.toml`; every crate inherits
it.

## Checks

```
cargo fmt --all --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo xtask lints-check
cargo xtask unsafe-check
cargo xtask no-std
cargo deny check
cargo vet
cargo audit
```

Simulation failures print their seed; `Sim::new(seed)` replays the run
exactly.

`bench/baseline/` compares the engine with SQLite, RocksDB, LMDB, redb,
PostgreSQL and etcd on one workload (`BASELINE.md`).

TLA+ models of the commit protocol, page versioning and rebuilds live in
[`tla/`](tla/README.md), with validation of simulator traces against the
commit model; the nightly workflow runs them, along with long simulation
and fuzzing runs.

`unsafe` is denied everywhere except files registered in
[`UNSAFE.md`](UNSAFE.md). Dependencies are vetted with `cargo-vet`
against Kontor's `no-ambient-authority` criterion
(`supply-chain/audits.toml`).

The toolchain is pinned in `rust-toolchain.toml` (D-161).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option (D-41).
