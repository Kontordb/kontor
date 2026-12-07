<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/logo/lockup-dark.svg">
  <img src="brand/logo/lockup.svg" alt="Kontor" width="320">
</picture>

# Kontor

The next-generation database: clients hold the keys and run the queries;
storage nodes store, order, replicate, and verify encrypted data they cannot
read, and stay correct even when some of them are malicious.

This repository is the code. The specification lives in
[Kontordb/spec](https://github.com/Kontordb/spec); commits reference its
decision IDs (`D-n`).

Status: **v1.0.0-rc.1**, milestone **M2** (the full first release, as a release
candidate), following
[spec doc 17](https://github.com/Kontordb/spec/blob/master/docs/17-m2-plan.md).
Its formats are frozen: what it writes, every later build reads. **1.0.0 waits
for an external security audit;** until then, nobody outside the project has
reviewed it.

## Documentation

The book in [`docs/`](docs/src/SUMMARY.md) explains why Kontor exists and
what it promises, walks through a whole setup, and covers migration, SQL, the
programs and the design. Build it with `mdbook build docs`, or read the
Markdown on GitHub. `cargo doc --workspace --no-deps --open` builds the API
reference.

## Trying it

`kontor` is a client for one person, `kontor-server` a storage node or a witness.
The witness notices when the node hides or rewrites history, so it should be on
another machine.

```
cargo build --release -p kontor-server
export PATH=$PWD/target/release:$PATH
kontor key --dir me --log example.com/me
```

This prints what the two others need to know about you:

```
kontor-server --listen 127.0.0.1:7001 --key node.key --data a --data b --client <identity>
kontor-server --listen 127.0.0.1:7002 --key witness.key --data heads \
              --witness example.com/witness --client <identity> --log <log>
```

Each says its own identity and address:

```
kontor init --dir me --node <identity>@127.0.0.1:7001 \
            --witness example.com/witness=<identity>@127.0.0.1:7002
kontor sql --dir me
```

A witness that someone else runs will do too, if it speaks the C2SP protocol
and knows your log: `--witness <its verifier key>@https://...`. Start
`kontor-server --witness` with `--http <address>` to offer yours that way.

`init` prints a recovery code. Keep it: it is the only way back if `me` is lost,
and whoever has it can read everything. Run `kontor tend` daily.

To add a device or a person, they run `kontor key` and `kontor apply`, the node
and the witness let them in, and you run `kontor add`.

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
| `kontor-client` | `no_std` | Client: keys, encryption, verified reads, deterministic cross-checked rebuilds, subjects and shreds, transactions signed offline and sent later, re-keying (spec docs 04, 14, 15 §9) |
| `kontor-kv` | `no_std` | Single-process engine: a client and a storage node in one, with crash recovery (`ENGINE.md`) |
| `kontor-host-std` | `std` | Capabilities on a Unix host: file-backed `BlockStore` with `fsync` durability, OS entropy, system clocks; the composition root's building blocks (D-67) |
| `kontor-server` | `std` | The programs: `kontor-server`, reached over TLS 1.3 with a hybrid post-quantum key exchange, and `kontor` |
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
