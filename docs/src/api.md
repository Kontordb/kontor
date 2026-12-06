# API documentation

Kontor is written in Rust. Every public item of every crate is documented;
the build fails if one is not. The interfaces are not stable before 1.0
(milestone M2): expect them to change.

## Building the reference

From a checkout of the repository:

```text
cargo doc --workspace --no-deps --open
```

The CI builds the same reference, and this book, on every change.

## The crates

Each crate's own documentation says which parts of the
[specification](https://github.com/Kontordb/spec) it implements.

| Crate | What it is |
|-------|------------|
| `kontor-types` | Newtypes for identifiers, positions, and units. |
| `kontor-caps` | Capability traits: the only way code gets authority, such as the clock, entropy, storage or the network. |
| `kontor-crypto` | Cipher suites: key encapsulation, hybrid signatures, synthetic-IV AEAD, hashing, and key derivation. |
| `kontor-page` | The page format: header, tree and log pages, entries, manifests, and the typestate that marks a page as verified. |
| `kontor-log` | The verified logs that a storage node and its clients share, and the checks that need no keys. |
| `kontor-witness` | Witnesses that keep a storage node from showing different or older histories (C2SP tlog-witness). |
| `kontor-wire` | Messages between a client and a storage node, and both ends of the exchange. |
| `kontor-node` | The storage node: it orders, stores and recovers the logs without holding any key. |
| `kontor-ir` | The query representation, with its binary and text forms. Draft. |
| `kontor-sql` | The SQL front end, compiled to the query representation. |
| `kontor-query` | Plans and runs queries over rows that a client has decrypted. |
| `kontor-ext` | Runs WebAssembly extensions with capabilities, fuel and memory limits. |
| `kontor-client` | The client: keys, encryption, verified reads, rebuilds and re-keying against an untrusted storage node, and the database on top. |
| `kontor-mls` | Group key management for a domain's members: MLS (RFC 9420) through OpenMLS, with Kontor's own cryptography. |
| `kontor-exec` | A deterministic single-threaded executor. |
| `kontor-host-std` | The capabilities on an operating system: files, entropy, clocks, TLS links, and HTTP. |
| `kontor-server` | The programs: `kontor` and `kontor-server`. |
| `kontor-kv` | The single-process engine: an encrypted, verified key-value store over untrusted block storage, and the tests of the whole system under simulation. |
| `kontor-sim` | The deterministic simulator: seeded capabilities that inject faults. |
| `kontor-bench` | Benchmarks. |

## Where to start

To embed Kontor in a Rust program, start with
`kontor_client::database::Database`. It runs SQL statements, already parsed
by `kontor_sql::parse`, against a `kontor_client::Client` for each domain.
The `kontor` program in `crates/kontor-server/src/bin/kontor.rs` shows the
whole path, from keys to answers, in about 800 lines.

## The query representation

Every query language compiles to one public representation, the IR, written
as S-expressions. `kontor_sql::parse(sql)?.to_string()` shows it:

```text
SELECT id FROM a.b WHERE x > 1
(select (scan a.b b) (filter (> x 1)) (project (id id)))
```

Each statement has exactly one binary form, deterministic CBOR (D-84),
described by `crates/kontor-ir/ir.cddl`, and the text form above, which
converts to it and back without loss (D-87). Decoders refuse every other
encoding. The IR is specified in
[spec doc 05](https://github.com/Kontordb/spec/blob/master/docs/05-query-and-ir.md)
§7; SQL, SQL/JSON and SQL/PGQ all compile to it.

**Versions (D-85).** IR 1 is the first version with compatibility
guarantees. A statement travels and is stored as
`(kontor-ir <version> <statement>)`, through `kontor_ir::version::Versioned`.
A build reads its own version and the two before it. Talking to an older
peer, `Versioned::for_peer` writes in the newest version both read, and
fails with `IrError::Unsupported` if the statement needs a form that
version lacks, rather than letting the peer misread it.

**Builders.** `kontor_ir::build` makes statements in Rust, with the trees
SQL makes:

```rust
use kontor_ir::build::{col, val};
use kontor_ir::{Query, Statement, Table};

let s = Statement::Select(
    Query::scan(Table::new("billing", "orders"), "o")
        .filter(col("amount").greater(val(100)))
        .project([("id", col("id"))]),
);
```

**Signed statements (D-86).** `SignedIr` signs a versioned statement with
the author's hybrid key, for a delegate or validator to check before it runs
it; `SignedIr::hash` is what the audit log records.

**Extensions (D-34, D-35, D-39).** `extension::sign_extension` signs a
module as its author; `Statement::CreateExtension` stores it; and
`Client::approve_extension` records an admin's approval. `kontor-ext` runs
modules: its crate documentation is the interface a module implements.
`Database::set_limits` sets fuel and memory for each call, and
`Database::set_fetch` gives triggers a way to reach the hosts they may.

**Delegation (D-7, D-126).** `Client::delegate` gives a delegate the keys
of some hours of a partition, sealed to its KEM key, and records the
delegation in the control log; `Client::end_delegation` ends it early and
rotates the epoch. The delegate takes the keys with
`Client::receive_delegation`. On a delegate, `Database::answer` takes what
a member sent with `delegation::ask`, checks the member's signature, runs
the statement for that member, and returns the answer for
`delegation::read_answer` and what it ran, for its audit trail.

## Other languages

Libraries for Python, TypeScript and JavaScript, Swift, Kotlin and Go come
together in M2, once the wire protocol and the IR are frozen.
