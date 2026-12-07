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
| `kontor` | The library for applications: a device's domain, opened from its directory, and SQL on it. It is also the `kontor` program. |
| `kontor-ffi` | The C ABI and the UniFFI interface, for other languages. |
| `kontor-tls` | The node's TLS 1.3, run in the browser over a WebSocket. |
| `kontor-web` | Kontor in the browser: the same device, on IndexedDB or OPFS, with keys sealed under a passkey. |
| `kontor-server` | The programs: `kontor` and `kontor-server`. |
| `kontor-kv` | The single-process engine: an encrypted, verified key-value store over untrusted block storage, and the tests of the whole system under simulation. |
| `kontor-sim` | The deterministic simulator: seeded capabilities that inject faults. |
| `kontor-bench` | Benchmarks. |

## Where to start

To use Kontor from a Rust program, start with the `kontor` crate. Set the
device up with the `kontor` program (`key`, then `init`, or `apply` and an
admin's `add`), then open its directory:

```rust,ignore
use kontor::{Kontor, Value};

let mut k = Kontor::open("/home/me/.kontor")?;
k.run("BEGIN", &[])?;
k.run("INSERT INTO billing.orders VALUES ($1, $2)", &[Value::Int(7), Value::Text("tea".into())])?;
k.run("COMMIT", &[])?;
let answer = k.run("SELECT id, item FROM billing.orders WHERE id = $1", &[Value::Int(7)])?;
k.close()?;
```

`kontor::Shared` is the same domain on a thread of its own, for programs
whose threads all use it; closing or dropping it waits until the domain is
closed and its last check with the witness done.

One engine at a time has a device's directory: while a domain is open, it
holds a lock on the file `lock` there, and opening the domain again, or
running a `kontor` command on the device, says the device is in use.

Where there is no `kontor` program to run, as on a phone, `kontor::command`
runs its commands in the application: `key`, `init`, `apply`, `add`,
`recover` and the rest, with what they would read from standard input
given as bytes, and what they write returned. A `kontor::Keystore` tells
both where the device's secrets are (its keys, the domain's root keys and
a delegate's keys): files in the device's directory by default, or the
platform's keystore. Below the facade, `kontor_client::database::Database`
runs statements against a `kontor_client::Client` for each domain; the
`kontor` program (`crates/kontor/src/cli.rs`) shows that whole path, from
keys to answers.

## In a browser

`kontor-web` builds, for `wasm32-unknown-unknown`, a module whose
JavaScript API is the device's:

```js
import init, { Device, persist } from "./kontor_web.js";
await init();
if (!(await persist())) warn("this browser may clear Kontor's data");
const device = await Device.load("alice", prf);
await device.command(["key", "--log", "example.com/alice"]);
const db = await device.open();
const answer = await db.run("SELECT id, item FROM billing.orders WHERE id = $1", [7]);
await db.close();
```

- **Keys.** `prf` is the 32-byte output of a passkey's WebAuthn PRF
  extension: `bindings/web/passkey.js` makes the passkey (`enroll`) and
  gets its output (`unlock`). With it, the device's keys are sealed under it and kept;
  without it (`undefined`), they live for the session only, and the
  device must be set up again next time. A device whose keys are sealed
  under a passkey does not load without it.
- **Pages.** In a dedicated worker, pages are kept in the Origin Private
  File System; on a page, in IndexedDB. Run Kontor in a worker where you
  can; `device.release()` lets another worker open the same device.
- **Persistence.** Call `persist()` from a page. If the browser refuses,
  it may clear the device's data when space runs short, with any writes
  made offline that no node has taken yet: tell the person. Safari may clear
  it after seven days without a visit even then; see
  [what browsers keep](browsers.md).
- **The node.** Give it as `<identity>@wss://<host>/<path>`: the node
  takes WebSockets with `kontor-server --websocket <address>`, behind a
  proxy that adds the browser's TLS. Inside, the browser and the node
  speak the node's own TLS, so the proxy sees only ciphertext.
- **Witnesses and logs** are reached over `fetch`, so they must be
  served over HTTPS to an HTTPS page. `kontor-server` allows any origin
  to read what they answer: it is public and signed, but a log on an
  intranet can then be read by any page an insider visits.
- Commands that need files or processes, such as importing from SQLite,
  loading an extension from a file or serving as a delegate, are for the
  `kontor` program.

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

`kontor-ffi` offers the same domain to other languages (D-20, D-61). Values
cross as cells: null, boolean, 64-bit integer, float, text and bytes.
Values of other SQL types come out as their text, and go in as text that
the statement casts, as in `CAST($1 AS DATE)`.

- **Python, Swift and Kotlin** use the UniFFI interface: `Domain.open(dir)`,
  `domain.run(sql, params)` giving an `Answer` of columns, rows of `Cell`s
  and the count of changed rows, and `domain.online()`.
- **Go** uses the C ABI, declared in `crates/kontor-ffi/include/kontor.h`
  and linked from `libkontor_ffi` (static or shared). It follows SQLite's
  shape: `kontor_open`, `kontor_params_*` to bind values, `kontor_run`, and
  `kontor_answer_*` to read the answer cell by cell.

The wrappers for each language are in `bindings/` (its README says how to
build and test them):

```python
import kontor
with kontor.open("/home/me/.kontor") as k:
    k.run("INSERT INTO shop.customers VALUES ($1, $2, $3)", 3, "lin@example.com", "SG")
    print(k.run("SELECT email FROM shop.customers WHERE country = $1", "SG").rows)
```

```go
k, err := kontor.Open("/home/me/.kontor")
if err != nil { return err }
defer k.Close()
a, err := k.Run("SELECT email FROM shop.customers WHERE country = $1", "SG")
```

Kotlin has `Kontor.open(dir).use { k -> k.run(sql, params...) }`, and Swift
`try Kontor.open(dir).run(sql, params...)`. TypeScript and JavaScript come
with the engine for browsers, Node and Deno (W14).
