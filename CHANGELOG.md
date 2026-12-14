# Changelog

Decision IDs (`D-n`) refer to the specification,
[Kontordb/spec](https://github.com/Kontordb/spec).

## [1.0.0-rc.1] - 2026-12-07

The first release candidate: milestone M2, the full first release
([spec doc 17](https://github.com/Kontordb/spec/blob/master/docs/17-m2-plan.md)).
Its formats are frozen: the node's, the witness's and a device's files,
the wire, and the IR, as the golden files hold them, are read by every
later build. AI agents attacked it before the release (D-243); nobody
outside the project has reviewed it, and **1.0.0 waits for an external
security audit** (D-101, D-251). Release candidates are on GitHub only,
signed with the project's minisign key (`release/minisign.pub`).

### Added

- Constraints and schema changes: `DEFAULT`, `UNIQUE` and `REFERENCES`
  (foreign keys with `NO ACTION`, `CASCADE` and `SET NULL`), `CREATE UNIQUE
  INDEX`, `ON CONFLICT ... DO NOTHING | DO UPDATE`, `RETURNING`, `INSERT`
  without a column list and `DEFAULT VALUES`, `CREATE VIEW`, `ALTER TABLE`
  (adding, dropping and renaming columns, renaming tables, defaults and
  `DROP NOT NULL`), `DROP VIEW`, `DROP INDEX`, `DROP POLICY`, `DROP
  KEYSPACE`, and `IF [NOT] EXISTS`.
- The `JSON` type (SQL:2023), kept as PostgreSQL's `jsonb` keeps it, with
  `IS JSON`, `JSON()`, `JSON_SCALAR`, `JSON_SERIALIZE`, `JSON_OBJECT`,
  `JSON_ARRAY`, `JSON_ARRAYAGG`, `JSON_OBJECTAGG`, and PostgreSQL's `->` and
  `->>`. The differential tests generate JSON for PostgreSQL too.
- SQL/JSON path queries: `JSON_EXISTS`, `JSON_VALUE` and `JSON_QUERY`, with
  `PASSING`, `RETURNING`, wrappers, quotes, `ON EMPTY` and `ON ERROR`, over
  the SQL/JSON path language in lax and strict modes, with filters,
  arithmetic and the item methods of SQL:2023, those of dates and times
  among them (`.datetime()` without a template, `.date()`, `.time()`,
  `.time_tz()`, `.timestamp()`, `.timestamp_tz()`). Paths are read and
  printed as PostgreSQL 17 reads and prints them, and the differential tests
  generate them.
- Indexes over expressions, such as paths into JSON: `CREATE [UNIQUE] INDEX
  ... (JSON_VALUE(doc, '$.sku'), (CAST(doc ->> 'n' AS INT)))`. A query that
  compares the same expression with a value reads only the index's range.
  The IR's `create-index` takes expressions; a column is its name, as
  before.
- `JSON_TABLE`, with `FOR ORDINALITY`, value, query and `EXISTS` columns,
  `NESTED` paths, `PASSING` and `ON ERROR`. It can use the columns before
  it in `FROM` (after a comma, `CROSS JOIN`, `JOIN ... ON` or `LEFT JOIN
  ... ON TRUE`). The differential tests generate it for PostgreSQL.
- Property graphs (SQL/PGQ): `CREATE PROPERTY GRAPH` over tables, with
  labels, properties, keys, and edges' ends given or found from foreign
  keys; `DROP PROPERTY GRAPH`; and `GRAPH_TABLE` with `MATCH` over path
  patterns in both directions or either, label expressions, element and
  pattern `WHERE`, edges repeated up to 16 times, and the `WALK`, `TRAIL`,
  `ACYCLIC` and `SIMPLE` path modes. A pattern becomes a union of joins over
  the graph's tables, read with their policies. The differential tests
  generate patterns over a graph of five tables and compare them with the
  same patterns written as joins for PostgreSQL.
- Time buckets (W5): PostgreSQL's `date_bin` and TimescaleDB's
  `time_bucket`, of times and of integers, and gap filling with
  `time_bucket_gapfill`, `locf` and `interpolate`. The differential tests
  compare them with PostgreSQL, gap filling as the same query written with
  `generate_series` and windows.
- Time series (W5): `CREATE TABLE ... TIME SERIES (column) EVERY length
  [KEEP length]` keeps rows in chunks of time, by the first key column. With
  `KEEP`, each chunk is sealed for itself, and `kontor tend` deletes the
  chunks that are older than the table keeps, with their index entries, and
  shreds them. `kontor tend` packs the rows of closed chunks into compressed
  column pages (deltas of deltas, XOR floats, dictionaries, bitmaps), which
  reads and writes see through.
- IR 1 (W7, D-84 to D-87): statements travel and are stored with their
  version as `(kontor-ir <version> <statement>)`; builds read their own
  version and the two before, and negotiate down to an older peer's,
  failing explicitly on forms it lacks; `SignedIr` for delegates and
  validators, with the hash the audit log records; typed builders in
  `kontor_ir::build`; the `ir` fuzz target covers versioned statements
  and runs in CI. Schema statements are now stored with their version.
- Offline writes (W8, D-12, D-56, D-170): a client that cannot reach its
  node reads its kept copy of the log and pages, and queues write
  transactions as tentative, signed and stored on the device;
  `Client::submit_tentative` sends them on reconnect under the current
  epoch, where they commit or abort like any late write; a 7-day window
  and `Client::resolve_tentative` for older ones; `Database::work_offline`
  for SQL; `kontor` works offline on its own, with `queued` and `resolve`.
- A library for applications (W12, D-20, D-61). The new crate `kontor`
  opens the domain of a device that the `kontor` program set up, from its
  directory, and runs statements with parameters (`$1`, `$2` and so on),
  transactions included: `Kontor` on the thread that opened it, `Shared` on
  a thread of its own that any thread can use. Offline, it reads what the
  device kept and queues writes, as the program does. The new crate
  `kontor-ffi` offers it to other languages: a UniFFI interface (`Domain`,
  `Cell`, `Answer`) for Python, Swift and Kotlin, and a C ABI
  (`include/kontor.h`, in SQLite's shape) for Go. The `kontor` program
  moved into the `kontor` crate; `kontor-server` still builds it.
- Setting a device up from an application (W14): `kontor::command` runs the
  program's commands in-process on a thread of its own, with their input
  and output as bytes, and `kontor::Keystore` puts the device's secrets
  where the platform keeps secrets instead of in files
  (`Kontor::open_with`, `Shared::open_with`).
- `kontor-tls` (W14): the link's TLS 1.3 in pure Rust, for the browser,
  where AWS-LC does not build. It speaks to the node exactly as the native
  client does: X25519MLKEM768 only, Ed25519 raw public keys, no
  certificates, no resumption; ChaCha20-Poly1305 or AES-128-GCM. It holds
  no socket, so a WebSocket can carry its bytes (P-57). Tests handshake
  with the node's own TLS over TCP for each suite, and check that the node
  dialed and the clients a node accepts are enforced.
- `kontor-web` (W14): the engine in the browser (D-88 to D-92). The same
  device as the program's, on a host of what a browser offers: pages in
  OPFS through synchronous access handles in a worker, or in IndexedDB
  elsewhere, synced in one transaction that must commit before a page
  counts as durable; keys sealed with ChaCha20-Poly1305 under a key that
  HKDF derives from a passkey's WebAuthn PRF output, or, without one, held
  in memory for the session and never written; the node reached through a
  WebSocket that carries the node's own TLS; witnesses and logs over
  `fetch`; `persist()` asks for persistent storage and says whether it was
  granted. JavaScript gets `Device.load`, `command`, `open`, `Domain.run`
  and `close`. The device's commands now run on any `kontor::Host`.
- Releases (W15): an SBOM (CycloneDX) for the programs and the library,
  a minisign signature of `SHA256SUMS` by the project's key, builds with
  their paths mapped so that they are reproducible, and a job that builds
  the Linux programs twice and refuses to publish unless they match.
- Golden files (W15): a whole domain as `1.0.0-rc.1` writes it (the
  node's pages, the witness's heads, a device's directory), a client's
  session on the wire, and statements in the IR's binary form. Every later
  build must open the domain and answer as recorded, answer the session's
  requests byte for byte, and read the statements, or fail its tests.
- Links say which version of Kontor's protocol they speak (W15): clients
  offer `kontor/1` as a TLS application protocol, and a node refuses a
  client that offers no version it speaks. Builds before this one offer
  none, so they cannot reach a node of this one.
- Witnesses and logs over HTTP allow any origin to read their answers
  (CORS), so that a page can reach them (W14).
- `kontor-server --websocket <address>` (W14): a node also takes links from
  browsers, as WebSockets whose binary messages carry the same TLS. The
  upgrade grants nothing; the clients a node accepts and the limits on
  connections are the same. Tests run `kontor-tls` through it.
- Windows and Linux on ARM64 (W14). The capabilities on an operating
  system build on Windows: positioned reads and writes, `ProcessPrng` for
  randomness, and files that take their directory's access list. The CI
  tests the workspace on Windows and on Linux ARM64 on every push, and on
  macOS too. Releases carry the programs and `libkontor_ffi` for Linux on
  x86_64 and ARM64, macOS on ARM64 and Windows on x86_64.
- Bindings for Python, Go, Kotlin and Swift (W13, D-20, D-61), in
  `bindings/`: thin wrappers over `kontor-ffi`, each running the same
  walkthrough against a real node in the CI's new `bindings` job.
  `bindings/generate.sh` builds the library and generates the UniFFI code.
- Extensions (W10, D-34, D-35, D-39): WebAssembly modules compute
  functions in queries, policies, checks and index keys, and run as
  triggers after rows change. They run in an interpreter (wasmi) that is
  the same on every platform, with fuel and memory limits, each call in an
  instance of its own. An extension is signed by its author, stored with
  the tables, and runs only once as many admins as re-certification needs
  have approved its hash in the control log (`Client::approve_extension`,
  `withdraw_extension`). By default it only computes; a trigger may also
  read other keyspaces, write, and reach hosts, each as granted. SQL gains
  `CREATE EXTENSION`, `CREATE FUNCTION ... LANGUAGE WASM`, `CREATE TRIGGER`
  and their `DROP`s, and calls `keyspace.function(...)`; the IR gains their
  forms. `kontor extension` and `kontor approve` do it from the command
  line. New crate `kontor-ext`.
- Delegation (W9, D-7, D-86, D-126): entries are sealed under hourly
  window keys `N_e,w`, and the log manifest names the window; nodes refuse a
  transaction built for another hour, and clients build it again. Admins
  delegate windows of a partition to a principal with the delegate role
  (`Client::delegate`, `Client::end_delegation`, recorded in the control
  log, optionally bound to an attested enclave); the delegate receives only
  those windows' keys (`Client::receive_delegation`) and reads rows written
  in them, with every other row reading as absent. Nodes accept a
  delegate's writes only within its delegation. `Database::answer` runs
  statements that members signed, for them, and reports what it ran for
  the audit trail. `kontor offer`, `add delegate`, `delegate`, `accept`,
  `serve` and `sql --delegate` do it from the command line. The log manifest
  and record addresses gain the window: a format change.
- Anchoring in tiled transparency logs (W11, D-16, D-54): `kontor-server
  --anchor` runs a C2SP tlog-tiles log with witness cosigning; `kontor
  tend --anchor` publishes the domain's head there and checks inclusion and
  consistency proofs read from the tiles; `Client::anchor` and
  `Client::check_anchor` do the same for applications.
- HNSW indexes of vectors (W6): `CREATE INDEX ... USING hnsw (v
  vector_l2_ops)` with pgvector's operator classes and `m` and
  `ef_construction`, a graph stored in the table's partition. A query of
  one table that orders by the index's distance with a `LIMIT` sorts the
  graph's candidates exactly instead of reading every row.
- Vectors (W6): `VECTOR(n)` of 32-bit floats as pgvector has them, with
  the distance operators `<->`, `<=>`, `<#>` and `<+>`, their functions,
  `vector_dims`, `vector_norm`, `l2_normalize` and element-wise arithmetic.
  The differential tests compare them with pgvector, whose image the CI's
  PostgreSQL now runs.
- A scan narrows by what the query says of a column equal to it in the same
  conjunction (`a.id = b.id AND a.id = 3` narrows both), and a query that
  reads one range of a table twice loads it once.
- Resealing (D-81): `SEAL table BY (columns)` and `SEAL table BY SUBJECT
  (column)` change how a table with rows is sealed. `kontor reseal`, or
  `kontor tend`, moves its rows to their new partitions, then retires the
  old ones with a new `Retire` control entry, after which the node takes
  no writes there and members destroy their keys.
- Scalar functions of text, numbers, dates and times, arrays and bytes:
  `substring`, `position`, `trim`, `replace`, `left`, `right`, `lpad`,
  `split_part`, `concat`, `round`, `trunc`, `ceil`, `floor`, `power`, `sqrt`,
  `exp`, `ln`, `log`, the trigonometric functions, `nullif`, `greatest`,
  `least`, `extract`, `date_part`, `date_trunc`, `make_date`, the array
  functions, `encode`, `decode` and others, with the syntax SQL gives some of
  them. The differential tests cover them against PostgreSQL. Math of floats
  uses `libm`, a port of musl's C library.
- `kontor --help` and `kontor-server --help` (or `-h`) print how to use them.
  A mistake in the options now points there.
- `kontor import` loads rows into a table, from CSV (as PostgreSQL's
  `COPY ... CSV HEADER` writes it; `\N` is null too) or from a table of an
  SQLite file, through the `sqlite3` program.
- A book in `docs/`: why Kontor exists, for developers, for security and
  compliance, and for investors and partners; status and roadmap; a
  walkthrough; migration; SQL, command-line and API references; and a design
  overview. The CI builds it and the API reference, with warnings as errors.
- A first brand in `brand/`: a logo (a merchant's mark shaped like a K, and a
  wax seal), colours, type and voice, two alternative logo concepts, two
  mascot sketches with a brief for an illustrator, a one-page product sheet,
  and `make.py`, which draws them all. The docs book and the README use the logo.
- SQL types (1.0, workstream W1 of spec doc 17): `SMALLINT`, `DECIMAL(p, s)`
  of up to 38 digits, `DOUBLE PRECISION`, `VARCHAR(n)`, `CHAR(n)`, `DATE`,
  `TIME`, `TIMESTAMP`, `TIMESTAMPTZ`, `INTERVAL` and arrays, with their
  literals, `CAST` and `::`, arithmetic on numbers, dates and intervals, and
  `ARRAY[...]` and `a[i]`. Values print as PostgreSQL prints them. Keys of
  every new type except intervals and arrays sort by value, so ranges over
  them read only the rows they need.
- More of SQL's query forms (W2): `WITH` and `WITH RECURSIVE`; `RIGHT` and
  `FULL` joins, `USING` and `NATURAL`; column names after an alias;
  `INTERSECT` and `EXCEPT`, with or without `ALL`; `NULLS FIRST` and
  `NULLS LAST`; `FETCH FIRST n ROWS ONLY` and `LIMIT ALL`; `IS [NOT] DISTINCT
  FROM`, `IS TRUE`, `IS FALSE` and `IS UNKNOWN`; `ILIKE` and `LIKE ... ESCAPE`.
- Aggregates `avg`, `bool_and`, `bool_or`, `every`, `string_agg`, `array_agg`,
  and the variances and standard deviations; `DISTINCT`, `ORDER BY` and
  `FILTER (WHERE ...)` in any aggregate. Window functions with `OVER`:
  `row_number`, `rank`, `dense_rank`, `percent_rank`, `cume_dist`, `ntile`,
  `lag`, `lead`, `first_value`, `last_value`, `nth_value` and every
  aggregate, with `PARTITION BY`, `ORDER BY` and `ROWS`, `RANGE` or `GROUPS`
  frames.
- Differential tests (`crates/kontor-query/tests/differential.rs`) generate
  rows and queries and compare Kontor's answers with PostgreSQL's and
  SQLite's, on every push and with a new seed each night.

### Fixed

- On Windows, a witness could not keep what it had seen: after replacing
  its file it opened its directory to flush it, which Windows refuses. It
  now flushes the directory only where the system can.
- On Windows, a log of anchored heads did not start: it opened its file to
  append and then cut off any entry left half written, and Windows refuses
  to cut a file opened only to append. It now opens the file to write.
- The import test no longer expects the rows from SQLite where `sqlite3`
  is missing and they were never imported, as on Windows runners.
- `serde_json` 1.0.157, for RUSTSEC-2026-0649, RUSTSEC-2026-0650 (deeply
  nested input could overflow the stack) and RUSTSEC-2026-0659; it reaches
  the library through OpenMLS's storage, and the tests. `serde` 1.0.229 was
  yanked: 1.0.230.
- A queued offline write whose answer was lost, sent again, was reported
  aborted: the client looked for it in a log it had not followed. It now
  follows the log first (found by `tla/OfflineSubmission.tla`).
- Discarding a queued write that had been sent reported it discarded even
  when the node had ordered it, or could still order it from a request
  held up in the network. The client now records that a write was sent
  before sending it, and discards such a write by ordering a replacement
  under the same transaction number; if the node had ordered the write,
  the client reports it committed. `Client::queue` refuses a transaction
  that writes nothing.
- Revoking a delegate, or narrowing its delegation, left it keys that
  opened rows written afterwards, until the next daily rotation. Both now
  start a new epoch of each partition concerned, before the change is
  signed, as ending a delegation already did (found by
  `tla/Delegation.tla`).
- `cargo xtask unsafe-check` reads attributes over as many lines as they
  take. An `#![expect(unsafe_code, ...)]` split across lines went unseen.
- `kontor forget` takes a data subject named by a UUID. It tried only text
  and integers, so such a subject seemed to have no rows.

Found by a red-team review of M2 (agents, not an audit), each confirmed by
a test that failed first:

- **Delegated statements** are signed with their parameters, for one
  domain and one delegate, with a time and a nonce: a delegate refuses
  one that is stale, early, or seen before. A statement's values could be
  changed, and it could be replayed or sent to another delegate.
- **Offline writes.** A node could steer a writer's clock, and so its
  window: the client now refuses a node whose time is more than 10
  minutes from its own. A refused write that the log held was reported
  aborted; it is now reported committed. Queued writes are sealed on the
  device, each under a key of its own that is dropped once the write is
  settled; they were kept in plaintext.
- **Delegates** relay only a member's mergeable writes, not their own.
- **Extensions.** A host given as `https:evil.com/x://good.example` passed
  the grant check; URLs are now read strictly. A module could make the
  host allocate a length it chose before it was checked. Cascades of
  foreign keys skip no triggers. Results are the same on every client:
  growing memory past the limit fails the call rather than giving -1, and
  fuel no longer depends on earlier calls. The triggers a statement fires
  ask the host at most 10,000 times. A trigger's extension must be of its
  table's keyspace, and a dropped extension cannot come back as it was. A
  statement given up on while its trigger waits for a host leaves no
  transaction open.
- **Anchoring.** A device compares every head of its domain that the log
  took since its last check, whichever device anchored it; `--anchor`
  needs a witness to cosign the log; a witness named twice counts once.
- **Releases** are built only from tags on `master`; the signing key is a
  secret of a `release` environment that only the publishing job sees;
  the reproducibility check compares what is shipped; the SBOM tool is
  pinned; actions are pinned by commit.
- **The library.** A UniFFI keystore that fails gives an error rather than
  aborting. Closing a shared domain waits until it is closed and its last
  check with the witness is done. One engine at a time has a device's
  directory, the library or the `kontor` program: a second says the
  device is in use.
- **The browser.** Secrets are saved before the pages written after them;
  two stores over one storage no longer write over each other; a device
  loads its pages from where it kept them; sealed secrets are bound to
  their device; and a device sealed under a passkey does not load without
  it.

### Known limits

- On Windows, the tests that call the host from a WebAssembly extension end
  in an access violation inside `wasmi` in debug builds, with any stack
  size. Release builds pass every test, and CI tests Windows in release.
  The cause is not yet known (spec doc 18, open points).

### Changed

- Index names are unique in their keyspace, not only in their table, so
  that `DROP INDEX keyspace.name` names one.
- `RETURNING`, `DEFAULT`, `REFERENCES`, `UNIQUE`, `FOREIGN` and `CONSTRAINT`
  are reserved words.
- In a `LIKE` pattern a backslash makes the next character plain, as in
  PostgreSQL, so `'\%'` matches a percent sign.
- The workflows use actions that run on Node.js 24: `actions/checkout@v7`,
  `actions/setup-java@v6`, `actions/upload-artifact@v7` and
  `taiki-e/cache-cargo-install-action@v3`.

## [0.1.0] - 2026-12-05

The first preview: milestone M1, a secure single storage node
([spec doc 15](https://github.com/Kontordb/spec/blob/master/docs/15-m1-plan.md)).
**Do not trust it with data you need.** Nobody outside the project has
reviewed it, and the formats will change without a way to migrate.

### What it does

- **`kontor`**, a client program for one person: it sets up a domain with a
  printed recovery code, runs SQL, erases data subjects, does the daily
  upkeep, adds and removes devices and people, and recovers on a new device.
- **`kontor-server`**, a storage node that stores, orders and verifies data
  it cannot read, or a witness that notices when a node hides or rewrites
  history. A witness also speaks the C2SP protocol over HTTP, and `kontor`
  can use any C2SP witness, over HTTP or HTTPS (D-249).
- **Encryption on the client.** Pages are sealed with keys only the domain's
  members hold. Key exchange is ML-KEM-1024; signatures are hybrid Ed25519
  and ML-DSA-65; links are TLS 1.3 with X25519MLKEM768 only.
- **SQL** over encrypted partitions: keyspaces, tables, policies, secondary
  indexes, sealed columns and data subjects.
- **Erasure.** A data subject's rows are sealed with its own secret and can
  be shredded; subjects have kinds and types (D-247). Tables can forget their
  history after a retention period, with or without data subjects (D-82,
  D-248).
- **Groups and recovery.** Members share keys through an MLS group. A
  domain's keys can be recovered from Shamir shares held by devices, codes,
  trustees or a parent domain.
- **Audited reads** under one-time passes that only the domain can trace
  (D-229).
- **Assurance.** A deterministic fault simulation (9,000 seeds gate each
  change), TLA+ models with frame-level trace validation, fuzzing, and a
  test for each way a node can cheat.

### Security review

There has been no human security review (D-243). In its place:

- Four AI agents attacked the code as a lying node, through keys and
  recovery, through erasure, and over the network. Others tried to disprove
  each finding with tests. 15 confirmed findings are fixed, each with a test
  that reproduced it first; 3 are recorded as limits (spec doc 15 §9.16).
- AI agents reviewed the riskiest dependencies, again with a skeptic for
  each finding. Six findings are fixed: among them, builds no longer take
  cryptography installed on the build machine, ML-KEM and ML-DSA run their
  portable code, and MLS groups no longer depend on members' clocks. These
  are reviews, not audits; see `supply-chain/agent-reviews.md`. Most dependencies remain recorded
  exemptions in `supply-chain/config.toml`, not audits.

### Known limits

See spec doc 15 §9 and doc 16. Among them: one storage node, no
replication yet; every member's device holds every key of the domain; the
node's clock bounds recovery delays, checked against the device's.

### Binaries

`kontor-v0.1.0-x86_64-linux.tar.gz` holds `kontor` and `kontor-server` for
Linux on x86_64, built by GitHub Actions on Ubuntu 24.04 from this tag.
`SHA256SUMS` has its checksum.
