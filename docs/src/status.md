# Status and roadmap

## Today: 1.0.0-rc.1, milestone M2

Kontor 1.0.0-rc.1 is the first release candidate of milestone M2, *multi-model
and reach*. Releases stay candidates until an external security audit is
done; only then is one tagged 1.0.0.

**It does everything v0.1.0 did, and:**

- JSON documents, graph queries (SQL/PGQ), time series with buckets and gap
  filling, and vectors with HNSW indexes, all in SQL;
- offline writes: a device queues writes while its node cannot be reached
  and sends them later, each committing or aborting exactly as if sent late;
- delegation: a partition's hours handed to a delegate, such as a service
  in an enclave, which reads and writes only in them;
- WebAssembly extensions: functions, index keys and triggers, approved by
  admins and run deterministically under fuel and memory limits;
- anchoring of a domain's history in a transparency log, cosigned by
  witnesses;
- libraries for Rust, C, Python, Go, Kotlin, Swift and JavaScript (in the
  browser), with keys in the platform's keystore or under a passkey;
- Linux (x86_64 and ARM64), macOS, Windows, iOS, Android and the browser;
- a frozen on-disk format, wire protocol and IR: data written by 1.0.0-rc.1
  is read by every later 1.x build, and the wire's version is negotiated;
- signed, reproducible releases with an SBOM.

**How it is checked**, beyond what v0.1.0 had: differential tests against
PostgreSQL and SQLite for every query form; TLA+ models of offline
submission and of delegation, each found faults in the client that are
now fixed, and seeded simulations of both whose traces are checked against
the models; golden files of 1.0.0-rc.1's formats; CI on every platform on
every push; and AI red-team rounds on each new design (not audits).

**Its limits:**

- **Nobody outside the project has reviewed it.** The external audit that
  1.0.0 waits for has not happened.
- **One storage node**, as before. It detects a node that cheats, but cannot
  outvote one.
- **Browsers may delete a device whole**, with the writes it queued: see
  [what browsers keep](browsers.md). Safari does after seven days without
  a visit.
- **Packages** are on GitHub releases only, not on public registries.
- **On Windows, debug builds of extensions crash.** The tests that call
  the host from an extension end in an access violation inside `wasmi`,
  the WebAssembly interpreter, when built for debugging; release builds,
  which the packages are, pass them, and Windows is tested in release.
  The cause is not yet known.

## Next

The milestones come from
[spec doc 07](https://github.com/Kontordb/spec/blob/master/docs/07-phasing-and-milestones.md).

**Kontor 1.0.0.** The release candidates become 1.0.0 after a full
external security audit of the cryptography, the protocols and the
implementation, and fixes for what it finds.

**M3, cluster.**
Many storage nodes, Byzantine fault tolerant through HotStuff-2 consensus,
with erasure coding and self-healing across nodes. Peer-to-peer sync and
mergeable (CRDT) keyspaces.

**M4, geo.**
Data placed by region, with residency constraints.

## Ideas

**A workbench.** A desktop or browser application to browse and query
Kontor, as MySQL Workbench does for MySQL. In Kontor it would itself be a
device that holds keys, so it could show what no other database tool can:
which node and witness confirmed each answer, who can read each table, which
subjects were erased, and what the node really stores. It needs the stable
client interface of M2. Before then, an interactive `kontor shell` would
cover much of it for developers.
