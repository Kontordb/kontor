# Status and roadmap

## Today: v0.1.0, milestone M1

Kontor v0.1.0 is a preview of milestone M1, *a secure single node*. It works
end to end, and the [walkthrough](walkthrough.md) shows every part of it
running.

**It does:**

- one untrusted storage node, with mirrors on several disks, that cannot
  read, forge, hide or roll back data;
- witnesses, Kontor's own or any that speak the C2SP protocol over HTTP or
  HTTPS;
- domains with members who join and leave through MLS groups, and keys that
  change when they leave;
- SQL: a strict subset of SQL:2023, with joins, grouping, subqueries,
  indexes, partitions with their own keys, and strictly serializable
  transactions;
- erasure of a data subject's rows, and retention periods, by destroying
  keys;
- recovery codes;
- post-quantum key exchange and signatures, alongside classical ones;
- import from CSV and SQLite;
- Linux and macOS, from the command line and from Rust.

**How it is checked:** simulation of Byzantine nodes that forge, withhold,
replay and fork; a TLA+ model of the commit protocol, checked with TLC, with
traces of the simulator checked against it every night; fuzzing; Rust under
strict rules (no panics, no unchecked arithmetic, no ambient authority); and
agent reviews of the riskiest dependencies.

**Its limits:**

- **Nobody outside the project has reviewed it.** There has been no
  third-party security audit yet.
- **Formats will change** without a way to migrate data.
- **One storage node.** It detects a node that cheats, but cannot outvote
  one. Availability depends on that node.
- **The interfaces are the `kontor` program and Rust.** There are no
  libraries for other languages yet.
- **Five column types**, and no JSON, graph, time-series or vector data.

## Next

The milestones come from
[spec doc 07](https://github.com/Kontordb/spec/blob/master/docs/07-phasing-and-milestones.md).

**M2, multi-model and reach: Kontor 1.0.**
Documents and JSON, graph queries (SQL/PGQ), time series and vectors.
Libraries for Python, TypeScript and JavaScript, Swift, Kotlin and Go. Linux,
macOS, Windows, iOS, Android and the browser (WASM). Offline writes that sync
later. Delegation of scoped access. WASM extensions. The on-disk format, the
wire protocol and the IR frozen, with compatibility guarantees. It ends with
a full external security audit of the cryptography, the protocols and the
implementation.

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
