# Design overview

This page explains how Kontor works: what v0.1.0 (milestone M1) does today
and what later milestones plan. `D-n` refers to the specification's
[decision log](https://github.com/Kontordb/spec/blob/master/docs/decisions.md).

v0.1.0 is a preview. Nobody outside the project has reviewed it, and the
formats will change without a way to migrate.

## The trust model

Kontor splits a database into three roles (D-6):

```text
 +---------------------------+            +---------------------------+
 | Client (trusted)          |  TLS 1.3   | Storage node (untrusted)  |
 |  holds the domain's keys  |<---------->|  stores encrypted pages   |
 |  parses and runs queries  |  signed,   |  orders transactions      |
 |  encrypts and decrypts    |  encrypted |  checks signatures and    |
 |  signs every write        |  data      |  blinded conflicts        |
 |  verifies every read      |            |  holds no keys            |
 +---------------------------+            +---------------------------+
              |
              | signed log head            +---------------------------+
              +--------------------------->| Witness (another machine) |
                cosignature or refusal     |  remembers the newest     |
                                           |  head it has cosigned     |
                                           +---------------------------+
```

- **Clients** are the only place plaintext and keys exist. They run queries
  on rows they have decrypted and verified.
- **Storage nodes** store, order and verify data they cannot read. They
  check what needs no keys: hashes, signatures, epochs, roles and conflicts.
- **Witnesses** cosign log heads that clients have verified, so a node
  cannot show different or older histories unnoticed.

A storage node may be malicious. It can keep everything it was ever sent and
show each client whatever it likes. The aim is that it can deny service but
cannot read data, forge it, or hide or rewrite history without honest clients
noticing
([doc 00](https://github.com/Kontordb/spec/blob/master/docs/00-vision-and-threat-model.md)).

M1 has one storage node. Byzantine fault tolerance across 3f + 1 replicas,
with HotStuff-2 consensus, is planned for M3 (D-4, D-28).

## Domains and nesting

A **domain** is the unit of tenancy: a key hierarchy plus members and
policies for access, recovery and retention (D-21). An organization, a SaaS
customer, a person and a device fleet are all domains. Domains share no
keys, so an access-control bug cannot leak data between them.

Domains nest. A parent has no special access: it reads a child's
partition only after an admin of the child shares that partition's keys with
it (D-22, D-233). A parent may set signed minimum policies, called floors,
which apply once an admin of the child accepts them (D-23, D-48, D-232).

Each domain has a **control log**: signed, hash-chained and in plaintext. It
holds what the node must act on, such as principals, public keys, roles,
partitions, epochs and log time, and no tenant data (D-150).

## Keys and MLS groups

Each device keeps its own key tree in its own storage, never on the node
([doc 16](https://github.com/Kontordb/spec/blob/master/docs/16-review-package.md)
§3):

```text
root key            device memory and a local file only
└─ key tree         binary; each key wraps its children
   └─ per partition:
      ├─ blinding key       keys the identifiers the node compares
      ├─ epoch key E_e      one per epoch, rotated daily
      │   ├─ S_e            structure key: tree pages
      │   └─ N_e            entry key: records
      └─ subject secret     combined with N_e for a data subject's rows
```

Destroying a key replaces every key on its path to the root, then destroys
the old root, so old copies of the tree can no longer be opened (D-53).

A domain's devices form one MLS group (RFC 9420), run through OpenMLS (D-24,
D-234). Epoch keys are random; a device sends them to the group through the
control log, so every device sees key changes in one order (D-235). Epochs
rotate daily and whenever a member is removed (D-44).

Every member's device holds every key of the domain. Access for some
members only needs a child domain (D-240).

Entries are sealed under hourly window keys, `N_e,w = KDF(N_e,
"kontor/v1/window" || w)`, where `w` is the hour of log time the node orders
the transaction in (D-126). An admin can delegate some hours of a partition
to a delegate, so that queries run near the data (D-7): the delegate gets
those hours' keys and the partition's structure keys, never an epoch key,
so it can open entries of its hours only. The control log records each
delegation, and the node refuses a delegate's writes outside it. Members
send a delegate statements they signed (D-86); it runs them as theirs and
keeps an audit trail of what it ran. A delegate's key may be bound to
attested code where the platform has it (D-5), but nothing depends on it.

## Signed writes, verified reads

A transaction is a set of encrypted logical write records, not tree pages
(D-115). Its author signs a statement covering the records' Merkle root, the
blinded read and write sets and the version it read. The submitter signs that
statement together with the manifest of page hashes; an author who submits
its own transaction signs once (D-167, D-226). Before appending, the node
checks the page hashes, signatures, epoch, the author's role and conflicts.

A client verifies everything it reads: each log's hash chain, every
signature, each page's hash, the authenticated decryption, and each record's
commitment against the signed root. In the code these are type states, and
only a verified entry reaches the query engine
([doc 14](https://github.com/Kontordb/spec/blob/master/docs/14-entry-encryption-and-provenance.md)
§9).

The log is authoritative. Members rebuild tree pages from it
deterministically, and a new tree counts only when a second, independent
rebuild produces the same root (D-116).

## Forks, rollbacks and witnesses

One untrusted node can try to show an old history, or different histories to
different clients. Clients defend against this
([doc 03](https://github.com/Kontordb/spec/blob/master/docs/03-storage-integrity-and-resilience.md)
§2.2):

- Each client remembers the newest head it has verified and refuses to go
  back (D-218). New and recovered devices start from a checkpoint (D-125).
- After following the log, a client signs its head and asks a witness to
  cosign it (D-231). The witness signs, or says it knows a longer log
  (withheld commits or a rollback), or that the histories differ (a fork).
- Clients can also compare signed heads with each other.

Witnesses speak the [C2SP](https://c2sp.org/) witness protocol (D-54).
`kontor-server --witness` runs one, and with `--http` serves the protocol
over HTTP. `kontor` can use any C2SP witness by its verifier key and URL,
over HTTP or HTTPS; cosignatures are signed, so the connection need not be
trusted (D-249). `kontor` asks a witness when it opens and when it is done,
and will not start without `--witness` or an explicit `--no-witness`.

Run the witness on a different machine from the node. In M1, cosignatures are
Ed25519; post-quantum cosignatures come later (D-231).

## Transactions

Read-write transactions are strictly serializable; there is no weaker level
(D-13). The node detects conflicts without plaintext
([doc 04](https://github.com/Kontordb/spec/blob/master/docs/04-transactions-consistency-and-sync.md)
§2):

1. The client reads a verified snapshot at version V and runs the
   transaction locally.
2. It sends the encrypted records, a blinded read set and a blinded write
   set (keyed hashes of the rows touched), V and its signature.
3. The node orders the transaction, and aborts it if anything in its read
   set was written after V.

Range scans add the blinded IDs of the leaf pages they covered, to catch
phantoms (D-156). Rebuilders check that
each declared write set matches the rows actually written; a mismatch is a
no-op, attributed to its author (D-185). In M1 a transaction uses one
partition (D-241).

**Offline writes (D-12, D-56, D-170).** A client that cannot reach its node
reads what it kept: its copy of the log, and the pages it read before,
which it checks as it would the node's. A write transaction is prepared as
usual, signed by its author against the version the client saw, and queued
on the device's own storage. On reconnect the client first checks that
the node's log continues its copy, then encrypts each queued write under
the current epoch, signs it again as its submitter, and sends it. The node
orders it like any other, so it aborts if anything it read was written
since: strict serializability holds for everything that commits. Writes
queued longer than 7 days wait for the application, and a device removed
meanwhile no longer holds the keys to send them. Mergeable keyspaces, whose
offline writes always merge, come with the cluster release (D-40).

## Pages and encryption

Pages have a fixed size, a power of two from 4 KiB to 64 KiB, so the node
sees page counts, not record sizes (D-51, D-204). **Log pages** hold a
transaction's envelope (author, sequence number, blinded sets, signatures),
which the node verifies, then encrypted entries padded to fixed size
classes. **Tree pages** are encrypted whole under their epoch's structure
key.

Both use synthetic-IV encryption (D-164): a keyed hash of the associated
data and the plaintext yields a fresh key and IV for every message. Keys and
nonces are never reused, and identical rebuilds give identical bytes. A tree
page's associated data is its full 140-byte header (suite, domain, keyspace,
partition, page number, version, epoch), so pages cannot be swapped,
replayed or moved undetected (D-171).

## Cipher suites and post-quantum cryptography

Every cryptographic structure starts with a 2-byte suite ID, and a suite
fixes every algorithm (D-33, D-93;
[doc 09](https://github.com/Kontordb/spec/blob/master/docs/09-cipher-suites.md)):

| | `0x0001` V1-CHACHA | `0x0002` V1-AES | `0x0003` V1-FIPS |
|---|---|---|---|
| Key encapsulation | ML-KEM-1024 | ML-KEM-1024 | ML-KEM-1024 |
| Signatures | Ed25519 + ML-DSA-65 | Ed25519 + ML-DSA-65 | Ed25519 + ML-DSA-65 |
| Encryption | XChaCha20-Poly1305 | AES-256-GCM-SIV | AES-256-GCM |
| Hash, KDF, PRF | BLAKE3 | BLAKE3 | SHA-384, HKDF, HMAC |

- **Key encapsulation is post-quantum only** (D-31), against "harvest now,
  decrypt later". It has no classical fallback; suite agility is the
  mitigation.
- **Signatures are hybrid** (D-97). Both parts sign the same bytes,
  including the suite ID and a purpose label, and both must verify.
- **Links** use TLS 1.3 with the X25519MLKEM768 key exchange only (D-197).
  Machines identify themselves by Ed25519 raw public keys (D-230).
  Confidentiality does not depend on TLS; it hides who asks for what.
- **MLS** uses `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`. Its messages
  carry ML-DSA-87 only; the control-log entry around each carries the hybrid
  signature (D-234).

`kontor-crypto` implements all three suites; the `kontor` program uses
V1-AES. V1-FIPS uses only NIST-approved algorithms but is FIPS-aligned, not
validated (D-96, D-181). Moving a domain to another suite (D-98) is designed;
v0.1.0 has no command for it.

## SEALED BY partitioning

Read access means holding keys, so the schema states how keys divide the
data (D-46). With `SEALED BY (column)`, each value of the sealed columns is a
partition, made with `CREATE PARTITION OF t FOR (...)`, with its own tree,
keys, log, blinding key and write capability (D-117). With `IN DOMAIN`, a
partition's keys belong to a child domain, and only its members see the rows
(D-240).

Other policies are marked `ADVISORY` or `DELEGATED`; honest clients
enforce them, and a modified client could ignore them.

## Data subjects and crypto-shredding

History is kept forever by default (D-17). Erasure destroys keys instead of
overwriting pages (D-18). `SEALED BY SUBJECT (column) AS kind` gives each
data subject's rows their own secret, combined with the epoch's entry key
(D-247). Forgetting a subject
([doc 16](https://github.com/Kontordb/spec/blob/master/docs/16-review-package.md)
§6):

1. An admin with a shred grant orders a **shred** in the partition's log.
   The node sees a blinded tombstone, not whose rows they are.
2. Reads and rebuilds leave the rows out from that position. The deletion
   is **pending**.
3. Once rebuilds have passed the shred, an admin's device destroys the
   secret through the key-deletion tree and replaces the recovery slot. The
   deletion is then **complete** (D-242). Other devices destroy the secret
   when they follow the log.

Old copies of wrapped keys in history or backups can then no longer be
opened. The [security page](security.md) lists what remains.

## Retention

A table marked `NONCRITICAL RETENTION n DAYS` seals its rows per period of
*n* days, like a data subject (D-82, D-248). When a period ended *n* days
ago, an admin's client rewrites what is still current and shreds the old
period. History is kept *n* to 2*n* days, plus the time until someone runs
the daily upkeep, `kontor tend`. A table can have subjects and retention
together.

## Recovery codes and trustees

Keys exist only on clients, so recovery is designed in (D-10). A random
**recovery key** wraps every key of the domain. Shamir's scheme splits it by
a rule such as "any 2 of 3", which can nest, and each share is sealed with
ML-KEM-1024 to a **holder**: a device, a printed code, a trustee, an escrow
party or the parent domain (D-228).

- `kontor init` prints a 56-digit recovery code. Whoever has it can read
  everything.
- A domain refuses data until enough holders have shown they can open their
  shares, unless an admin chooses a policy without recovery (D-26).
- To recover, holders approve a new device. It becomes an admin and rotates
  every epoch.
- Changing the plan takes an admin, one more holder than recovery, and 72
  hours. Any admin can cancel it (D-128, D-236).

## Crash-only operation

The storage engine is crash-only (D-217). It writes checksummed frames to
every mirror (`--data a --data b`). Any I/O error while writing stops it
until it is reopened. A commit is acknowledged only once its frame is synced
on every mirror. Recovery repairs damaged copies from good ones and discards
what follows the first incomplete frame (D-216, D-223). A log that lost
acknowledged data is refused.

With one node, durability is bounded by one machine. Replication and erasure
coding are planned for M3 (D-52).

## Engineering approach

- **Defended Rust**
  ([doc 08](https://github.com/Kontordb/spec/blob/master/docs/08-defended-rust.md)):
  every effect (disk, network, clocks, randomness) comes through a passed
  capability (D-66). Engine crates are `no_std`, `unsafe` is denied outside
  files registered in `UNSAFE.md`, and core crates have no hidden panics.
- **Deterministic simulation** (D-36): the system runs under a seeded
  simulator with faulty disks, breaking links and crashes. Each change must
  pass 9,000 seeds, and a failure replays from its seed (D-227). A test
  covers each way a node can cheat: forging, withholding, replaying, forking
  and rolling back.
- **TLA+** (D-37): models of the commit protocol, page versioning, rebuilds,
  and the client, node and witness are model checked, and simulator traces
  are validated against the commit and client-node models. Model checking
  found a flaw in shredding (D-192). The checks are bounded and take
  signatures and hashes to be unbreakable.
- **Fuzzing** of the page decoders on each change, and of the page, wire and
  query decoders nightly.

## What comes later

| Milestone | Adds |
|-----------|------|
| M2 (1.0) | Document, graph, time-series and vector models; client bindings; more platforms; delegation; tentative offline writes; external anchoring; frozen formats; a full external security audit |
| M3 | Clusters with Byzantine fault tolerance, erasure coding, mergeable keyspaces, peer-to-peer sync |
| M4 | Geo-distribution and oblivious reads |

[Doc 07](https://github.com/Kontordb/spec/blob/master/docs/07-phasing-and-milestones.md)
has the full plan.
