# For security and compliance

This page is for CISOs, data protection officers and auditors. It says what
Kontor protects against, what it does not, and how far the current release
has been checked. It describes mechanisms, not legal compliance. The
[design overview](design.md) explains how the parts work, and `D-n` refers to
the specification's
[decision log](https://github.com/Kontordb/spec/blob/master/docs/decisions.md).

## Current status

1.0.0-rc.1 is a release candidate of milestone M2
([spec doc 17](https://github.com/Kontordb/spec/blob/master/docs/17-m2-plan.md)).
**Until 1.0.0, do not trust it with data you cannot afford to lose or
expose.**

- **Nobody outside the project has reviewed it.** There has been no human
  security review and no third-party audit (D-243).
- A full external security audit of the cryptography, protocols and
  implementation, including the post-quantum library, comes before 1.0.0;
  until then releases stay candidates (D-101, D-251). What it is asked to
  look at is in spec docs
  [16](https://github.com/Kontordb/spec/blob/master/docs/16-review-package.md)
  and [18](https://github.com/Kontordb/spec/blob/master/docs/18-review-package-m2.md).
- The on-disk format, the wire protocol and the query representation are
  frozen: every later 1.x build reads what 1.0.0-rc.1 writes (D-64).
- There is one storage node and no replication. Durability is bounded by
  one machine and its mirrored disks.

In place of a human review, four AI agents attacked the code: as a lying
node, through keys and recovery, through erasure, and over the network
(D-243). Four more tried to disprove each of their 19 findings with tests.
18 held; 15 are fixed, each with a test that reproduced it first, and 3 are
recorded as limits (doc 15 §9.16). These are agent reviews, not audits.

## Threat model

Kontor assumes the storage node is hostile. It may keep everything it was
ever sent and show each client whatever it likes
([doc 00](https://github.com/Kontordb/spec/blob/master/docs/00-vision-and-threat-model.md),
[doc 16](https://github.com/Kontordb/spec/blob/master/docs/16-review-package.md)).
Keys and plaintext exist only on member devices.

| An attacker who owns | Can | Cannot |
|----------------------|-----|--------|
| The storage node | Read its disks and memory; run modified code; keep old ciphertext forever; refuse service; delete data; withhold commits; leave out read receipts; delay time-based steps | Read data or keys; forge or alter data; add members or change policies; roll back or fork history without clients noticing; change read receipts after logging them |
| The network | Observe, drop, delay, replay and inject traffic; see who connects, when and how much | Read or alter data; impersonate a node or client; record traffic now to decrypt with a quantum computer later |
| The hosting provider | All of the above, for the machines it hosts | The same, as long as client devices and at least one witness run elsewhere |

- **Signatures stop forgery.** Every write carries a hybrid signature, and
  clients verify everything they read (D-14, D-32). Membership and policy
  changes are control-log entries signed by an admin.
- **Witnesses expose forks and rollbacks.** Clients refuse a history older
  than one they have seen, and a witness cosigns only a head that extends
  what it cosigned before. If one party controls the node and every witness,
  that check is gone, so run a witness on another machine, ideally with
  another provider. Clients can also compare signed heads directly
  ([doc 03](https://github.com/Kontordb/spec/blob/master/docs/03-storage-integrity-and-resilience.md)
  §2.2).
- **Withholding is detected, not prevented.** A node that drops commits or
  answers shows up as missing data or a failure, never as an older state
  accepted as current (doc 15 §5).
- **Links** use TLS 1.3 with the X25519MLKEM768 key exchange only, and
  machines identify each other by pinned keys (D-197, D-230).
- **Clocks.** Recovery-plan delays and retention use the node's clock,
  checked against the device's where the client has one. A node can then
  hold these steps back, but not bring them forward by more than an hour
  (D-237, D-244).

People are in the threat model too. A removed member keeps the keys it had,
and can read new writes until each partition's epoch rotates if the node
lets it. A stolen device or recovery code exposes what its keys open; a
device keeps its root key in a file only its owner can read, with no
keychain or secure element yet (doc 16 §3). A modified client can ignore
policies that keys do not enforce.

## Non-goals and accepted leakage

Stating these plainly is part of the design (doc 00 §3.2):

- **Denial of service** by the node operator cannot be prevented. With one
  node in M1, it cannot even be mitigated by replication. Nor are the
  services that anyone may reach protected from it by Kontor itself: an
  anchor log takes entries from anyone (`POST /add`; it cannot forge one,
  as devices check each entry's signature, but it can grow the log), and
  a node's WebSocket port counts its 64 connections per address, which
  behind a proxy is the proxy's. Put such services behind the access
  control and rate limits of the network they serve. A node, or the proxy
  in front of it, can also make a browser hold up to 256 MiB for one
  message.
- **Rolling back a device's storage**, by someone who can write it, is not
  detected on the device: as with files on a computer restored from a
  backup, a browser profile put back to an older state opens with the
  older keys and queued writes. The log's freshness checks still catch a
  node that rolls back.
- **A compromised client device** exposes what its keys protect. Timing
  side channels of query execution on the device are out of scope; key
  handling is written to run in constant time (D-43).
- **Data already read** cannot be un-read, by a removed member or by anyone
  who copied keys or plaintext before a deletion (D-119).
- **A single node gives no Byzantine fault tolerance**, though tampering,
  rollbacks and forks are still detected.

The storage node sees metadata. Kontor pads entries to size classes and
pages to a fixed size, but the node still learns:

| The node sees | Notes |
|---------------|-------|
| Domains and their activity | Each domain has a stable, random, opaque ID, so activity links over time (D-47) |
| Sizes | Page counts and each transaction's size class |
| Timing | When transactions and reads happen |
| Access patterns | Which pages are fetched. Reads under one pass link together. Oblivious reads are planned for M4 (D-172) |
| Transaction shape | Author ID, and how many rows each transaction reads and writes |
| Conflicts | Which blinded identifiers conflict, and how often the same blinded row is touched; equal values in a unique column within a partition |
| Who connects | Machine identities and addresses |
| The control log | In plaintext: principals and their public keys, roles, partitions, epochs, and the recovery plan with its holders' public keys |

## Delegation

A delegate runs statements for members near the data (D-7). It holds the
partition's blinding and structure keys and the entry keys of the hours it
was given, never an epoch key, so it cannot derive the key of any other
hour (D-126). What it learns:

| A delegate sees | Notes |
|-----------------|-------|
| Rows written in its hours | Except rows sealed by a data subject, and merged counters, which are under the epoch's key |
| The key set | Index keys and separators of the partition's trees, over all history (doc 14 §2) |
| Write timing | Each row's last-write and provenance positions |
| The statements it runs | And who signed them |

Rows written outside its hours read as absent, never as an older value.
Until a rebuild records their verdicts, it takes the write sets of
transactions it cannot open on trust. The node takes its writes only in
the hours of a delegation that allows writing. A delegation reaches no
further than the epoch it was given in; ending one early rotates the epoch,
so its keys open nothing written after. The audit trail of what a delegate
ran is kept by the delegate, so it is only as honest as the delegate. A
delegate keeps what it read (D-119). Binding its key to attested code is
optional and depends on the host's attestation checks (D-5).

## Extensions

An extension (D-34) runs in the client, where the plaintext is, so the
domain decides which ones run: each is signed by its author and runs only
once as many admins as re-certification needs approved it in the control
log, which records who approved what (D-35). The approval covers the
module, its author, its name and its grants together, and a client checks
the author's signature again before it runs one.

It runs in an interpreter, not as native code: each call has its own
instance, fuel and memory limits, and no clock, randomness, files or
network. By default it only computes (D-39). A trigger may be granted
reading other keyspaces, with the keys of the principal whose write fired
it and no others; writing, as that principal, in the same transaction; and
reaching named hosts. An extension can still leak what it is given to a
host it may reach, or compute wrong answers: approval is a decision to
trust its author with the rows it sees. Triggers run in the writer's
client, so they are not access control: a member can write with a client
that runs none.

## What a breach of the node yields

An attacker who copies everything on the node gets encrypted pages and log
entries, the plaintext control log, the metadata above, recovery shares
sealed with ML-KEM-1024 to their holders, keys wrapped under the recovery
key, and read receipts keyed by passes only the domain can trace.

No key on the node opens tenant data: key trees stay on devices. But the
attacker can keep old ciphertext and old recovery slots, which matters for
erasure below.

## Erasure and retention

**History is kept forever by default** (D-17). Erasure works by destroying
keys, which makes every copy unreadable, including backups and archived
pages (D-18, D-53).

A table declared with `SEALED BY SUBJECT (column) AS kind` gives each data
subject its own secret. `kontor forget <kind> <subject>` erases one. The
deletion is **pending** at once: honest clients no longer return the rows.
It is **complete** once an admin's device has destroyed the secret and
replaced the recovery slot (D-242). Other devices destroy it when they next
follow the log. A subject has a kind, so erasing patient 42 does not touch
staff member 42 (D-247).

Erasure has limits. These can still bring shredded data back (doc 16 §6):

| Who has | and | can |
|---------|-----|-----|
| Enough recovery holders' keys to satisfy the plan | an old recovery slot that the node kept although told to erase it | read the data |
| A device that has been offline since the shred | its own keys | read it until it follows the log |
| A domain the partition was shared with | the keys it was sent | read it, until it destroys them |
| Anyone who copied the secret or the plaintext before | — | read it |

The specification limits the first row to printed recovery codes (D-152). In
1.0.0-rc.1 **no holder's keys rotate**, so it applies to every holder until a new
recovery plan with new holder keys is set. Two more residues: primary-key and
indexed values stay in older tree pages until the partition is re-keyed
(doc 14 §10), and keyed hashes of subject values may survive in archived
copies, testable only by a key holder (D-122).

**Retention.** A table marked `NONCRITICAL RETENTION n DAYS` seals its rows
per period of *n* days. When a period ended *n* days ago, an admin's client
moves what is still current forward and shreds the old period. Data is
therefore kept for *n* to 2*n* days, plus the time until someone runs the
daily upkeep, `kontor tend` (D-82, D-248). A table can combine data subjects
and retention. A parent domain's policy floor may require longer retention
(D-23).

## Audit log

The audit log records everything, reads included, always; it cannot be
turned off (D-15). Entries are encrypted to the domain.

- **Writes and changes** are signed log entries: transactions, membership,
  keys, policies, shreds and their completion.
- **Reads** are logged by the node, which records a receipt for every page
  and log frame it serves, in batches that the witnesses cosign with the log
  (D-238).
- **Passes.** Readers can connect with one-time passes that an admin issues
  in batches. The node checks that a pass is valid, not whose it is; the
  domain's auditor can look that up (D-229).
- **Review.** `Client::audit` re-reads the log from the start and lists
  every control entry, transaction and read. It fails if the node shows
  anything other than what the client saw before. The `kontor` program has
  no audit command yet.

Limits (doc 15 §9.10): a node can leave out receipts, though it cannot
change them later. A crash can lose up to a minute of receipts. Re-reading
data a client already holds leaves no trace. If only one member asks for
passes in a batch, the node can tell whose they are.

**Anchoring (D-16, D-54).** Off by default. With `kontor tend --anchor`, the
domain publishes its log's signed head as an entry of a C2SP tiled
transparency log, which `kontor-server --anchor` runs and witnesses cosign.
The device reads the tiles itself and checks that the log's checkpoint holds
the head (an RFC 9162 inclusion proof) and extends the checkpoint it kept
from the time before (a consistency proof): a log that dropped or rewrote
entries is caught. Each time, the device also checks every head of its
domain that the log took since, whichever device anchored it, against its
own log: a node that shows two devices two histories is caught once both
have anchored. A witness must cosign the log's checkpoints
(`--anchor-witness`), since the log alone could show each device a tree of
its own. With several witnesses and a quorum smaller than all of them, two
trees can each gather a quorum if `2 × quorum − witnesses` of them cosign
both.

## Post-quantum readiness

| Use | Algorithm | Classical part |
|-----|-----------|----------------|
| Key encapsulation (recovery shares, keys shared between domains, MLS) | ML-KEM-1024 | None (D-31) |
| Signatures on writes, control entries, roots | Ed25519 + ML-DSA-65, both must verify | Ed25519 (D-97) |
| MLS group messages | ML-DSA-87 | None; the control entry around each has the hybrid signature (D-234) |
| TLS key exchange | X25519MLKEM768 | X25519 (D-197) |
| TLS machine identity | Ed25519 | Classical only (D-230) |
| Witness cosignatures, signed log heads | Ed25519 | Classical only; ML-DSA-44 comes later (D-231) |
| Encryption, hashing | 256-bit AEADs, BLAKE3 or SHA-384 | Adequate against quantum attackers |

Key encapsulation has no classical component, so a flaw in ML-KEM would
have no fallback. Versioned cipher suites are the mitigation (D-33), and
doc 16 asks reviewers whether it should be hybrid. The V1-FIPS suite, for
regulated organizations, uses only NIST-approved algorithms but is
**FIPS-aligned, not validated**: no Kontor build holds a CMVP certificate
(D-96, D-181).

## Supply chain

- **Pinned.** The Rust toolchain is an exact version (D-161). The
  cryptography crates are pinned to exact versions, `Cargo.lock` fixes every
  other dependency, and CI and release builds use it.
- **cargo-vet.** Core crates require `safe-to-deploy` and Kontor's own
  `no-ambient-authority` criterion for every dependency (D-69). Audits are
  imported from Mozilla, Google, the Bytecode Alliance, Zcash and ISRG; none
  of them certifies `no-ambient-authority`. **Most dependencies remain
  recorded exemptions**: an unaudited backlog, not an approval. Nobody at
  Kontor has reviewed their code.
- **cargo-deny** refuses yanked crates, licenses outside a short list,
  duplicate versions, wildcard requirements, and unknown registries or git
  sources. **cargo-audit** checks RustSec advisories on every change.
- **Agent reviews.** On 2026-12-05 three AI agents reviewed the riskiest
  dependencies, and two others tried to disprove each finding. Six findings
  are fixed. Among them: builds no longer pick up an
  AWS-LC installed on the build machine, ML-KEM and ML-DSA run their
  portable code, and MLS groups no longer depend on members' clocks. These
  are agent reviews, not audits; see `supply-chain/agent-reviews.md` in the
  code repository.
- **Releases.** From 1.0.0-rc.1, each release has programs and the library
  for Linux (x86_64 and ARM64), macOS (ARM64) and Windows (x86_64), built
  by GitHub Actions; a CycloneDX SBOM of each; a `SHA256SUMS` file of them
  all; and its minisign signature, `SHA256SUMS.minisig`, by the project's
  key (`release/minisign.pub` in the code repository). Builds map their
  paths to fixed ones, and the release waits until the Linux programs,
  built twice in two directories, are the same bytes
  ([doc 06](https://github.com/Kontordb/spec/blob/master/docs/06-engineering-and-correctness.md)
  §6). Releases before 1.0.0-rc.1 had checksums only.

## Recovery and its risks

The recovery key is split among holders: devices, printed codes, trustees,
escrow parties or the parent domain (D-228). Whoever gathers enough shares
can read everything; for a person's domain, by default, the printed code
alone is enough (D-25).
Changing the plan takes an admin, one more holder than recovery does, and
72 hours (D-128, D-236).

Known limits (doc 16 §5): holders must check for themselves whose device is
asking. Shares are not verifiable, so a compromised admin device could store
a slot that does not work; practise a recovery from time to time. Kontor
records plan changes but cannot notify anyone; programs must show them.
