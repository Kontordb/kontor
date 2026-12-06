# kontor-kv engine notes

How the single-process engine (spec doc 13 §4, W6) stores its state and
recovers it. The spec decides what the engine must guarantee; this file
records how M0 does it. The decisions it led to are listed at the end.

## Storage

The engine writes to one or more mirrored `BlockStore`s. Every write goes
to every mirror, and reads try each mirror in turn.

Since M1 W1 (spec doc 15 §9) the engine is split internally into a
`Node`, the storage node (the mirrors, log time, and the ordering and
acceptance checks), and a `Client`, which holds the keys and everything
plaintext: key custody and the key tree, sequence numbers, the offline
queue, what shreds retired, and the caches below. Each holds its own
`LogState`: the control log and each partition's log, resolver, accepted
roots and shreds. It is a function of the verified entries applied, so
the client applies every entry the node appends and reads only its own
copy. An entry that does not extend the log the client has followed is
refused. Manifests and accepted roots are shared between the two copies
while both run in one process. The client asks the node for pages
(`PageSource`) and verifies what it gets.

The client has mirrors of its own (`Mirrors::client`) for its wrapped key
tree, which a storage node never holds. Recovery reads the newest tree a
root in custody opens, and custody keeps every root until recovery has
succeeded, so a failed open never costs the keys. It also refuses, as a
rollback, a log older than the keys held: one that does not record a
re-key whose old keys are already destroyed.

- **Pages** are content-addressed by their page hash (doc 10). A read
  checks the hash. A copy that fails the check, or cannot be found, is
  replaced by appending a good copy from another mirror, and the repair
  is synced: an unsynced repair lost in a crash would leave one copy, and
  the next fault would lose the page. Read faults can be transient (a
  stale read, a bit flipped on the read path), so when every copy fails,
  the copies are read again, up to three times, and then every slot of
  every mirror is searched for a copy the index missed (a stale read
  during the recovery scan can hide one) before the page is declared
  lost (`DataLoss`). A mirror with no copy at all also gets one on the
  first good read: a page recovered from one mirror, its other copy
  unsynced and lost in the crash, is otherwise one fault from loss, and
  the scrub's own read of that copy could be the fault.
- **The newest tree** may have been interrupted by a crash, with a page on
  one mirror only. Recovery copies its pages to every mirror before
  relying on it, and drops the tree if one cannot be read: it is a cache
  of the log, so nothing acknowledged is lost. Saving a page always writes
  it, even if its hash is already indexed.
- **Opened tree pages** are cached by the client, verified and decrypted, up to 4,096
  of them by default (64 MiB of 16 KiB pages; `Engine::set_page_cache`
  changes it). At 100,000 rows, raising it from 1,024 took point reads
  from about 55 to 32 µs. Entries are keyed by the accepted root's hash and the page's hash. A hit
  is checked again against the parent that names it (everything
  verification checks except the hash and decryption), so the cache
  never serves a page where verification would refuse it. The cache is
  emptied when keys are erased (re-keying, completed shreds).
- **Verified transactions** (the signed statement and the decrypted
  records, which reads check leaf entries against and rebuilds fold) are
  cached too, the 4,096 most recently used per partition, and emptied on
  the same occasions. A read checks a leaf record only against what the
  author's statement vouches for (`StatementRecords`: partition, author,
  sequence number, record count and commitment root, made only from a
  verified statement), so those are kept separately, 65,536 per
  partition, and a read that finds one skips the log page and the
  signature. Committing or recovering a transaction caches its
  `StatementRecords` at once, since both just verified the statement.
- **Scans** decrypt and check only the leaf entries inside the range; a
  boundary leaf's other entries are skipped by their key, which the page
  shows once opened. What remains per row is the reader's check the spec
  requires (doc 14 §5): the entry's synthetic-IV decryption under `N_e`
  and its commitment's Merkle path against the statement's root, about
  42,000 instructions, nearly all of a scan's time.
- **Frames** hold engine metadata. A frame is a sequence of page-sized
  slots. Each slot is laid out as follows:

  | Field | Size |
  |-------|------|
  | Magic `KVFR` | 4 |
  | Version (1) | 1 |
  | Kind | 1 |
  | Frame id | 8 (big-endian) |
  | Part, then part count | 2 + 2 |
  | Chunk length | 4 |
  | Chunk, then zero padding | rest |
  | `H(kontor/v1/frame ‖ slot)` checksum | last digest-length bytes |

  Frame ids are sequential. A frame is complete when every one of its
  parts has a valid slot on some mirror.

### Frame kinds

| Kind | Payload |
|------|---------|
| 1 control | A signed control-log entry |
| 2 commit | Partition, log link, signed log manifest, then the log pages (count, then each page with its trailing zeros trimmed) |
| 3 accept | Partition, rebuild manifest, two rebuild signatures |
| 4 key tree | The wrapped key-deletion tree, by version (client's mirrors only) |
| 5 rewrite | As a commit, under a re-key's new keys and manifest |
| 6 recert | Partition, signed re-certification, new rebuild manifest, two signatures |
| 7 tombstone | Page hashes reclaimed (D-121) |
| 8 void | First and last frame ids that recovery discarded |
| 9 checkpoint | The log heads a client has seen (client's mirrors only) |

A client stores a checkpoint before each key tree and after each accepted
tree, not on every commit. Opening always checks the newest one, so a log
that lost acknowledged data is refused even if the caller passes no
checkpoint. A caller that needs the last few commits covered passes its own.

## Commit path

Normal operation is event-sourced. The engine checks an operation, writes
its pages and frame, syncs every mirror, and only then applies the change
in memory.

A commit writes one frame and nothing else: its log pages travel inside
the commit frame, each with its trailing zero padding trimmed, so a
16-row transaction (a 9.7 KB log page and a 3.65 KB manifest) takes one
16 KiB slot instead of two. The store indexes those pages as embedded:
a read fetches only the frame slots a page spans, pads the bytes back to
a page, and checks the page hash as for any page. A slot copy that fails,
or a mirror with none, gets a good copy appended; when every indexed copy
fails, the mirrors are searched for the slot, as for pages (a stale read
during the recovery scan can index a slot where it does not live). The
frame scrub at recovery covers embedded pages with their frame.

A sync succeeds only if each mirror's barrier covers everything appended
to that mirror.

Any I/O error during a write or sync poisons the engine. A poisoned
engine is crash-only: no retry happens in place, and it must be reopened
through recovery (doc 03 §3).

Ordering a transaction runs the storage node's checks, which need no
keys:

1. The submitter's capability.
2. The manifest signature.
3. Every page hash.
4. The author's statement signature, and the author's capability (a
   shred grant for shreds). A self-submitted statement (D-226) has no
   signature of its own: the verified manifest covers it, and either its
   submitter is the author, or it carries the author's original
   submitter statement from before a re-encryption. `Engine::commit`
   and the engine's own admin writes are self-submitted; `prepare` signs
   the statement, for relays and offline queues.
5. The current epoch only (D-126).
6. `(author, seq)` not used before (D-191).
7. Conflicts.

Conflicts are checked only in serializable keyspaces. The read set is
compared with writes after the read version, mapped forward through leaf
lineage.

## Reads

A read as of version `V` uses the latest accepted tree whose end is at or
before `V`, then applies the verified log tail.

Every tree page is reached from an `AcceptedRoot` through
`Page<Verified>`. Each leaf record is verified against its author's
statement. Merged values are verified against the accepted root.

A tail transaction applies only if its write-set verdict is `Applied`.
The verdict comes from the accepted rebuild covering it when there is one
(D-195). Otherwise it is computed the same way a rebuilder computes it.

## Rebuilds

A rebuild folds the log from the latest accepted tree to the head into
new page versions:

- Only changed paths are copied. Leaves are packed to three quarters of a
  page when they split.
- New pages are numbered from the manifest's page counter.
- Leaves only split. They never merge, and empty leaves are kept. A
  leaf's key range therefore only shrinks, and lineage is a list of
  splits.

For each transaction the rebuild records a verdict (D-185). The verdict
is `Applied` only if every one of these holds:

- The declared row IDs equal the records' row IDs.
- Every other declared ID maps forward, under lineage, to the base tree's
  leaf for one of the record keys.
- Every record key's leaf is covered by one of those declared IDs.
- A shred's write set is exactly its tombstone ID.

A transaction with an unreadable record, or a write under a retired
subject generation, gets a mismatch. A mismatched transaction is applied
as a no-op and flagged against its author.

Merged counters are re-sealed deterministically at the rebuild's end
position (D-179, D-188).

Two rebuilds by distinct members must produce identical manifests before
either is accepted (D-116).

## Keys

All keys are leaves of a binary key-deletion tree (D-53):

- blinding keys
- epoch keys
- re-keyed entry and structure keys
- subject key generations

Each node key wraps its children. The root lives only in `Custody`
(device memory, D-118).

Writing the tree follows this order:

1. Custody gets the new root.
2. The wrapped tree is written as a frame and synced.
3. Only then are older roots destroyed.

Deleting a leaf replaces every key on its path, including the root, so
old wrapped copies cannot be opened once the old root is gone.

## Shreds

A shred is a `Shred` transaction by an admin holding a shred grant. Its
write set is the tombstone `PRF(B, tombstone ‖ tag ‖ generation)`.
Writes for the subject after the shred use the next generation.

The shred completes when two conditions hold:

- The accepted tree ends at or after the shred.
- Every unrevoked rebuilder has rebuilt past it.

Completion deletes the generation's secret from the key tree, then
appends a `ShredComplete` control entry.

## Retiring a partition (D-81)

When a table is resealed, its rows are written again into its new
partitions, and an admin retires each old one with a `Retire` control
entry. From that position on the node orders no commit there, whatever
epoch it was built under. Each member that follows the entry destroys the
partition's keys, as a member does after a re-key, and the admin that signs
it renews the domain's recovery slot, so the keys cannot be recovered
either.

## Re-keying (doc 14 §7)

1. Rebuild to the head, so every verdict is recorded.
2. Derive fresh `N'_e` and `S'_e` for every epoch.
3. Re-seal every entry's outer layer. Re-seal the inner subject layer
   too while its secret is live.
4. Repack each transaction under a manifest signed by the re-keyer, and
   chain the new manifests.
5. Rebuild from scratch under the new keys, trusting recorded verdicts.
   Two members cross-check the result. Every old leaf maps to every new
   leaf, so in-flight conflicts err on the side of aborting.
6. A threshold of admins signs the re-certification.

The writes happen in this order:

1. New pages and rewrite frames, synced.
2. The root is rotated and the new keys are staged under re-key number
   `n+1`, synced.
3. The recert frame, which switches the partition over.
4. A tombstone frame for the old pages.
5. The old keys are destroyed.

On recovery, keys a committed re-key superseded are destroyed. Staged keys
of a re-key the log does not record are kept: a node could be hiding it.
Lookups use the keys of the re-key the log records, and the next re-key
replaces the rest.

## Recovery

1. **Scan.** Read every slot of every mirror. Index the valid pages by
   hash, and collect the frame parts. A read that fails with a device
   error is retried, up to three times, before the open fails: a read
   changes nothing, and an open over a long log would otherwise rarely
   finish under a modest rate of transient errors. Positions that look like a
   transient fault are read once more in the same pass: bytes that parse
   as neither page nor frame slot, and bytes this mirror already holds at
   another position (a stale read serves another position's bytes; both
   positions are re-read). A stale read could otherwise hide the only
   surviving slot of a frame abandoned in a crash: recovery would see no
   frame there, reuse the id without voiding it, and the next open would
   find that frame mixing two writes and void every frame after it.
2. **Sequence.** Walk the frames from id 0. Where a void marker's range
   starts, jump past it. Stop at the first missing or incomplete frame.
   If frames exist past that point, they are about to be voided for good,
   so the mirrors are read again (up to three passes, until a pass finds
   nothing new) and every valid slot from any pass counts. A transient
   read fault cannot fake the gap.
3. **Keys.** Open the newest key-tree frame whose root custody still
   holds.
4. **Replay.** Re-verify every frame, with the same checks as the commit
   path. Replay stops at the first frame that fails. That frame and
   everything after it are void: a void marker records the range, and
   later frames are numbered past every id seen, so ids are never reused.
   The rollback check (step 7) runs first, before anything is written: a
   recovery that falls short of the checkpoint must not void what it
   could not read, which may be acknowledged commits.
5. **Scrub.** Copy every frame slot in the sequence, and every page the
   recovered state references, to each mirror lacking a valid copy, then
   sync. Otherwise bit rot would accumulate across recoveries until both
   copies were bad.
6. **Read shreds.** Read the shred records, which needs keys, and clean
   up keys.
7. **Rollback check.** If a checkpoint was given (control head and each
   partition's log head and chain hash), the recovered state must
   contain it. Otherwise open fails with `Rollback` (D-125). This runs
   right after replay, before the void marker of step 4 or the scrub of
   step 5 writes anything; only repair copies of pages may have been
   appended. Transient read faults on both mirrors can hide the newest
   frames, so a caller should reopen a few times before treating
   `Rollback` as an attack: reopening is safe because no frame was
   written.

The commit protocol and recovery are modelled in `tla/SingleNodeCommit.tla`,
and simulator traces of this code are validated against it
(`tla/README.md`).

## Log time

Log time is the median of the readable wall clocks (the node's own and
any witnesses), never below the last log time. Readings more than 5 s
apart are counted as disagreements.

## Decisions

From the spec's decision log, D-216 to D-224:

| Decision | Choice |
|----------|--------|
| D-216 | Engine metadata as checksummed, sequential, multi-slot frames, with void markers. |
| D-217 | Crash-only engine: any I/O error during a commit poisons it until reopened. |
| D-218 | Checkpoint-based rollback detection at open. |
| D-219 | Splits-only trees with kept empty leaves; leaves packed to three quarters on split. |
| D-220 | Control-log entry set and encoding. |
| D-221 | Log time as the median of wall clocks, made monotonic. |
| D-222 | Tombstone ID input `tag ‖ generation`. |
| D-223 | Recovery scrubs frames and referenced pages to every mirror, and repairs are synced. |
| D-224 | Before voiding frames or declaring data lost, recovery and reads re-read the mirrors to rule out transient read faults; the checkpoint is checked before recovery writes anything. |
