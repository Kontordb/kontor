# TLA+ models (spec doc 13 W7, D-37)

Model checking with TLC: every behaviour within small bounds is explored,
so these are bounded checks, not proofs. Two things keep them honest:

- **Rejected rules.** Each model also runs with an earlier or tempting
  rule that the design rejects, and that run must fail the invariant the
  rule change protects. A model that cannot fail checks nothing.
- **Trace validation.** Runs of the real engine under the simulator are
  checked against `SingleNodeCommit`, step by step, so the model and the
  code cannot drift apart unnoticed.

| Model | Config | Checks | Expected |
|-------|--------|--------|----------|
| `SingleNodeCommit.tla` | `MCSingleNodeCommit.cfg` | Frames over two mirrors, multi-slot, with crashes keeping any subset of unsynced slots, I/O errors (poisoning, failed opens retried), crashes losing the in-flight commit's log pages (the engine now embeds them in the commit frame, so that case no longer arises, but the model keeps it), and bit rot or misdirected writes on one mirror. Acknowledged commits survive (`AckedApplied`); discarded writes never come back (`NoResurrection`); no frame mixes slots of two writes (`NoGarble`); each partition's log is gap-free (`Contiguous`). | Pass: 3.7 M distinct states |
| | `MCSingleNodeCommit_reuse.cfg` | Same, numbering new frames from the end of the recovered sequence instead of writing a void marker past every id seen | Fails `NoGarble`: a partial frame left by a crash merges with a later write that reuses its id |
| `PageVersioning.tla` | `MCPageVersioning.cfg` | Content-addressed pages, path copying, retained versions, re-keying, reclamation with tombstones (D-121), purge, rot and repair. Retained versions stay readable (`RetainedReadable`); purged pages stay gone (`PurgedStayGone`). | Pass: 7.6 M distinct states (about 8 minutes) |
| | `MCPageVersioning_live.cfg` | Reclaiming any unreachable page while its keys are live | Fails `RetainedReadable`: a later write reproduces the reclaimed page, which is tombstoned |
| | `MCPageVersioning_repair.cfg` | Repair copying a page whatever its tombstone | Fails `PurgedStayGone` |
| `Rebuild.tla` | `MCRebuild.cfg` | Doc 14 rebuilds, cross-checked accept, shreds (copied from the spec repository, where it found D-192) | Pass |
| `ClientNode.tla` | `MCClientNode.cfg` | Two clients, a witness, and a node that can show any client anything next. Entries are authentic and appear once; histories that the witness confirmed agree (`Agreement`) and have all that was confirmed to others before (`Fresh`). | Pass: 2.8 M distinct states |
| | `MCClientNode_author.cfg`, `_replay.cfg` | Clients that do not check who signed an entry, or whether they have seen it | Fail `Authentic`, `Once` |
| | `MCClientNode_proof.cfg` | A witness that signs any history that is long enough | Fails `Agreement` |
| | `MCClientNode_unasked.cfg` | What clients know without asking a witness | Fails `AgreementUnasked` |

## Trace validation

`crates/kontor-kv/tests/sim.rs` wraps each mirror's block store and records
what the engine writes: each new frame (id, kind, slot count, and for a
void marker the range it discards), each slot appended to each mirror,
and each sync that succeeds on every mirror. The scenario adds
acknowledged commits, failures that poison the engine, crashes, and the
heads each recovery reaches.

`SingleNodeCommitTrace.tla` replays a trace as steps of
`SingleNodeCommit`. Each event must be reproduced exactly: a frame's id
must be the spec's next id, a void marker's range must be the one the
spec's scan computes, recovered heads must be the spec's. Only what the
simulator cannot observe is left open: which unsynced slots reached the
disk before a crash, and opens that fail and are retried.

```
KONTOR_SIM_SEEDS=8 KONTOR_SIM_TRACE_DIR=/tmp/traces \
  cargo test --release -p kontor-kv --test sim --test messages
tla/check-traces.sh tla2tools.jar /tmp/traces
```

A trace of 80 simulated steps (about 450 events, several crashes) checks
in seconds; TLC finds exactly one matching behaviour. The scan in the model
indexes slots by frame, and recovery binds it with `\E` so TLC computes it
once per step: written as plain `LET` definitions over every slot seen, it
was recomputed at each use, and once commit frames grew to two slots some
traces took over an hour. A failing
trace reports how many events matched before the first it could not.

`crates/kontor-kv/tests/messages/byzantine.rs` does the same for `ClientNode`:
two real clients and a real witness face a node that keeps several histories
and switches between them at random. The trace has every entry a client
followed, and every request to the witness with the status it answered.
`ClientNodeTrace.tla` has to give the same answers.

What it has caught so far:

- **A deviation the simulation passed.** With the engine mutated to sync
  only the first mirror, seeds 0 and 1 still passed the simulation (one
  mirror sufficed under their faults), and trace validation rejected seed
  0 at its fourth event, where the engine began a second frame before the
  first was synced on both mirrors.
- **Recorder and model gaps,** fixed: scrub copies after a crash
  mistaken for frame writes, scrub copies modelled as unsynced when the
  engine syncs them, and (found by the nightly run) a crash that keeps an
  unsynced commit frame but loses a log page it needs, which the engine
  rightly voids and the model had not allowed.

Frame-level traces also made the engine bugs below easy to diagnose (the
simulation found them; the trace showed what the engine wrote):

- Recovery voided an acknowledged commit when a transient read fault on
  each mirror hid one of its pages in the same pass, because the void
  marker was written before the checkpoint check. Now the checkpoint is
  checked first, and page reads are retried before data is declared lost.
- Read repairs were not synced, so a crash could undo one and leave a
  single copy.
- A page of an unacknowledged commit recovered from one mirror (the
  other's copy unsynced and lost in the crash) had a single copy until
  the scrub, whose own read could rot it. The first good read now copies
  a page to every mirror that has none. The model's scrub reads cannot
  fault, so it could not show this.
- A stale read during the recovery scan could hide a page's only good
  copy from the index. A read that finds no copy now searches the
  mirrors before declaring the page lost.

## Running

```
tla/check-models.sh tla2tools.jar
```

The nightly workflow runs both scripts with TLC v1.8.0, pinned by its SHA-256. Upstream re-publishes that pre-release, so the workflow fetches a copy from the release `tools-tlc-1.8.0` of this repository.
