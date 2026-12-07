<img class="lockup lockup-light" src="images/lockup.svg" alt="Kontor">
<img class="lockup lockup-dark" src="images/lockup-dark.svg" alt="Kontor">

# Keep it anywhere. Only you can read it.

Kontor is a database for data that must stay private even from the machines
that store it.

In Kontor, the devices of the people who use the data hold the keys and run
the queries. Storage nodes keep the data, order the writes, and replicate
them. They see only ciphertext, and they cannot read it. They cannot forge a
change, and they cannot hide one or roll one back without being caught.

> **Status: 1.0.0-rc.1, a release candidate.** Kontor works end to end on one
> storage node, from the command line, from seven languages and in the
> browser, and its formats are frozen. Nobody outside the project has audited
> it yet: 1.0.0 waits for that audit. See [Status and roadmap](status.md).

## Why

Most databases trust the machine they run on. Whoever controls the server
can read the data: the cloud provider, the hosting company, an administrator,
or an attacker who gets in. Encryption at rest protects a stolen disk, but
the running server holds the keys, so it does not help against any of them.

This trust is the weak point behind many data breaches. It also makes some
promises hard to keep: that a company's own staff cannot read customer data,
that a person's data is really gone when they ask for erasure, or that data
hosted abroad stays private.

## What

Kontor removes the server from the trust. It promises that:

- **The storage node cannot read your data.** Rows, indexes and table
  definitions are encrypted on your devices before they leave them.
- **The storage node cannot change your data.** Every write is signed by the
  device that made it, and every read is checked.
- **The storage node cannot hide or roll back changes.** Devices compare what
  the node shows them with independent *witnesses*. A node that shows an old
  state, or different histories to different people, is caught.
- **A person's data can be erased for good.** Rows that belong to a data
  subject are encrypted under that subject's own keys. Destroying the keys
  makes the rows unreadable in every copy the nodes hold, backups included.
  The [limits](security.md#erasure-and-retention) are stated openly.
- **It is ready for quantum computers.** Kontor uses post-quantum key
  exchange and signatures (ML-KEM and ML-DSA) alongside classical ones.
- **You still use SQL.** Kontor speaks a strict subset of SQL:2023 with
  transactions that are strictly serializable.

## How

```text
   your devices                      untrusted                independent
 ┌──────────────┐   ciphertext   ┌──────────────┐  checkpoints ┌──────────┐
 │ kontor       │ ─────────────▶ │ storage node │ ◀──────────▶ │ witness  │
 │ keys, SQL,   │ ◀───────────── │ stores,      │              │ cosigns  │
 │ verification │  signed pages  │ orders       │              │ the log  │
 └──────────────┘                └──────────────┘              └──────────┘
```

1. A device turns SQL into reads and writes of encrypted, signed pages.
2. The storage node stores the pages and orders the commits in a log.
3. A witness, run by someone else, cosigns the log's checkpoints. A device
   refuses a node whose log does not match what the witness has seen.
4. People share data through groups (MLS), with keys that change when
   someone leaves.

The [design overview](design.md) explains each part in detail.

## Where to go next

- New to Kontor: read the [walkthrough](walkthrough.md). It takes about
  fifteen minutes.
- Building an application: [for developers](developers.md), then the
  [SQL reference](sql.md).
- Assessing risk: [for security and compliance](security.md).
- Evaluating the project: [for investors and partners](vision.md).
- Bringing data from another database: [migrating to Kontor](migration.md).
