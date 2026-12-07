# For investors and partners

## The problem

Every database in wide use today trusts the machine it runs on. The server
that stores the data can read it, because it holds the keys or can reach
them. So can everyone who controls that server: the cloud provider, the
hosting company, administrators, and any attacker who gets in.

This one assumption is behind many of the costs that data brings:

- **Breaches.** An attacker who reaches the database server reaches the
  data. Encryption at rest does not stop them, because the running server
  decrypts.
- **Insiders.** Promising customers that staff cannot read their data is hard
  when staff run the servers.
- **Erasure.** Laws such as the GDPR give people a right to have their data
  erased. Finding and deleting every copy, including backups and replicas,
  is slow and uncertain.
- **Where data lives.** Rules about data residency and foreign access make
  the choice of hosting a legal question, not only a technical one.
- **The future.** Data encrypted today with classical algorithms can be
  recorded now and decrypted when quantum computers are large enough.

Companies answer these with contracts, audits, and trust in providers. None
of them changes what the server can do.

## What Kontor does

Kontor changes what the server can do. It is a database in which:

- the devices of the people who use the data hold the keys and run the
  queries;
- the storage nodes keep the data but cannot read it, cannot change it, and
  cannot hide or roll back changes without being caught;
- a person's data is erased by destroying their keys, which makes every copy
  on the storage nodes unreadable at once, backups included;
- the cryptography is post-quantum from the start.

Developers still write SQL with transactions. Users still share data with
others, through groups whose keys change when someone leaves.

Security comes from cryptography and protocol design, not from trusting
operators, hardware vendors, or the network.

## Why now

- **The cryptography is ready.** The post-quantum standards ML-KEM and ML-DSA
  were published in 2024. MLS, the standard for group keys, was published in
  2023. Transparency logs with independent witnesses, as used for software
  and certificates, have a common protocol (C2SP).
- **The pressure is growing.** Breaches, privacy law and residency rules all
  raise the cost of trusting servers. Moving to post-quantum cryptography is
  now on the agenda of governments and large companies.
- **Hosting is a commodity.** If the host does not need to be trusted, data
  can live on the cheapest or nearest hardware: a rented server, an
  on-premises rack, a laptop, or a phone.

## How it is different

| Approach | Who can read the data | What it leaves open |
|----------|----------------------|---------------------|
| Encryption at rest | the running server | everything except a stolen disk |
| Managed keys in the cloud | the provider's services, when they decrypt | the provider, and anyone who acts as it |
| Client-side encryption of some fields | the server, for the other fields; the client, for those | queries on encrypted fields; no proof that nothing was hidden or rolled back |
| Encrypted local files | the device | sharing, sync, servers |
| **Kontor** | **only the devices of members** | metadata such as sizes and timing, which the design states openly |

Kontor's distinctive mix: whole-database confidentiality, integrity that
clients check themselves, detection of rollback and forks through
independent witnesses, erasure by key destruction, post-quantum
cryptography, and SQL with strict serializable transactions.

## Who it is for

- **Applications that hold sensitive data:** health, finance, legal, HR,
  personal records, and messaging.
- **Software companies that want to tell customers "we cannot read your
  data"** and be able to prove it.
- **Organizations under privacy and residency rules** that want erasure and
  location to be properties of the system, not of a process.
- **Self-hosting and edge deployments** where the hardware cannot be
  trusted.

## Where it stands

Kontor is at 1.0.0-rc.1, the first release candidate of 1.0: one secure
storage node, with witnesses, groups, erasure, recovery, SQL over relational,
JSON, graph, time-series and vector data, offline writes, delegation,
extensions, and libraries for seven languages on six platforms. It is built
in Rust under strict rules, and checked with simulation of malicious nodes,
formal models (TLA+), differential tests and fuzzing. 1.0.0 waits for an
external security audit.

The specification is written ahead of the code, and covers every
milestone: 17 design documents and more than 240 recorded decisions.

Not yet done: an external security audit, libraries for other languages,
and clusters. See [Status and roadmap](status.md).

| Milestone | Contents |
|-----------|----------|
| M1, now | A secure single node (preview) |
| M2: Kontor 1.0 | Documents, graphs, time series and vectors; libraries for Python, TypeScript, Swift, Kotlin and Go; Windows, iOS, Android and the browser; offline sync; frozen formats; full external audit |
| M3 | A Byzantine-fault-tolerant cluster with self-healing storage |
| M4 | Geo-distribution and data residency |

## Working together

Kontor is looking for design partners who hold data they would rather not
have to trust anyone with, and for support to reach 1.0: engineering, the
external audit, and libraries for the languages people use.
