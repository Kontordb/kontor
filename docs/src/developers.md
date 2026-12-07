# For developers

Kontor lets you build an application whose server cannot read its users'
data, without giving up SQL and transactions.

## What you get

| You want | Kontor gives you |
|----------|------------------|
| Data the host cannot read | Rows, indexes and table definitions are encrypted on the device. The node stores ciphertext. |
| Proof that nobody changed it | Every write is signed; every read is checked against the signatures and the log. |
| Proof that nothing was hidden | Witnesses cosign the log. A node that rolls back or forks is caught. |
| Sharing | Devices and people join a *domain* through MLS groups. Removing someone changes the keys for new data. |
| Erasure that holds | `SEALED BY SUBJECT` keeps each person's rows under their own keys. `kontor forget` destroys them. |
| Data that expires | `RETENTION n DAYS` drops history older than the period, by destroying its keys. |
| Partitions with their own keys | `SEALED BY (column)` gives each value its own partition and keys. |
| Familiar queries | Joins, grouping, subqueries, `CASE`, `UNION`, parameters, strict serializable transactions. |
| Recovery | A recovery code brings the data back on a new device if every device is lost. |

## What it looks like

```sql
CREATE KEYSPACE shop;

CREATE TABLE shop.customers (
  id INT PRIMARY KEY,
  email TEXT NOT NULL,
  country TEXT NOT NULL
) SEALED BY SUBJECT (id) AS customer;

CREATE TABLE shop.orders (
  id INT PRIMARY KEY,
  customer INT NOT NULL,
  total INT NOT NULL CHECK (total > 0)
) SEALED BY SUBJECT (customer) AS customer;

SELECT c.email, count(*) AS orders, sum(o.total) AS spent
FROM shop.customers c JOIN shop.orders o ON o.customer = c.id
GROUP BY c.email ORDER BY spent DESC;
```

Both tables name the same kind of subject, `customer`. Running
`kontor forget customer 1` and then `kontor tend` makes customer 1's rows
in both tables unreadable, everywhere, including in history.

## How it differs from what you know

**The database engine runs in the client.** Queries are planned and run on
the device, over pages it fetches and checks. The storage node never sees a
query. This is what lets the node be untrusted, and it shapes performance: a
query reads the pages it needs over the network, then works locally.

**Names are qualified.** Every table lives in a keyspace, written
`keyspace.table`.

**There is a primary key on every table.** Rows are found by key.

**The SQL is strict.** What Kontor does not support is refused with an
error that says where, never silently ignored. The [SQL reference](sql.md)
lists what exists.

**Types are few, for now.** `BOOL`, `INT` (64-bit), `TEXT`, `BYTES` and
`UUID`. Store money as an integer of the smallest unit, and times as integer
milliseconds or as ISO 8601 text. See [migrating](migration.md#types).

**Identity is a key, not a password.** Each device has its own keys. A
person or a device joins a domain when an admin adds its application.

## Interfaces today

There are two programs and libraries for seven languages:

- `kontor`, a command-line client for one person: keys, domains, SQL,
  import, members, erasure, recovery, offline writes, delegation and
  extensions. See the [command-line reference](cli.md).
- `kontor-server`, a storage node, a witness or a transparency log.
- The `kontor` crate for Rust, a C ABI, and libraries for Python, Go,
  Kotlin (with Android), Swift (with iOS) and JavaScript in the browser.
  See [API documentation](api.md).

They run on Linux, macOS and Windows; the libraries also on iOS, Android
and in the browser.

## Start here

1. Follow the [walkthrough](walkthrough.md) to run a node, a witness and a
   client on your machine.
2. Bring sample data with [`kontor import`](migration.md).
3. Read the [design overview](design.md) to understand what each part
   guarantees.
