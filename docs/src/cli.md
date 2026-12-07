# Command-line reference

Kontor has two programs. Both print their usage with `--help` or `-h`.

## `kontor`

The client, for one person and their devices.

```text
{{#include ../../crates/kontor/src/usage/kontor.txt}}
```

Every command works on the device in `--dir`. The options that name the
node, the witness and the log are kept there, so later commands need only
`--dir`.

| Command | What it does |
|---------|--------------|
| `key` | Makes the device's keys. Prints the `--client` and `--log` options that the node and the witness must be started with. |
| `init` | Creates the domain and prints its recovery code. Whoever has the code can read everything. |
| `recover` | Reads the recovery code on standard input and brings the domain back on a new device, made with `key` and the same log name. |
| `sql` | Runs a statement given as an argument, or statements from standard input, each ending with a semicolon at the end of a line. `BEGIN`, `COMMIT` and `ROLLBACK` group statements into a transaction. |
| `queued` | Lists the writes queued while the node could not be reached: their number, age, and how many rows each writes. |
| `resolve` | Sends (`submit`) or drops (`discard`) a queued write. Writes queued more than 7 days ago are not sent on their own. |
| `import` | Loads rows into a table: CSV with a header on standard input, or a table of an SQLite file. See [migrating](migration.md#load-the-rows). |
| `forget` | Makes a data subject's rows unreadable in every table that is sealed by that kind of subject. `tend` completes it. |
| `reseal` | Moves the rows of tables that `SEAL` reseals to their new partitions, then retires the old partitions. |
| `tend` | Housekeeping: completes erasures, drops history past its retention, finishes reseals, packs closed time-series chunks, rebuilds the trees, and anchors the head if `--anchor` was given. Run it daily. |
| `apply` | Writes an application to join a domain, to give to an admin. |
| `add` | Adds an application as `admin` or `member`. Make sure who sent it: a member can read everything. |
| `members` | Lists the members and their roles. |
| `remove` | Removes members, by the names `add` printed. New data uses keys they do not have. |
| `offer` | Offers this device as a delegate: writes its signing key and the key that delegations are sealed to, for an admin. |
| `add delegate` | Adds a device that offered itself as a delegate. It gets no keys yet. |
| `delegate` | Gives a delegate a table's rows written from `<hours back>` hours before this one to `<hours ahead>` hours after it, and the tables' definitions. With `write`, it may also write in those hours. Writes the sealed keys, for the delegate. |
| `accept` | Takes the keys of delegations, on a delegate. |
| `serve` | Runs statements that members sign, on a delegate, and prints `<delegate>/<identity> <address>`. It keeps the time, the member and the hash of each statement it runs in `audit` in its directory, before it answers. |
| `extension` | Adds a WebAssembly module as an extension, signed by this device as its author, and approves it. After the module come its grants: `read <keyspace>`, `write <keyspace>`, `net <host>`. See [extensions](sql.md#extensions). |
| `approve` | Approves an extension that another admin added, where a domain needs more than one admin's approval. |

### Working offline

When the node cannot be reached, `kontor` says so on standard error and
keeps working with what the device kept of the log and of the pages it
read: queries answer as of the last time the device reached the node, and
each transaction that writes is signed and queued on the device as a
*tentative* write. Reads do not see queued writes. Schema changes,
`forget`, `reseal` and `tend` need the node.

The next command that reaches the node first checks that its log still
continues what the device kept, then sends the queued writes, oldest
first, under the current keys. Each is checked like any other write: one
whose reads changed meanwhile, such as a unique value that another device
took, is refused and dropped, and `kontor` says which. A write queued more
than 7 days ago waits for `kontor resolve` (D-56). A device removed while
offline cannot send its queued writes.

### Delegates

A delegate is a device that runs statements for members near the data, with
only some of the keys (D-7). It holds the keys of the hours it was given:
rows written in other hours read as absent to it, and so do rows sealed by
a data subject. It sees which keys a table has, and when rows were written,
over all of history. The node takes its writes only in its hours, when it
may write.

```sh
kontor key   --dir helper --log example.com/helper
kontor offer --dir helper --node <identity>@<address> --no-witness > offer
kontor add      --dir laptop delegate < offer
kontor delegate --dir laptop app.notes 24 24 < offer > keys
kontor accept --dir helper < keys
kontor serve  --dir helper --listen 0.0.0.0:7000
kontor sql --dir laptop --delegate <delegate>/<identity>@<address> "SELECT * FROM app.notes"
```

A member's device signs each statement it sends, with its values, for that
delegate of that domain, and with the time; the delegate runs it as that
member's, with the member's policies, only within five minutes of signing,
and only once. A delegation reaches no further
than the epoch it was given in: epochs rotate daily, so delegate again each
day. Keys it was given open the rows of its hours for as long as it keeps
them, as with anyone who read them (D-119).

### Options

| Option | Used by | Meaning |
|--------|---------|---------|
| `--dir <directory>` | all | The device's directory. |
| `--log <name>` | `key` | The name of this device's log, as `domain/path`. |
| `--node <identity>@<address>` | `init`, `recover`, `apply` | The storage node, as it printed itself. |
| `--witness <name>=<identity>@<address>` | `init`, `recover`, `apply` | A Kontor witness, over a Kontor link. |
| `--witness <verifier key>@<URL>` | `init`, `recover`, `apply` | Any witness that speaks the C2SP protocol over HTTP or HTTPS and knows the log. |
| `--no-witness` | `init`, `recover`, `apply` | No witness. Rollbacks that the device has not seen itself go unnoticed. |
| `--anchor <verifier key>@<URL>` | `init`, `tend` | A C2SP tiled transparency log to publish the log's head in, each time `tend` runs. Off unless given (D-16). The log's checkpoint is kept in the directory as `anchored`; the next one must extend it, and every head of the domain the log took since, whichever device anchored it, must be of the history this device has. |
| `--anchor-witness <verifier key>` | `init`, `tend` | A witness that must have cosigned the anchor log's checkpoint. Required with `--anchor`: without one, the log alone could show each client a tree of its own. |
| `--sqlite <file>` | `import` | Read from this SQLite file, with the `sqlite3` program. |
| `--from <table>` | `import` | The SQLite table; by default, the Kontor table's name. |
| `--listen <address>` | `serve` | Where the delegate takes statements. |
| `--delegate <delegate>/<identity>@<address>` | `sql` | Has this delegate run the statement, as `serve` printed itself. |

### Output

Queries print a header and one line per row, with tab-separated values.
`NULL` is null, bytes and UUIDs are hexadecimal. Writes print `N changed`.
Errors go to standard error, and the exit status is 1.

## `kontor-server`

A storage node, a witness, or a tiled log of anchored heads.

```text
{{#include ../../crates/kontor-server/src/usage/kontor-server.txt}}
```

Once it answers, it prints its identity and address on one line: what
clients need to reach it.

| Option | Meaning |
|--------|---------|
| `--listen <address>` | Where to accept connections, as `host:port`. |
| `--key <file>` | Its key. Created if it does not exist, readable only by its owner. |
| `--data <directory>` | Where to keep data. A node keeps a mirror in each; give two or more, on different disks. |
| `--client <identity>` | A device it serves, as `kontor key` printed it. Repeat for each. |
| `--suite aes\|chacha\|fips` | The cipher suite of a node. The default is `aes`. |
| `--page-size <bytes>` | The node's page size. |
| `--websocket <address>` | A node also takes links from browsers here: the same TLS, carried in a WebSocket. It prints this address after the others. Put HTTPS in front of it for pages served over HTTPS; the link inside is encrypted and authenticated either way. |
| `--passes` | Also serve devices not named with `--client`, if they hold a pass from the domain for each request. The node cannot tell who they are. |
| `--witness <name>` | Run as a witness with this name, instead of a node. Run it where the nodes it watches have no power over it. |
| `--log <origin>=<key>` | A log the witness accepts checkpoints for, as `kontor key` printed it. Repeat for each. |
| `--http <address>` | A witness also takes C2SP `POST /add-checkpoint` requests over plain HTTP here, and prints that address and its verifier key after the others. Put TLS in front of it if the logs it serves should not be seen. |
| `--anchor <origin>` | Run as a C2SP tiled transparency log with this origin, in which domains anchor their heads, instead of a node. It serves `checkpoint` and `tile/...` over HTTP at `--http` and takes entries as `POST /add`, synced to its `--data` directory before it answers. It prints its verifier key after the addresses. |
| `--cosigner <URL>` | A witness the log asks to cosign each new checkpoint. The witness must know the log, as `--log <origin>=<identity>`. Repeat for each. |

The node holds no keys to the data. After a storage error it exits, and
recovers when started again.
