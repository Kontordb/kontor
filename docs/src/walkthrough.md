# Walkthrough

This walkthrough runs a whole Kontor setup on one machine: a storage node, a
witness, and a client. You will create a domain, use SQL, import data, look
at what the node stores, erase a person, catch a node that cheats, add a
second device, and recover after losing every device.

It takes about fifteen minutes. Every output below comes from a real run of
v0.1.0. Your keys, identities and codes will differ.

In real use the node, the witness and the client run on different machines,
under different people's control. Here they share one machine so you can see
every part.

## 1. Get the programs

Download the release for Linux x86_64 and check it. The checksums are
signed with the project's key, `release/minisign.pub` in the code
repository; check that first:

```text
gh release download v1.0.0-rc.1 -R Kontordb/kontor
minisign -V -p minisign.pub -m SHA256SUMS     # says: Kontor v1.0.0-rc.1
sha256sum -c --ignore-missing SHA256SUMS
tar xzf kontor-v1.0.0-rc.1-x86_64-linux.tar.gz
export PATH=$PWD/kontor-v1.0.0-rc.1-x86_64-linux:$PATH
```

Releases for Linux ARM64, macOS and Windows sit beside it.

Or build from source, on Linux or macOS:

```text
git clone https://github.com/Kontordb/kontor && cd kontor
cargo build --release -p kontor-server
export PATH=$PWD/target/release:$PATH
```

You get two programs: `kontor`, the client, and `kontor-server`, which runs as
a storage node or as a witness.

## 2. Make your device's keys

Work in an empty directory. `kontor key` makes this device's keys in the
directory `laptop`. The log name says whose log this is, as a domain name and
a path that you control.

```text
$ kontor key --dir laptop --log example.com/alice
--client bf884ca3ee2320e2b66c0905d3fa42521fe3d85e0b4b0b0cce65a135d5cc6424
--log example.com/alice=b6de452bbb058e3ab18d55ed93db515b55c14159c7d523ae276b0048dbab3445
```

These two lines are what the node and the witness need to know about you.
Nothing in them is secret.

## 3. Start a storage node and a witness

The node stores your data in two mirrored directories, `a` and `b`. In real
use they are on different disks. `--client` names the devices it serves.

```text
$ kontor-server --listen 127.0.0.1:7001 --key node.key --data a --data b \
    --client bf884ca3ee2320e2b66c0905d3fa42521fe3d85e0b4b0b0cce65a135d5cc6424
740645469018e2ac94332a27ed2f3d3a99a864bb248a0819cc2069c6835f71bd 127.0.0.1:7001
```

It prints its identity and address, then keeps running. In another terminal,
start the witness. It keeps only the latest checkpoint of each log it knows.

```text
$ kontor-server --listen 127.0.0.1:7002 --key witness.key --data heads \
    --witness example.com/witness \
    --client bf884ca3ee2320e2b66c0905d3fa42521fe3d85e0b4b0b0cce65a135d5cc6424 \
    --log example.com/alice=b6de452bbb058e3ab18d55ed93db515b55c14159c7d523ae276b0048dbab3445 \
    --http 127.0.0.1:7003
91fcf32e…9c55 127.0.0.1:7002 127.0.0.1:7003 example.com/witness+6e1e4f96+BJH88y7LAdRjGRc+6+xd1phk9+N7lFCCB3TZKcbMxpxV
```

With `--http`, the witness also speaks the standard C2SP witness protocol
over HTTP, and prints its *verifier key*, the last field. Any client of a
transparency log can use it, and so can `kontor`.

## 4. Create your domain

A *domain* is a set of data with its own keys and members. `init` creates
yours on the node, with the witness watching.

```text
$ kontor init --dir laptop \
    --node 740645469018e2ac94332a27ed2f3d3a99a864bb248a0819cc2069c6835f71bd@127.0.0.1:7001 \
    --witness example.com/witness=91fcf32ecb01d46319173eebec5dd69864f7e37b9450820774d929c6ccc69c55@127.0.0.1:7002
recovery code: HJV1-8S2G-QKBS-HZE8-XM5T-ZP63-CXJD-Y6B1-TXKN-YGJ4-PRG5-21P6-GQGD-P535
```

**Write the recovery code down and keep it safe.** It is the only way back if
every device is lost, and whoever has it can read everything. Section 9 uses
it.

To use the witness over HTTP instead, give its verifier key and URL:
`--witness 'example.com/witness+6e1e4f96+BJH8…@http://127.0.0.1:7003'`.

## 5. Use SQL

`kontor sql` reads statements from standard input. Each ends with a
semicolon at the end of a line.

```text
$ kontor sql --dir laptop <<'EOF'
CREATE KEYSPACE shop;
CREATE TABLE shop.customers (id INT PRIMARY KEY, email TEXT NOT NULL, country TEXT NOT NULL)
  SEALED BY SUBJECT (id) AS customer;
CREATE TABLE shop.orders (id INT PRIMARY KEY, customer INT NOT NULL, total INT NOT NULL CHECK (total > 0))
  SEALED BY SUBJECT (customer) AS customer;
INSERT INTO shop.customers (id, email, country) VALUES (1, 'ada@example.com', 'UK'), (2, 'grace@example.com', 'US');
INSERT INTO shop.orders (id, customer, total) VALUES (100, 1, 4200), (101, 2, 1999), (102, 1, 500);
EOF
2 changed
3 changed
```

`SEALED BY SUBJECT (id) AS customer` says that each row belongs to a data
subject, a customer, and is encrypted under that customer's own keys. Both
tables name the same kind of subject, so a customer's rows in both can be
erased together.

A statement can also be given on the command line:

```text
$ kontor sql --dir laptop "SELECT c.email, count(*) AS orders, sum(o.total) AS spent
    FROM shop.customers c JOIN shop.orders o ON o.customer = c.id
    GROUP BY c.email ORDER BY spent DESC"
email	orders	spent
ada@example.com	2	4700
grace@example.com	1	1999
```

Answers are tab-separated, with a header. The query ran on your device. The
node only served encrypted pages.

## 6. Import data

`kontor import` loads CSV with a header into a table that exists:

```text
$ cat more.csv
id,email,country
3,linus@example.com,FI
4,"margaret@example.com",US
$ kontor import --dir laptop shop.customers < more.csv
2 rows
```

It also reads tables of SQLite files. [Migrating to Kontor](migration.md)
covers PostgreSQL, MySQL and SQLite.

## 7. Look at what the node stores

The node's directories hold your data. Search them for an email address:

```text
$ grep -rl "ada@example.com" a b heads
$ echo $?
1
```

Nothing. The node holds only encrypted, signed pages. So does every backup
of it.

## 8. Erase a person

Customer 1 asks to be forgotten. `forget` names the kind of subject and the
subject. `tend` completes the erasure, and should run daily in any case.

```text
$ kontor forget --dir laptop customer 1
$ kontor tend --dir laptop
$ kontor sql --dir laptop "SELECT id, email FROM shop.customers ORDER BY id"
id	email
2	grace@example.com
3	linus@example.com
4	margaret@example.com
$ kontor sql --dir laptop "SELECT id, customer, total FROM shop.orders ORDER BY id"
id	customer	total
101	2	1999
```

Customer 1's rows are gone from both tables, and from history. Their keys
were destroyed, so copies of the old rows, wherever they are, can no longer
be read. Key values, such as the id 1, stay in older pages until the
partition is re-keyed; [for security and compliance](security.md#erasure-and-retention)
lists every limit.

## 9. Catch a node that cheats

A storage node could try to show you an old state, for example to undo a
payment. Simulate that: stop the node, copy its data, start it again, write,
then stop it and put the old copy back.

```text
$ cp -a a a.old && cp -a b b.old      # with the node stopped
$ kontor sql --dir laptop "INSERT INTO shop.orders (id, customer, total) VALUES (103, 2, 750)"
1 changed
$ rm -rf a b && mv a.old a && mv b.old b   # with the node stopped again
$ kontor sql --dir laptop "SELECT id, total FROM shop.orders ORDER BY id"
kontor: the node lacks commits that this device has seen
```

The device refuses to use the node. A device that has not seen the newer
commit itself learns of it from the witness, and refuses in the same way:
*the node hides commits that the witness knows*. A node that shows different
histories to different devices is caught the same way.

## 10. Add a second device

Start again in a fresh directory, with two devices, `laptop` and `tablet`,
each made with `kontor key`, and a node and a witness that name both. Create
the domain from the laptop as in section 4, and a table:

```text
$ kontor sql --dir laptop "CREATE KEYSPACE notes"
$ kontor sql --dir laptop "CREATE TABLE notes.items (id INT PRIMARY KEY, body TEXT)"
```

The tablet applies to join. The application is a file to hand to an admin:

```text
$ kontor apply --dir tablet --node <node> --witness <witness> > tablet.application
```

An admin adds it. **Check who sent an application before you add it:** a
member can read everything in the domain.

```text
$ kontor add --dir laptop member < tablet.application
added 0154a6334d2db60f6b843ae97b1d87c2 f10b690fd96366689a986786987fcb08
$ kontor sql --dir tablet "INSERT INTO notes.items (id, body) VALUES (1, 'written on the tablet')"
1 changed
$ kontor sql --dir laptop "SELECT * FROM notes.items"
id	body
1	written on the tablet
$ kontor members --dir laptop
0154a6334d2db60f6b843ae97b1d87c2 Member
11bf9742396cfdee762a9564aeca2ec3 Admin
7be027e113430553e7e15fdaa3bcf2c3 Admin
f10b690fd96366689a986786987fcb08 Member
```

Each device is two members: Kontor checks some changes with a second key of
the same device. `remove` takes the names that `add` printed:

```text
$ kontor remove --dir laptop 0154a6334d2db60f6b843ae97b1d87c2 f10b690fd96366689a986786987fcb08
```

From now on, new data uses keys the tablet does not have. What the tablet
could read before, it may have kept: nothing can make a device forget what it
has seen.

## 11. Recover after losing every device

The laptop is lost. On a new device, make keys with the same log name, and
have the node and the witness let it in. Then give `recover` the recovery code
on standard input:

```text
$ kontor key --dir phone --log example.com/alice
$ echo E24R-C72G-NSF0-69MK-QMVH-HDAC-AQG7-H41Q-5E85-KFGK-2K0S-FM10-HYDT-VT3Z \
    | kontor recover --dir phone --node <node> --witness <witness>
$ kontor sql --dir phone "SELECT * FROM notes.items"
id	body
1	written on the tablet
```

Everything is back.

## Where next

- [SQL reference](sql.md): what queries Kontor runs.
- [Command-line reference](cli.md): every option.
- [Design overview](design.md): what each step above does inside.
