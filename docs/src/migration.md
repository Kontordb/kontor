# Migrating to Kontor

Moving data into Kontor takes three steps:

1. **Design the tables.** Map the old schema to Kontor's types, and decide
   which tables hold personal data and which data should expire.
2. **Create them** with `kontor sql`.
3. **Load the rows** with `kontor import`, from CSV or straight from SQLite.

> 1.0.0-rc.1 is a release candidate: its formats are frozen, and every later
> 1.x build reads what it writes, but nobody outside the project has audited
> it yet. Move a copy of your data first.

## Types

Most types map as they are; the [SQL reference](sql.md#types) lists them
all. `kontor import` reads each column as `CAST` from text would, so dates,
decimals, intervals, JSON and vectors load from what PostgreSQL, MySQL and
SQLite write.

| From | To | How |
|------|----|-----|
| `SMALLINT`, `INT`, `BIGINT`, `SERIAL` | `SMALLINT` or `INT` | as is |
| `NUMERIC`, `DECIMAL`, `MONEY` | `DECIMAL(p, s)` | at most 38 digits; money as a decimal in its unit |
| `REAL`, `DOUBLE`, `FLOAT` | `DOUBLE PRECISION` | as is |
| `DATE`, `TIME`, `TIMESTAMP`, `TIMESTAMPTZ`, `INTERVAL` | the same | as is; MySQL's `DATETIME` is `TIMESTAMP` |
| `CHAR`, `VARCHAR`, `TEXT` | the same | as is |
| `ENUM` | `TEXT` | with a `CHECK` on the values |
| `BOOLEAN`, `TINYINT(1)` | `BOOLEAN` | as is |
| `BYTEA`, `BLOB`, `BINARY` | `BYTES` | as is |
| `UUID` | `UUID` | as is |
| `JSON`, `JSONB` | `JSON` | as is |
| arrays | `type[]` | one dimension; nested arrays become another table |
| pgvector's `vector(n)` | `VECTOR(n)` | as is |

## Schema

**Every table needs a primary key.** It can span several columns:
`PRIMARY KEY (order_id, line)`. Tables without one need a key column, such
as a `UUID` you generate while exporting.

**Every table is in a keyspace.** Make one keyspace per database or schema
you move, and name tables `keyspace.table`.

**Things Kontor does not have yet**, and what to do instead:

| Missing | Instead |
|---------|---------|
| sequences, `SERIAL`, `AUTO_INCREMENT` | keep existing ids; choose new ones in the application, or use UUIDs |
| foreign keys across partitions | check in the application; a check and a write in one transaction are safe when both tables are in the same partition |
| changing a column's type | create the new table, copy the rows with `INSERT INTO new (...) SELECT ... FROM old`, then `DROP TABLE old` |
| stored procedures | the application, or a [WebAssembly extension](sql.md#extensions) |

The [SQL reference](sql.md) lists what exists.

## Decide what is personal, and what expires

This is the step that makes the move worth it.

**Personal data.** Find the tables with rows about people: customers, users,
patients, employees. Give each one `SEALED BY SUBJECT (column) AS kind`,
where the column names the person and the kind says what sort of person:

```sql
CREATE TABLE crm.contacts (
  id UUID PRIMARY KEY,
  email TEXT NOT NULL,
  name TEXT
) SEALED BY SUBJECT (id) AS person;

CREATE TABLE crm.notes (
  id UUID PRIMARY KEY,
  contact UUID NOT NULL,
  body TEXT
) SEALED BY SUBJECT (contact) AS person;
```

Tables that name the same kind share the person's keys. When someone asks
to be erased, `kontor forget person <id>` followed by `kontor tend` makes
their rows in every such table unreadable, including old versions and
backups. In many systems, an erasure request means finding every copy by
hand. Values in primary keys and indexes stay in older pages until the
partition is re-keyed, so do not put personal data such as an email address
in a key: use an id. See the
[limits of erasure](security.md#erasure-and-retention).

**Data that expires.** Logs, sessions and other short-lived data get a
retention period. History older than the period is erased:

```sql
CREATE TABLE web.sessions (id UUID PRIMARY KEY, who UUID NOT NULL)
  NONCRITICAL RETENTION 30 DAYS;
```

**Data that should have separate keys.** `SEALED BY (column)` gives every
value of the column its own partition with its own keys, for example one per
tenant or per region. Create each partition before loading its rows:

```sql
CREATE TABLE app.orders (id INT PRIMARY KEY, region TEXT NOT NULL, total INT NOT NULL)
  SEALED BY (region);
CREATE PARTITION OF app.orders FOR ('eu');
CREATE PARTITION OF app.orders FOR ('us');
```

## Load the rows

`kontor import` loads rows into a table that exists:

```text
kontor import --dir <device> <keyspace.table> < data.csv
kontor import --dir <device> <keyspace.table> --sqlite <file> [--from <table>]
```

It reads CSV as [RFC 4180](https://www.rfc-editor.org/rfc/rfc4180) defines it:

- The first line is a header that names the columns, in any order. Columns
  the header leaves out are null.
- A field that is empty and not quoted is null, and so is `\N`. A quoted
  empty field, `""`, is empty text.
- Integers are decimal. Truth values are `true`, `t`, `yes`, `y`, `1`, and
  their opposites. Bytes are hexadecimal digits, after `\x` or `0x` if there
  is one. UUIDs are 32 hexadecimal digits, with or without hyphens.

Rows go in batches of 256, each its own transaction. If a row is wrong, the
import stops and says where, and how many rows it imported before:

```text
kontor: line 3: 4 fields, not 3 (0 rows were imported before)
```

To start over, empty the table with `DELETE FROM`, or create a new one.

### From PostgreSQL

Export each table with `COPY` in CSV with a header. `psql`'s `\copy` writes
the file on your machine:

```text
psql -d mydb -c "\copy (SELECT id, email, created_at FROM customers) TO 'customers.csv' WITH (FORMAT csv, HEADER)"
kontor import --dir laptop crm.customers < customers.csv
```

PostgreSQL writes `bytea` as `\x…`, booleans as `t` and `f`, UUIDs in their
usual form, and nulls as empty fields, all of which `import` reads. Convert
other types in the `SELECT`:

```sql
SELECT id,
       (extract(epoch FROM created_at) * 1000)::bigint AS created_at,
       (price * 100)::bigint AS price_cents,
       tags::text AS tags
FROM products
```

### From MySQL or MariaDB

`SELECT ... INTO OUTFILE` writes files on the server, with its own
escaping. The `mysql` client in batch mode writes tab-separated output
instead. The simplest way that keeps every value intact is to convert in the
query and let a CSV tool do the quoting, for example with
[`csvkit`](https://csvkit.readthedocs.io/):

```text
sql2csv --db "mysql+pymysql://user@localhost/shop" \
  --query "SELECT id, email, UNIX_TIMESTAMP(created_at) * 1000 AS created_at FROM customers" \
  > customers.csv
kontor import --dir laptop crm.customers < customers.csv
```

Any tool that writes RFC 4180 CSV with a header will do. MySQL's `\N` for
null is read as null.

### From SQLite

`import` reads SQLite tables directly. It runs the `sqlite3` program, which
must be installed, and opens the file read-only:

```text
kontor import --dir laptop crm.contacts --sqlite app.db --from contacts
```

It selects the Kontor table's columns by name from the SQLite table, so the
two need the same column names. Without `--from`, the SQLite table has the
same name as the Kontor table. SQLite does not hold columns to their types,
so `import` checks each value: text that holds a number goes into an `INT`
column, `0` and `1` into a `BOOL` column, and a 16-byte blob into a `UUID`.
A value that does not fit stops the import, with its line.

### From anything else

Export CSV with a header, then use `kontor import`. Spreadsheets, MongoDB
(`mongoexport --type=csv`), and most data tools can do that.

## After the move

1. Compare counts: `SELECT count(*) FROM keyspace.table` against the old
   database.
2. Spot-check rows, especially converted dates, amounts and nulls.
3. Point the application at Kontor: the `kontor` program, or a library for
   Rust, C, Python, Go, Kotlin, Swift or JavaScript (see
   [API documentation](api.md)).
4. Run `kontor tend` daily.
5. Keep the old database until you trust the new one.
