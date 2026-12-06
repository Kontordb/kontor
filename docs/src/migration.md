# Migrating to Kontor

Moving data into Kontor takes three steps:

1. **Design the tables.** Map the old schema to Kontor's types, and decide
   which tables hold personal data and which data should expire.
2. **Create them** with `kontor sql`.
3. **Load the rows** with `kontor import`, from CSV or straight from SQLite.

> v0.1.0 is a preview: do not move data you need into it yet. Its formats will
> change without a way to migrate. Try a copy of your data instead.

## Types

Kontor v0.1.0 has five column types.

| Kontor | Also written | Holds |
|--------|--------------|-------|
| `INT` | `INTEGER`, `BIGINT` | 64-bit signed integers |
| `TEXT` | | UTF-8 text |
| `BOOL` | `BOOLEAN` | true or false |
| `BYTES` | `BYTEA`, `BLOB` | bytes |
| `UUID` | | 16 bytes, written as a UUID |

Map other types like this:

| From | To | How |
|------|----|-----|
| `SMALLINT`, `INT`, `BIGINT`, `SERIAL` | `INT` | as is |
| `NUMERIC`, `DECIMAL`, `MONEY` | `INT` | in the smallest unit: cents, not dollars |
| `REAL`, `DOUBLE`, `FLOAT` | `INT` or `TEXT` | scaled to an integer if you compute with it; as text if you only show it |
| `DATE`, `TIMESTAMP`, `TIMESTAMPTZ` | `INT` or `TEXT` | milliseconds since 1970 as `INT` to sort and compare; or ISO 8601 text, which also sorts correctly in UTC |
| `CHAR`, `VARCHAR`, `TEXT`, `ENUM` | `TEXT` | a length limit or a set of values becomes a `CHECK` where you need it |
| `BOOLEAN`, `TINYINT(1)` | `BOOL` | as is |
| `BYTEA`, `BLOB`, `BINARY` | `BYTES` | as is |
| `UUID` | `UUID` | as is |
| `JSON`, `JSONB` | `TEXT` | as text for now; JSON documents come with M2 |
| arrays | another table | one row per element, keyed by the parent's key and a position |

## Schema

**Every table needs a primary key.** It can span several columns:
`PRIMARY KEY (order_id, line)`. Tables without one need a key column, such
as a `UUID` you generate while exporting.

**Every table is in a keyspace.** Make one keyspace per database or schema
you move, and name tables `keyspace.table`.

**Things Kontor does not have yet**, and what to do instead:

| Missing | Instead |
|---------|---------|
| `DEFAULT` values | give every value on insert |
| sequences, `SERIAL`, `AUTO_INCREMENT` | keep existing ids; choose new ones in the application, or use UUIDs |
| `UNIQUE` on other columns | a second table keyed by that column, written in the same transaction (a transaction stays in one partition: tables of a keyspace that are not `SEALED BY` share one) |
| foreign keys | check in the application; transactions are serializable, so a check and a write in one transaction are safe when both tables are in the same partition |
| `ALTER TABLE` | create the new table, copy the rows with `INSERT INTO new (...) SELECT ... FROM old`, then `DROP TABLE old` |
| views, triggers, stored procedures | the application |
| `RIGHT JOIN`, `avg` | swap the tables in a `LEFT JOIN`; `sum(x)` and `count(x)` |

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
3. Point the application at Kontor. In v0.1.0 that means the `kontor`
   program or the Rust crates; libraries for other languages come with M2.
4. Run `kontor tend` daily.
5. Keep the old database until you trust the new one.
