# The walkthrough every binding runs

Each language's tests open a fresh domain (`with-domain.py` sets one up and
names its directory in `KONTOR_DIR`) and run these steps, with the answers
given. They follow the docs book's walkthrough, with parameters.

1. `online()` is true.
2. `CREATE KEYSPACE shop`
3. `CREATE TABLE shop.customers (id INT PRIMARY KEY, email TEXT NOT NULL, country TEXT NOT NULL) SEALED BY SUBJECT (id) AS customer`
4. `CREATE TABLE shop.orders (id INT PRIMARY KEY, customer INT NOT NULL, total INT NOT NULL CHECK (total > 0), note BYTEA) SEALED BY SUBJECT (customer) AS customer`
5. `INSERT INTO shop.customers VALUES ($1, $2, $3)` with `1, 'ada@example.com', 'UK'`
   and with `2, 'grace@example.com', 'US'`: each changes 1 row.
6. `BEGIN`; `INSERT INTO shop.orders VALUES ($1, $2, $3, $4)` with
   `100, 1, 4200, bytes 00 ff`, `101, 2, 1999, null` and `102, 1, 500, null`;
   `COMMIT`.
7. `BEGIN`; the same insert with `103, 2, 1, null`; `ROLLBACK`.
8. The same insert with `104, 2, -1, null` fails (the check), with a message.
9. `SELECT c.email, count(*) AS orders, sum(o.total) AS spent FROM shop.customers c JOIN shop.orders o ON o.customer = c.id WHERE o.total > $1 GROUP BY c.email ORDER BY spent DESC`
   with `0`: columns `email, orders, spent`; rows
   `ada@example.com, 2, 4700` and `grace@example.com, 1, 1999`.
10. `SELECT note, note IS NULL, CAST(total AS DOUBLE PRECISION) / 8, CAST(id AS TEXT) FROM shop.orders WHERE id = $1`
    with `100`: one row, `bytes 00 ff, false, 525.0, '100'`.
11. `SELECT $1, $2, $3` with `true, 1.5, null`: one row, the same.
12. `SELECT count(*) FROM shop.orders`: `3`, from several threads at once
    where the language has them.
13. After closing, `run` fails; opening a directory with no device fails.
