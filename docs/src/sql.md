# SQL reference

Kontor's SQL is a strict subset of SQL:2023
([D-59, D-199](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
Clients run queries over rows they have decrypted, so the whole language is
evaluated on your machine. Anything Kontor does not support is refused with an
error, never ignored. A statement that does not parse gives the byte where
parsing stopped and what could have been there, for example
`expected a known function at byte 7`.

This page describes the code on `master`, on the way to 1.0. The design behind it is in
[spec doc 05](https://github.com/Kontordb/spec/blob/master/docs/05-query-and-ir.md).

## Running statements

`kontor sql --dir <directory> [<statement>]` runs one statement given as an
argument, or reads statements from standard input. On standard input a
statement may span lines and ends with a semicolon at the end of a line. Put
each statement on its own lines: two statements on one line are refused.

```sql
SELECT name, region FROM shop.customers WHERE active;
```

Query results are printed as tab-separated columns with a header line. `NULL`
prints as `NULL`, booleans as `true` and `false`, and bytes and UUIDs as
lower-case hex. A write prints `N changed`. Schema statements print nothing.

## Lexical rules

**Names.** An unquoted name starts with a letter or `_`, continues with
letters, digits and `_`, and is folded to lower case. A name in double quotes
keeps its case; `""` stands for one quote. It may not be empty or contain `.`
or `$`. Keywords are case-insensitive.

These words are reserved and need quotes to be used as names: `all`, `and`,
`array`, `as`, `asc`, `between`, `by`, `case`, `cast`, `check`, `cross`, `delete`, `desc`,
`distinct`, `else`, `end`, `except`, `exists`, `false`, `fetch`, `from`, `full`,
`group`, `having`, `ilike`, `in`, `inner`, `insert`, `intersect`, `into`, `is`, `join`, `left`,
`like`, `limit`, `natural`, `not`, `null`, `offset`, `on`, `or`, `order`,
`outer`, `primary`, `right`, `select`, `set`, `table`, `then`, `true`, `union`,
`update`, `using`, `values`, `when`, `where`, `with`.

A table is always named with its keyspace, as `keyspace.table`
([D-77](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
`SELECT * FROM orders` is refused. A column is `column` or `table.column`, where
`table` is the alias, or the table's name without its keyspace.

**Comments.** `--` runs to the end of the line. `/* ... */` may span lines and
does not nest.

**Literals.**

| Literal | Example | Notes |
|---|---|---|
| Text | `'it''s'` | Single quotes; `''` is one quote. No backslash escapes. |
| Bytes | `X'00ff'` | Pairs of hex digits; `X''` is empty. |
| UUID | `uuid '6f1c2a4e-8b3d-4c5e-9a7f-0123456789ab'` | 32 hex digits; hyphens are ignored. The value is 16 bytes. |
| Integer | `42`, `-9223372036854775808` | Digits only. From -2^63 to 2^63-1. No `_`. |
| Decimal | `1.50`, `.5` | Digits with a point. At most 38 digits. |
| Float | `1e3`, `2.5E-4` | Digits with an exponent. |
| Date, time, interval | `DATE '2024-01-31'` | Text after its type; see [Types](#types). |
| Array | `ARRAY[1, 2]` | Values of one type in brackets. |
| Boolean | `TRUE`, `FALSE` | |
| Null | `NULL` | |

**Parameters.** `$1`, `$2` and so on stand for values that the program passes
with the statement, counted from 1. A parameter without a value is an error.
`kontor sql` passes no values, so parameters are for the client library.
Parameters are not allowed in `LIMIT`, `OFFSET`, `CREATE PARTITION`, or the
expressions of `CHECK` and `CREATE POLICY`.

```sql
SELECT id, amount FROM shop.orders WHERE amount > $1 AND note = $2;
```

## Types

| Type | Also written | Values |
|---|---|---|
| `BOOLEAN` | `BOOL` | `TRUE`, `FALSE` |
| `SMALLINT` | `INT2` | Integers from -32768 to 32767 |
| `INT` | `INTEGER`, `BIGINT`, `INT4`, `INT8` | 64-bit signed integers |
| `DECIMAL(p, s)` | `NUMERIC`, `DECIMAL(p)`, `DECIMAL` | Exact decimals of at most `p` digits, `s` of them after the point; at most 38 digits in all |
| `DOUBLE PRECISION` | `FLOAT`, `FLOAT8`, `REAL`, `FLOAT4` | 64-bit floating-point numbers, with `NaN` and infinities |
| `TEXT` | `VARCHAR`, `CHARACTER VARYING` | UTF-8 text of any length |
| `VARCHAR(n)` | `CHARACTER VARYING(n)` | Text of at most `n` characters |
| `CHAR(n)` | `CHARACTER(n)`, `CHAR` (one character) | Text of `n` characters, padded with spaces |
| `BYTES` | `BYTEA`, `BLOB` | Byte strings |
| `UUID` | | Exactly 16 bytes |
| `DATE` | | Days from 0001-01-01 to 9999-12-31 |
| `TIME` | `TIME WITHOUT TIME ZONE` | Times of day, to the microsecond |
| `TIMESTAMP` | `TIMESTAMP WITHOUT TIME ZONE` | A date and a time, without a time zone |
| `TIMESTAMPTZ` | `TIMESTAMP WITH TIME ZONE` | An instant, shown in UTC |
| `INTERVAL` | | Months, days and microseconds |
| `type[]` | `type ARRAY` | Arrays of one dimension of any type above |
| `JSON` | `JSONB` | JSON values; see [JSON](#json) |
| `VECTOR(n)` | `VECTOR` (any length) | Vectors of 1 to 16000 finite 32-bit floats, as pgvector has them; see [vectors](#vectors) |

**Literals of these types.** `1.5` and `.5` are decimals; `1e3` and `2.5E-4`
are floats. Dates, times and intervals are written as text after their type:

```sql
SELECT DATE '2024-01-31', TIME '13:05:00.25', TIMESTAMP '2024-01-31 13:05',
       TIMESTAMP WITH TIME ZONE '2024-01-31 13:05+01:00', INTERVAL '1 year 2 mons 3 days 04:05:06',
       INTERVAL '3' DAY, ARRAY[1, 2, 3], '{a,b}'::text[];
```

Timestamps take a space or `T` between date and time. Offsets from UTC are
`Z`, `+02`, `+02:00` or `+0200`, and only a `TIMESTAMPTZ` may have one; a
timestamp without a time zone that has an offset is refused. Time zone names
are not supported, and Kontor shows every `TIMESTAMPTZ` in UTC, as `+00`.
Intervals are read as PostgreSQL reads them: units such as `year`, `mon`,
`day`, `hour`, `min` and `sec` with their plurals and short forms, `HH:MM:SS`,
`ago`, and ISO 8601 (`P1Y2M3DT4H`).

**Conversions.** `CAST(x AS type)` and `x::type` convert between numbers,
between text and every type, between truth values and integers, between
dates and timestamps, and from timestamps to times. Decimals and floats
become integers by rounding: decimals half away from zero, floats half to
even, as in PostgreSQL. A cast to `VARCHAR(n)` or `CHAR(n)` cuts text short.

Values convert by themselves in three cases only:

- **Numbers.** Integers, decimals and floats can be mixed. An integer and a
  decimal give a decimal; anything with a float gives a float.
- **Text for a date, a time, an interval or an array.** Where one of these is
  compared with text, or text is stored in such a column, the text is read as
  one, so `WHERE day > '2024-01-01'` works.
- **Storing.** A value stored in a column becomes the column's type: a number
  is rounded to a `DECIMAL`'s scale, a date becomes midnight in a
  `TIMESTAMP`. A value that does not fit, such as 40000 in a `SMALLINT` or six
  characters in a `VARCHAR(5)`, is an error, not cut short.

Otherwise comparing values of different types, such as `1 = 'a'`, is an
error. A UUID is 16 bytes, so a UUID column accepts `uuid '...'` or a 16-byte
`X'...'`.

**Arithmetic.** Arithmetic that overflows, and division by zero, are errors,
also for floats. Decimals keep the digits after the point that PostgreSQL
keeps: the larger number of both for `+` and `-`, their sum for `*`, and at
least 16 significant digits for `/`. Dates and times have this arithmetic:

| Expression | Result |
|---|---|
| `date + int`, `date - int` | The date that many days later or earlier |
| `date - date` | Days between them, as an integer |
| `date + time` | A timestamp |
| `timestamp + interval`, `timestamp - interval` | A timestamp; months follow the calendar, and the 31st of a shorter month becomes its last day. Dates count as midnight. |
| `timestamp - timestamp` | An interval in days and time |
| `time + interval`, `time - interval` | A time, around the clock |
| `time - time` | An interval |
| `interval + interval`, `interval * number`, `interval / number` | An interval |

**How values print.** As PostgreSQL prints them: decimals with their scale
(`9.50`), floats in the fewest digits that read back the same (`0.1`,
`1e+20`), timestamps as `2024-01-31 13:05:00`, intervals as `1 year 2 mons 3
days 04:05:06`, arrays as `{1,2,NULL}`.

**Where Kontor differs from PostgreSQL.**

- Decimals have at most 38 digits, and a result that needs more is an error.
- A `DECIMAL` without a precision stores 1.50 as 1.5, so that equal numbers
  are one key.
- `REAL` is 64-bit, as `DOUBLE PRECISION` is.
- `CHAR(n)` compares its padding: `'a  '` and `'a'` differ.
- Intervals of equal length, such as `INTERVAL '1 mon'` and `INTERVAL '30
  days'`, are equal in comparisons and groups, but are different keys.
- Dates before the year 1 or after 9999, `infinity`, and `TIME WITH TIME
  ZONE` are not supported.
- Floats have no negative zero: `-0.0` is `0`.
- Variances and standard deviations are `DOUBLE PRECISION` even of decimals,
  as are `power`, `sqrt`, `exp`, `ln` and `log` of decimals. The last digit of
  a float function's result can differ from PostgreSQL's, which comes from
  the C library.
- Types come from values, not from the query: `greatest(d, i)` of a null
  decimal `d` and an integer `i` is an integer, where PostgreSQL's is a
  decimal. `sign` of an integer and `div` follow PostgreSQL's types, a float
  and a decimal.
- Null sorts first when ascending, as the least value.
- Text sorts and compares by its bytes, as in PostgreSQL's `C` collation.

The differential tests in `crates/kontor-query/tests/differential.rs` compare
generated queries with PostgreSQL and SQLite on every push, within these
differences.

## Operators

From loosest to tightest binding:

| Level | Operators |
|---|---|
| 1 | `OR` |
| 2 | `AND` |
| 3 | `NOT` |
| 4 | `=`, `<>`, `!=`, `<`, `<=`, `>`, `>=`, `IS [NOT] NULL \| TRUE \| FALSE \| UNKNOWN`, `IS [NOT] DISTINCT FROM`, `[NOT] IN`, `[NOT] LIKE`, `[NOT] ILIKE`, `[NOT] BETWEEN ... AND ...` |
| 5 | `\|\|` (text concatenation), `<->`, `<=>`, `<#>`, `<+>` (vector distances) |
| 6 | `+`, `-` |
| 7 | `*`, `/`, `%` |
| 8 | unary `-` and `+` |
| 9 | `x::type`, `array[i]` |

`/` divides integers towards zero. `%` gives the remainder, with the sign of
the left operand. `LIKE` matches `%` to any run of characters and `_` to one
character, and is case-sensitive; `ILIKE` ignores case. A backslash makes the
next character of the pattern plain, and `LIKE pattern ESCAPE 'c'` names
another character, or none with `ESCAPE ''`. `IN` takes a list of values or a
subquery with one column.

`a IS DISTINCT FROM b` is like `a <> b`, but treats null as a value: it is
never null itself, and two nulls are not distinct. `x IS TRUE` is
`x IS NOT DISTINCT FROM TRUE`, so it is false for null; `IS UNKNOWN` is
`IS NULL`.

**NULL.** Null means unknown, as in standard SQL. An operator or function with
a null argument gives null, except the `IS` forms, `AND`, `OR`, `IN`, `CASE`,
and the functions `coalesce`, `nullif`, `greatest`, `least`, `concat`,
`concat_ws` (but for a null separator) and the array functions that say
otherwise below. `FALSE AND NULL` is false and `TRUE OR NULL` is true. `x IN (...)` is
null when no value matches but one of them is null, so `NOT IN` over a list
with a null is never true. `WHERE`, `ON`, `HAVING` and `CASE WHEN` keep a row
only when the condition is true, not when it is null.

## Functions

Functions take the arguments PostgreSQL's do and give what PostgreSQL's give,
except where this section says otherwise. Places in text count characters,
from 1.

**Text.**

| Function | Result |
|---|---|
| `lower(text)`, `upper(text)` | The text in lower or upper case. Only ASCII letters change. |
| `initcap(text)` | Each word's first letter in upper case and the rest in lower case, for ASCII letters. |
| `length(text)` (or `char_length`) | Number of characters. |
| `length(bytes)`, `octet_length(text or bytes)` | Number of bytes. |
| `substring(s FROM start FOR n)`, `substring(s, start, n)` | `n` characters from `start`; to the end without `n`. Of bytes too. |
| `position(sub IN s)`, `strpos(s, sub)` | Where `sub` first starts in `s`, or 0. |
| `trim([LEADING \| TRAILING \| BOTH] [chars] FROM s)`, `btrim`, `ltrim`, `rtrim` | `s` without the characters of `chars` (a space by default) at its ends. |
| `replace(s, from, to)` | `s` with each `from` replaced by `to`. |
| `left(s, n)`, `right(s, n)` | The first or last `n` characters; all but the last or first `-n` when `n` is negative. |
| `lpad(s, n [, fill])`, `rpad` | `s` filled at the start or end with `fill` (a space) to `n` characters, or cut to them. |
| `repeat(s, n)`, `reverse(s)` | `s` repeated, or backwards. |
| `split_part(s, delimiter, n)` | The `n`th field, or the `-n`th from the end. |
| `starts_with(s, prefix)` | Whether `s` starts with `prefix`. |
| `concat(a, ...)`, `concat_ws(separator, a, ...)` | The texts of the arguments that are not null, joined. |
| `chr(n)`, `ascii(s)` | The character with code `n`; the code of the first character. |
| `encode(bytes, 'hex' \| 'base64')`, `decode(text, format)` | Bytes as text, and back. |

**Numbers.** `round`, `trunc`, `ceil`, `floor`, `sign`, `abs` and `div` keep
decimals decimal. The others work in `DOUBLE PRECISION`.

| Function | Result |
|---|---|
| `abs(x)`, `sign(x)` | The value without its sign; -1, 0 or 1. |
| `round(x [, places])`, `trunc(x [, places])` | Rounded half away from zero (to even for floats), or cut, to `places` digits after the point; negative `places` round to tens, hundreds and so on. |
| `ceil(x)` (or `ceiling`), `floor(x)` | The nearest whole number up or down. |
| `div(a, b)`, `mod(a, b)` | The quotient towards zero, and the remainder. |
| `power(a, b)`, `sqrt(x)`, `cbrt(x)`, `exp(x)`, `ln(x)`, `log(x)`, `log(base, x)` | As in mathematics; `log(x)` is to base 10. Out of their domain, or overflowing, they are errors. |
| `pi()`, `degrees(x)`, `radians(x)`, `sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2(y, x)` | Trigonometry in radians. |

**Choices.**

| Function | Result |
|---|---|
| `coalesce(a, b, ...)` | The first argument that is not null. |
| `nullif(a, b)` | Null if `a = b`, else `a`. |
| `greatest(a, ...)`, `least(a, ...)` | The greatest or least argument that is not null. |
| `current_principal()` | The identity that runs the statement, as bytes. |

**Dates and times.** Kontor has no clock: `now()`, `current_date` and the
like are refused, so that a statement gives the same answer wherever it
runs. Pass the time as a parameter.

| Function | Result |
|---|---|
| `extract(field FROM x)` | A field of a date, time, timestamp or interval, as a decimal: `millennium`, `century`, `decade`, `year`, `isoyear`, `quarter`, `month`, `week`, `day`, `dow`, `isodow`, `doy`, `hour`, `minute`, `second`, `milliseconds`, `microseconds`, `epoch`. |
| `date_part('field', x)` | The same, as a float. |
| `date_trunc('field', x)` | A timestamp or interval cut down to the start of the field. Of a date, a `TIMESTAMP WITH TIME ZONE`. |
| `make_date(y, m, d)`, `make_time(h, m, s)`, `make_timestamp(y, mo, d, h, mi, s)` | The date, time or timestamp of these parts. |
| `date_bin(stride, x, origin)` | The start of the bin of `stride` (an interval without months) that `x` is in, of the bins from `origin`, as in PostgreSQL. |
| `time_bucket(width, x [, origin])` | The same, as TimescaleDB has it: by default from Monday 2000-01-03, so that weeks start on Mondays. A width in months counts months from 2000-01-01, or from `origin`. A date stays a date. Of integers, `time_bucket(5, 13)` is 10, and the third argument is an offset. See [gap filling](#gap-filling). |

**Arrays.** Arrays have one dimension.

| Function | Result |
|---|---|
| `array_length(a, 1)`, `cardinality(a)` | Number of elements; `array_length` is null for an empty array. |
| `array_append(a, x)`, `array_prepend(x, a)`, `array_cat(a, b)` | The array with more elements. A null array counts as empty. |
| `array_position(a, x)` | Where `x` first is, from 1, or null. It finds a null. |
| `array_remove(a, x)` | The array without elements equal to `x`. |
| `array_to_string(a, separator [, null_text])` | The elements' texts joined; nulls left out, or shown as `null_text`. |

| Aggregate | Result |
|---|---|
| `count(*)` | Number of rows. |
| `count(x)` | Number of rows where `x` is not null. |
| `sum(x)` | Sum of the numbers or intervals that are not null. Null for no rows. A sum of integers that overflows becomes a decimal. |
| `avg(x)` | Mean of the numbers or intervals. The mean of integers or decimals is a decimal, with PostgreSQL's scale. |
| `min(x)`, `max(x)` | Least or greatest value that is not null, of any type. |
| `bool_and(x)` (or `every`), `bool_or(x)` | Whether all, or any, of the truth values are true. |
| `string_agg(text, separator)` | The texts, with the separator between them. |
| `array_agg(x)` | The values, nulls too, as an array. |
| `var_samp(x)` (or `variance`), `var_pop(x)` | Variance of a sample, or of a population, as `DOUBLE PRECISION`. |
| `stddev_samp(x)` (or `stddev`), `stddev_pop(x)` | Standard deviation, the same way. |

Every aggregate but `count(*)` ignores nulls, except `array_agg`, and gives
null for no rows, except `count`. An aggregate takes these forms:

```text
aggregate([DISTINCT | ALL] argument, ... [ORDER BY expression [ASC | DESC] [NULLS {FIRST | LAST}], ...])
  [FILTER (WHERE condition)]
```

`DISTINCT` counts each different combination of arguments once. `ORDER BY`
sets the order in which rows are taken, which `string_agg` and `array_agg`
show. `FILTER` takes only the rows for which the condition is true.

Aggregates may appear in the select list, `HAVING` and `ORDER BY`. They may
not appear in `WHERE`, `ON`, `GROUP BY`, `UPDATE ... SET`, `VALUES`, or inside
another aggregate.

**Window functions.** A function followed by `OVER (...)` is computed for
each row from the rows of its partition, after `WHERE`, `GROUP BY` and
`HAVING`, without merging rows:

```text
function(arguments) [FILTER (WHERE condition)] OVER (
  [PARTITION BY expression, ...]
  [ORDER BY expression [ASC | DESC] [NULLS {FIRST | LAST}], ...]
  [{ROWS | RANGE | GROUPS} {start | BETWEEN start AND end}]
)
```

| Function | Result |
|---|---|
| `row_number()` | The row's place in its partition, from 1. |
| `rank()`, `dense_rank()` | The place of the first row equal to it in order; `dense_rank` has no gaps. |
| `percent_rank()`, `cume_dist()` | (rank - 1) / (rows - 1); the share of rows before or equal to it. |
| `ntile(n)` | Which of `n` buckets of nearly equal size the row is in, from 1. |
| `lag(x [, n [, default]])`, `lead(...)` | `x` of the row `n` (1 by default) before or after, or `default` (null by default). |
| `first_value(x)`, `last_value(x)`, `nth_value(x, n)` | `x` of the first, last or nth row of the frame. |
| any aggregate | The aggregate over the frame. `DISTINCT` and `ORDER BY` inside it are not allowed here. |

The frame of a row is the part of its partition that an aggregate and the
`*_value` functions see. Its start and end are each `UNBOUNDED PRECEDING`,
`n PRECEDING`, `CURRENT ROW`, `n FOLLOWING` or `UNBOUNDED FOLLOWING`; without
an end, it ends at `CURRENT ROW`. `ROWS` counts rows, `GROUPS` counts groups
of rows that are equal in order, and `RANGE` is a distance in the value of
the one `ORDER BY` expression, a number or, for dates and times, an
interval. In `RANGE` and `GROUPS`, `CURRENT ROW` includes the rows equal to
it. Without a frame, it runs from the partition's start to the last row
equal to the current one, so without `ORDER BY` it is the whole partition.

```sql
SELECT id, amount,
       sum(amount) OVER (PARTITION BY customer ORDER BY id) AS running,
       rank() OVER (ORDER BY amount DESC) AS place,
       avg(amount) OVER (ORDER BY id ROWS BETWEEN 2 PRECEDING AND CURRENT ROW) AS recent
FROM shop.orders;
```

Window functions may appear only in the select list and `ORDER BY`, and not
inside an aggregate or another window function. Named windows (`WINDOW w AS
(...)`) and `EXCLUDE` are not supported yet.

## JSON

`JSON` holds JSON values as PostgreSQL's `jsonb` does: an object keeps
each key once, the last one given, in an order of its own (shorter keys
first); numbers are exact and keep their scale, so `1.50` stays `1.50`; and
the text it prints is `{"a": 1, "b": [true, null]}`. Text becomes JSON
where it is stored in a `JSON` column, compared with JSON, or cast with
`CAST(t AS JSON)` or `t::jsonb`; it must be JSON as RFC 8259 has it.

```sql
CREATE TABLE shop.events (id INT PRIMARY KEY, body JSON);
INSERT INTO shop.events VALUES (1, '{"kind": "sale", "items": [{"sku": "a1", "n": 2}]}');
SELECT body -> 'items' -> 0 ->> 'sku' FROM shop.events WHERE body ->> 'kind' = 'sale';
```

| Form | What it gives |
|---|---|
| `x IS [NOT] JSON [VALUE \| SCALAR \| ARRAY \| OBJECT] [WITH UNIQUE [KEYS]]` | Whether text is JSON of that kind; with `WITH UNIQUE`, whether each object in it has each key once. |
| `JSON(text [WITH UNIQUE [KEYS]])` | The JSON that text is. |
| `JSON_SCALAR(v)` | A number, string or truth value as JSON. Dates and times become strings in ISO 8601, such as `"2024-01-02T03:04:05"`. |
| `JSON_SERIALIZE(j)` | JSON as text. |
| `JSON_OBJECT(k : v, k VALUE v, ... [NULL \| ABSENT ON NULL] [WITH UNIQUE [KEYS]])` | An object. `ABSENT ON NULL` leaves out members whose value is null, SQL's or JSON's; `NULL ON NULL`, the default, keeps them. |
| `JSON_ARRAY(v, ... [ABSENT \| NULL ON NULL])` | An array. `ABSENT ON NULL`, the default here, leaves out SQL nulls. |
| `JSON_ARRAYAGG(v [ORDER BY ...] [ABSENT \| NULL ON NULL])` | An aggregate: the values as an array, in the order given. |
| `JSON_OBJECTAGG(k : v [NULL \| ABSENT ON NULL] [WITH UNIQUE [KEYS]])` | An aggregate: an object of the keys and values. |
| `j -> 'key'`, `j -> n` | An object's member, or an array's item from 0; negative `n` counts from the end. A scalar is an array of one, as in PostgreSQL. Null if there is none. |
| `j ->> 'key'`, `j ->> n` | The same as text: a string without its quotes, JSON null as SQL null. |

The constructors take `RETURNING JSON` (or `JSONB`), and give JSON in any
case. A value that goes into JSON becomes what PostgreSQL's `to_jsonb`
makes of it: numbers stay numbers, JSON stays JSON, arrays become arrays,
and anything else becomes a string of its text. A key that is null, or the
same key twice where keys must differ, is an error.

JSON values compare as `jsonb` does: objects, then arrays, then truth
values, numbers, strings and null, with more members or items first; an
empty array at the top comes before everything else. Equal numbers are
equal whatever their scale, so `DISTINCT` and `GROUP BY` keep one of
`{"a": 1}` and `{"a": 1.0}`. JSON cannot be in a primary key, a sealing, a
data subject or an index, since equal values can be written more than one
way.

### Path queries

`JSON_EXISTS`, `JSON_VALUE` and `JSON_QUERY` follow a path into JSON, in
the SQL/JSON path language. The path is text in quotes; it is read when the
statement is, so a mistake in it is an error before anything runs.

```sql
SELECT JSON_VALUE(body, '$.items[0].sku'),
       JSON_QUERY(body, '$.items[*] ? (@.n > $least)' PASSING 1 AS least WITH WRAPPER)
FROM shop.events
WHERE JSON_EXISTS(body, 'strict $.kind');
```

| Form | What it gives |
|---|---|
| `JSON_EXISTS(j, path [PASSING v AS name, ...] [{TRUE \| FALSE \| UNKNOWN \| ERROR} ON ERROR])` | Whether the path finds anything. On an error it gives false unless told otherwise. |
| `JSON_VALUE(j, path [PASSING ...] [RETURNING type] [{ERROR \| NULL \| DEFAULT e} ON EMPTY] [{ERROR \| NULL \| DEFAULT e} ON ERROR])` | The one scalar the path finds, as `type`, text by default. JSON null is null; an array, an object or more than one item is an error. |
| `JSON_QUERY(j, path [PASSING ...] [RETURNING type] [WITH [CONDITIONAL \| UNCONDITIONAL] [ARRAY] WRAPPER \| WITHOUT [ARRAY] WRAPPER] [{KEEP \| OMIT} QUOTES [ON SCALAR STRING]] [{ERROR \| NULL \| EMPTY [ARRAY] \| EMPTY OBJECT \| DEFAULT e} ON EMPTY] [... ON ERROR])` | The JSON the path finds. With a wrapper, the items go in an array: always, or with `CONDITIONAL` when there is more than one. Without one, more than one item is an error. `OMIT QUOTES` gives a string's text. |

`j` is JSON or text that is JSON; text that is not is an error whatever
`ON ERROR` says. A null `j` gives null. `ON EMPTY` applies when the path
finds nothing, and is null by default; `ERROR ON EMPTY` is an error whatever
`ON ERROR` says. `ON ERROR` applies to errors in the path, to too many
items, and to a result that does not convert to `type`; it is null by
default. A type other than JSON reads the item's text, as PostgreSQL's
input functions do: `JSON_VALUE` of `1.5` returning `INT` is an error, and
of `true` gives the text `t`.

A path starts with `lax` (the default) or `strict`, then one expression:

| Part | Meaning |
|---|---|
| `$`, `$name` | The JSON, or a value passed with `PASSING v AS name`. |
| `.key`, `."key"`, `.*` | A member of an object, or all of their values. |
| `[i]`, `[i to j]`, `[i, j]`, `[*]`, `last` | Elements of an array, from 0; `last` is the last index. |
| `? (predicate)` | The items for which the predicate is true; `@` is the item. |
| `+ - * / %`, unary `-` and `+` | Arithmetic on single numbers. |
| `== != <> < <= > >=`, `&&`, `\|\|`, `!(...)`, `(...) is unknown`, `exists (...)`, `starts with` | Predicates: true, false or unknown. |
| `.type()`, `.size()`, `.double()`, `.ceiling()`, `.floor()`, `.abs()`, `.keyvalue()` | Methods of SQL:2016. |
| `.string()`, `.boolean()`, `.bigint()`, `.integer()`, `.number()`, `.decimal([p[, s]])` | Methods of SQL:2023, as PostgreSQL 17 has them. |
| `.datetime()`, `.date()`, `.time([p])`, `.time_tz([p])`, `.timestamp([p])`, `.timestamp_tz([p])` | A date or time read from a string, of the kind `.datetime()` finds or as the method says, with `p` digits of seconds. |

The date and time methods read a string as PostgreSQL does without a
template: `2024-01-02`, `03:04:05[.ffffff]`, or both, separated by a space
or `T`, with an offset (`+02`, `-05:30`, `Z`) or not. The items they make
compare with each other, dates and timestamps on one side and times on the
other, but not with strings; one without an offset counts as UTC, as do
conversions between them, so `.date()` of `2024-01-02 01:00:00+02` is
`2024-01-01`. In JSON they are strings in ISO 8601 form; `JSON_VALUE` gives
them as SQL's dates and times (a time with an offset as text), and a date
or time passed with `PASSING` is one.

In lax mode an array is taken apart where an accessor needs its elements,
a single item counts as an array of one, and a missing member or element
is no item rather than an error. Strict mode makes these errors. A
comparison is true if any pair of items compares true; items of different
kinds do not compare, which makes it unknown. Errors inside a filter make
its predicate unknown. In lax mode, `JSON_EXISTS` and `exists` stop at the
first item, so an error after it does not count, as in PostgreSQL.

**Where it differs.** A JSON number has at most 38 digits, as a decimal
does; PostgreSQL keeps more. Text cannot hold `\u0000`, and arrays and
objects nest at most 256 deep. `JSON_SERIALIZE` and `JSON(text)` give the
text as `jsonb` prints it, where PostgreSQL's `json` keeps the text as it
was written. In paths, `like_regex` is refused, since Kontor has no
regular expressions, and so are PostgreSQL's `.**` accessor and
`.datetime(template)`; dates before 0001 or after 9999 are errors; the
time zone is always UTC, as PostgreSQL's is when set to it; and the `id`
that `.keyvalue()` gives numbers the objects it is applied to from 0, where
PostgreSQL gives a position in its storage.

### JSON_TABLE

`JSON_TABLE` makes rows from JSON, and goes in `FROM`. After a comma,
`CROSS JOIN`, `JOIN ... ON` or `LEFT JOIN ... ON TRUE`, it can use the
columns of what comes before it, and gives each of those rows the rows it
makes from it; `LEFT JOIN` keeps a row it makes none from, with nulls.

```sql
SELECT o.id, item.*
FROM shop.orders o,
     JSON_TABLE(o.body, '$.items[*]' COLUMNS (
         n FOR ORDINALITY,
         sku TEXT PATH '$.sku',
         qty INT PATH '$.qty' DEFAULT 1 ON EMPTY,
         tags JSON PATH '$.tags' WITH WRAPPER,
         gift BOOL EXISTS PATH '$.gift',
         NESTED PATH '$.parts[*]' COLUMNS (part TEXT PATH '$')
     )) AS item;
```

```text
JSON_TABLE(json, path [AS name] [PASSING value AS name, ...]
           COLUMNS (column, ...) [{ERROR | EMPTY [ARRAY]} ON ERROR])
  [[AS] alias [(name, ...)]]

column:
  name FOR ORDINALITY
  name type [FORMAT JSON] [PATH path] [wrapper] [quotes] [... ON EMPTY] [... ON ERROR]
  name type EXISTS [PATH path] [... ON ERROR]
  NESTED [PATH] path [AS name] COLUMNS (column, ...)
```

Each item the path finds is a row. A column is `JSON_VALUE` of its path in
the item, or `JSON_QUERY` when its type is JSON or it has `FORMAT JSON`, a
wrapper or quotes; with `EXISTS` it is `JSON_EXISTS`. Its path is `$.name`
if it has none, and the table's `PASSING` values are its variables too.
`FOR ORDINALITY` numbers the rows from 1, at most once in a `COLUMNS` list.
A `NESTED` path makes rows from each item of its own, numbered on their
own; the row of the item it is in repeats for each, and is kept once with
nulls when there are none. The rows of two `NESTED` paths side by side
follow one another, each with nulls in the other's columns. A null `json`
makes no rows; an error in a path makes none unless the table says
`ERROR ON ERROR`, which is not its columns' (theirs is null by default).
Names of columns and paths have to differ.

## Property graphs

A property graph (SQL/PGQ, ISO/IEC 9075-16) looks at tables as vertices and
edges. [`CREATE PROPERTY GRAPH`](#create-property-graph) says which tables
are which; `GRAPH_TABLE` in `FROM` finds paths through them.

```sql
SELECT * FROM GRAPH_TABLE (social.g
  MATCH (a IS person WHERE a.name = 'Ann')-[k IS knows]->{1,2}(b IS person),
        (b)-[IS lives_in]->(c IS city)
  WHERE b.age > 30
  COLUMNS (b.name, c.name AS city)
) AS friends;
```

```text
GRAPH_TABLE (graph MATCH path_pattern, ... [WHERE condition]
             COLUMNS (expression [AS name], ...)) [[AS] alias]

path_pattern:  [WALK | TRAIL | ACYCLIC | SIMPLE] [PATH | PATHS]
               vertex [edge vertex ...]
vertex:        ([name] [IS label_expression] [WHERE condition])
edge:          -[...]->  <-[...]-  -[...]-  <-[...]->   ->  <-  -  <->
               with [name] [IS label_expression] [WHERE condition] inside
               the brackets, and after it a quantifier:
               {n}  {m,n}  {,n}  ?
label_expression: label | % | !e | e & e | e | e | (e)
```

A pattern matches when each of its vertices and edges is a row of one of the
graph's tables, with the labels it asks for, and each edge's ends are the
vertices beside it, in the direction of its arrow; `-` goes either way, and
an edge from a vertex to itself matches it once. A name that appears twice
is one element, so `(a)->(b)->(a)` finds cycles, and names shared between
patterns join them. `x.p` is property `p` of element `x`: null if `x`'s
table does not have it, an error if no table of the graph does.
`IS label` (`:label` too) asks for a label; with no label expression, or
`%`, any table will do.

A quantifier repeats an edge, with a vertex between each: `-[e]->{1,3}`
matches one to three edges in a row, at most 16, and `{0,n}` lets the
vertices on either side be one vertex. The name of a quantified edge means
each of its edges in turn, so only its own `WHERE` can use it. The path's
mode limits what repeats: `TRAIL` matches no edge twice, `ACYCLIC` no vertex
twice, and `SIMPLE` no vertex twice but that it may end where it starts.
`WALK`, the default, allows anything.

Each match is a row, and `GRAPH_TABLE` is like a subquery: it cannot use the
columns before it in `FROM`, and joins with them as any source does. It
reads the graph's tables with the reader's policies, and finds a vertex's
edges with the edge table's keys or indexes where the pattern fixes the
vertex's key, as `(a WHERE a.id = 3)` does. A pattern becomes one join for
each way of picking a table for each element; one that would need more than
4096 joins is refused, as is any query inside `GRAPH_TABLE`.

## Vectors

`VECTOR(n)` holds vectors of `n` 32-bit floats, written `'[1, 2.5, -3]'`, or
cast from an array of numbers. They print as pgvector prints them, with the
fewest digits that read back. A vector cannot be a key, or in an index
but the graphs below.

| Operator or function | Result |
|---|---|
| `a <-> b`, `l2_distance(a, b)` | Euclidean distance |
| `a <=> b`, `cosine_distance(a, b)` | One minus the cosine of the angle; NaN for a vector of zeros |
| `a <#> b` | The inner product, negated, so that nearer sorts first |
| `inner_product(a, b)` | The inner product |
| `a <+> b`, `l1_distance(a, b)` | Taxicab distance |
| `a + b`, `a - b`, `a * b` | Element by element |
| `vector_dims(a)`, `vector_norm(a)`, `l2_normalize(a)` | Dimensions, Euclidean length, and the vector scaled to length 1 |

Vectors of different lengths are refused. Distances are summed in single
precision, in order; pgvector lets its compiler reorder and fuse the sums,
so the last digits can differ from it. The differential tests compare
generated vector queries with pgvector to within that rounding.
`ORDER BY v <-> '[...]' LIMIT k` finds the nearest rows exactly, reading
every row, unless an index finds them.

**Indexes of near vectors.** An HNSW index, as pgvector has, is a graph of
a `VECTOR(n)` column's vectors in which each links to near ones:

```sql
CREATE INDEX items_embedding ON shop.items USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);
SELECT id FROM shop.items ORDER BY embedding <=> '[0.1, 0.2, 0.3]' NULLS LAST LIMIT 10;
```

The operator classes are `vector_l2_ops` (`<->`), `vector_ip_ops` (`<#>`),
`vector_cosine_ops` (`<=>`) and `vector_l1_ops` (`<+>`). `m`, from 2 to 100,
is how many links each vector keeps (twice that on the lowest level), and
`ef_construction`, from 4 to 1000 and at least twice `m`, how many
candidates adding one looks at. A query of one table that orders by the
index's operator between its column and a vector, ascending, with a `LIMIT`,
reads the graph instead of the table: at least 40 candidates (pgvector's
`hnsw.ef_search`) or as many as it wants, four times that when it has a
`WHERE`, in each partition. The candidates are sorted by their exact
distances, so the answer is right for them, but a row the graph misses is
missed, as with pgvector; and a `WHERE` can leave fewer rows than the limit.
Null sorts first here, so the index is used only for a `NOT NULL` column or
with `NULLS LAST`. Nulls, and for cosine distance vectors of zeros, are not in
the graph.

A graph's nodes hold their vectors and are stored, encrypted, in the table's
partition. A row's level in the graph comes from a hash of its key. A table
whose rows are sealed for a data subject, are kept for a time, or are a time
series cannot have one, and a table with one cannot be resealed.

## Gap filling

`time_bucket_gapfill(width, x, start, finish)` among the `GROUP BY` keys is
`time_bucket(width, x)`, and adds a row for each bucket from the one `start`
is in to the last that starts before `finish` that a group lacks; the
groups are those of the other keys. Rows that it adds have nulls but for
their keys, aggregates such as `count(*)` among them. Among the results,
`locf(aggregate)` in an added row is the aggregate's value in the row
before that was not added, and `interpolate(aggregate)` is on the line
between those of the rows around it that were not added (null if there is
none on one side), as TimescaleDB computes it: rounded for integers, halves
away from zero.

```sql
SELECT dev, time_bucket_gapfill(INTERVAL '1 hour', at,
         TIMESTAMP '2024-01-01 00:00', TIMESTAMP '2024-01-02 00:00') AS hour,
       avg(temp), locf(avg(temp)), interpolate(max(temp))
FROM t.readings
WHERE at >= TIMESTAMP '2024-01-01 00:00' AND at < TIMESTAMP '2024-01-02 00:00'
GROUP BY dev, hour ORDER BY dev, hour;
```

`start` and `finish` are required, and the same for every row; they do not
filter, so rows outside them stay. A query makes at most a million buckets
for each group. The differential tests compare gap filling with the same
query written for PostgreSQL with `generate_series` and windows.

## SELECT

```text
[WITH [RECURSIVE] name [(column, ...)] AS (query), ...]
SELECT [DISTINCT | ALL] * | expression [[AS] name], ...
  [FROM source [join ...]]
  [WHERE condition]
  [GROUP BY expression, ...]
  [HAVING condition]
[{UNION | INTERSECT | EXCEPT} [ALL | DISTINCT] SELECT ...] ...
[ORDER BY expression [ASC | DESC] [NULLS {FIRST | LAST}], ...]
[LIMIT n | ALL] [OFFSET n [ROW | ROWS]]
[FETCH {FIRST | NEXT} [n] {ROW | ROWS} ONLY]
```

Each result column is named by its alias, or by the column it reads, or
otherwise `columnN` for its position N. Without `FROM`, a select gives one row.

```sql
SELECT id, amount * 2 AS doubled FROM shop.orders WHERE amount BETWEEN 10 AND 100;
SELECT 1 + 2, 'a' || 'b', lower('ABC');
```

**FROM and joins.** A source is a table with an optional alias, a name from
`WITH`, a subquery in parentheses with a required alias,
[`JSON_TABLE`](#json_table) or [`GRAPH_TABLE`](#property-graphs). An alias may be
followed by names for the source's columns in parentheses:
`(VALUES (1, 'a')) AS t (id, name)`. Sources are joined with:

- `[INNER] JOIN`, `LEFT [OUTER] JOIN`, `RIGHT [OUTER] JOIN` or
  `FULL [OUTER] JOIN`, each with `ON condition` or `USING (column, ...)`
- `NATURAL` before any of those, without `ON` or `USING`, which joins on every
  column name the two sides share
- `CROSS JOIN`, or a comma

`USING` and `NATURAL` give each shared column once, before the other columns,
and only by its plain name: after `a JOIN b USING (k)`, write `k`, not `a.k`.
In a full join it is the value from whichever side has one.

```sql
SELECT c.name, o.amount
FROM shop.customers c LEFT JOIN shop.orders o ON o.customer = c.id
WHERE c.region = 'eu';
```

**GROUP BY and HAVING.** Groups rows by expressions. Every column outside an
aggregate must be grouped. With aggregates but no `GROUP BY`, all rows form one
group, so `count(*)` over no rows gives one row with 0. `SELECT *` cannot be
grouped.

```sql
SELECT customer, count(*) n, sum(amount) total
FROM shop.orders
GROUP BY customer
HAVING sum(amount) > 100
ORDER BY total DESC;
```

**ORDER BY, LIMIT and OFFSET.** `ORDER BY` takes expressions, result names, or
result positions counted from 1. Positions need a select list, not `*`.
Ascending is the default. Null is the least value, so nulls sort first when
ascending and last when descending, unless `NULLS FIRST` or `NULLS LAST` says
otherwise. (PostgreSQL's default is the opposite; SQLite's is the same.) After
`DISTINCT` or a set operation, only result columns can be used. `LIMIT` and
`OFFSET` take integer literals; either may appear without the other.
`FETCH FIRST n ROWS ONLY` is the standard spelling of `LIMIT n`.

```sql
SELECT name, region FROM shop.customers ORDER BY 2, name DESC LIMIT 10 OFFSET 20;
```

**DISTINCT.** `SELECT DISTINCT` keeps each different row once. `SELECT ALL` is
the default.

**UNION, INTERSECT and EXCEPT.** `UNION` gives the rows of both queries,
`INTERSECT` those in both, and `EXCEPT` those of the first that are not in the
second. Each removes duplicate rows; with `ALL` they keep them, counted:
`INTERSECT ALL` keeps a row as often as it is in both, and `EXCEPT ALL` as
often as it is more in the first. Nulls are equal to each other here.
`INTERSECT` binds more tightly than the other two, which go from left to right.
The queries need the same number of columns; the names come from the first.
`ORDER BY`, `LIMIT` and `OFFSET` apply to the whole result. A query in
parentheses can have its own.

```sql
SELECT id FROM shop.orders WHERE amount > 100
UNION ALL
SELECT id FROM shop.orders WHERE note IS NULL
ORDER BY id;
```

**VALUES.** `VALUES (...), (...)` is a query of literal rows. Every row has
the same length. Its columns are named `column1`, `column2`, and so on.

**WITH.** `WITH name AS (query)` names a query for the statement that
follows, which can use it as a source any number of times. Later names can
use earlier ones, and a subquery can have its own `WITH`, whose names hide
outer ones.

`WITH RECURSIVE` lets a query refer to itself. It has to be
`base UNION [ALL] step`, where only `step` names it: the base gives the first
rows, and the step runs again on the rows of the last round until a round
gives none. With `UNION`, rows found before are dropped, so a query over a
graph with cycles ends. A recursive query that finds more than a million rows
fails.

```sql
WITH RECURSIVE reports (id, depth) AS (
  SELECT id, 1 FROM hr.staff WHERE manager = 7
  UNION ALL
  SELECT s.id, r.depth + 1 FROM hr.staff s JOIN reports r ON s.manager = r.id
)
SELECT id, depth FROM reports ORDER BY depth, id;
```

**Subqueries.** A subquery in parentheses can be a value (one column; null if
it has no rows; more than one row is an error), the right side of `IN`, the
argument of `EXISTS`, or a source in `FROM`. Subqueries can refer to columns of
the query around them.

```sql
SELECT c.name,
       (SELECT max(amount) FROM shop.orders o WHERE o.customer = c.id) AS largest
FROM shop.customers c
WHERE EXISTS (SELECT * FROM shop.orders o WHERE o.customer = c.id)
  AND c.id IN (SELECT customer FROM shop.orders WHERE amount > 50);
SELECT t.n FROM (SELECT count(*) AS n FROM shop.orders) AS t;
```

**CASE.** Both forms exist. Without `ELSE`, the result is null when nothing
matches.

```sql
SELECT o.id,
       CASE WHEN amount >= 100 THEN 'large' WHEN amount >= 10 THEN 'medium' ELSE 'small' END AS size,
       CASE region WHEN 'eu' THEN 1 ELSE 0 END AS in_eu
FROM shop.orders o JOIN shop.customers c ON o.customer = c.id;
```

## INSERT, UPDATE and DELETE

The rows of `INSERT` come from `VALUES` or a query. Without a column list,
they give every column in order. Columns that are not listed get their
default, or null. `DEFAULT VALUES` inserts one row of defaults. A row whose
primary key, or unique columns, another row has already is refused.

```sql
INSERT INTO shop.customers (id, name, region, active)
VALUES (uuid '6f1c2a4e-8b3d-4c5e-9a7f-0123456789ab', 'Ann', 'eu', TRUE);
INSERT INTO shop.orders (id, customer, amount)
SELECT 100, id, 25 FROM shop.customers WHERE name = 'Ann';
```

`ON CONFLICT` says what to do with such a row instead:

```sql
INSERT INTO shop.stock (sku, count) VALUES ('a1', 5)
ON CONFLICT (sku) DO UPDATE SET count = stock.count + excluded.count;
INSERT INTO shop.tags (name) VALUES ('new') ON CONFLICT DO NOTHING;
```

`DO NOTHING` leaves the row there as it is, and may name no columns: then
any conflict counts. `DO UPDATE SET ... [WHERE condition]` names the primary
key or a unique constraint's columns, and changes the row there; `excluded`
is the row that was not inserted. Rows are inserted one after the other, so
a later row can conflict with an earlier one, but `DO UPDATE` cannot change
one row twice in a statement. A conflict on other columns than those named
is still an error.

`INSERT`, `UPDATE` and `DELETE` can end in `RETURNING` and a list like
`SELECT`'s, or `*`, to get back each row they wrote: as it is after, or for
`DELETE`, as it was.

```sql
INSERT INTO shop.orders (id, customer, amount) VALUES (101, uuid '...', 30)
RETURNING id, amount * 2 AS doubled;
```

`UPDATE` sets columns from expressions over the row as it was. `DELETE`
removes rows. Without `WHERE`, both affect every row.

```sql
UPDATE shop.orders SET amount = amount + 5, note = 'adjusted' WHERE id = 100;
DELETE FROM shop.orders WHERE amount < 10;
```

Every new or changed row is checked: `NOT NULL`, the column types, `CHECK`,
`UNIQUE` and foreign key constraints, and policies. If one row fails, the
statement changes nothing.

## Transactions

`kontor sql` recognises `BEGIN`, `COMMIT` and `ROLLBACK` as statements on their
own. Variants such as `BEGIN TRANSACTION` or `START TRANSACTION` are refused.
Outside a transaction, each statement commits on its own.

```sql
BEGIN;
UPDATE shop.orders SET amount = amount - 5 WHERE id = 100;
INSERT INTO shop.orders (id, customer, amount)
VALUES (101, uuid '6f1c2a4e-8b3d-4c5e-9a7f-0123456789ab', 5);
COMMIT;
```

Transactions are serializable. A transaction can use one partition
([D-241](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
Tables that are not sealed share their keyspace's partition; each value of a
sealed table's sealed columns has its own. Writing to a second partition is an
error. Reads outside a transaction see all partitions as of one moment. A
statement that fails inside a transaction undoes only its own changes; the
transaction stays open. Schema statements cannot run inside a transaction.

## Schema statements

### CREATE KEYSPACE

```sql
CREATE KEYSPACE shop MODE SERIALIZABLE RETENTION FOREVER;
```

A keyspace is a SQL schema; its tables inherit its mode and retention
([D-77](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
`MODE SERIALIZABLE` and `RETENTION FOREVER` are the only values in 1.0, and
the defaults, so `CREATE KEYSPACE shop;` means the same.

### CREATE TABLE

```sql
CREATE TABLE shop.customers (
  id     UUID PRIMARY KEY,
  name   TEXT NOT NULL,
  email  TEXT,
  region TEXT NOT NULL,
  active BOOLEAN NOT NULL
);
CREATE TABLE shop.orders (
  id       INT PRIMARY KEY,
  customer UUID NOT NULL,
  amount   INT NOT NULL CHECK (amount > 0),
  note     TEXT,
  CHECK (length(note) <= 200)
);
```

A column is a name and a type, followed by any of `NOT NULL`, `NULL`,
`DEFAULT expression`, `PRIMARY KEY`, `UNIQUE`, `REFERENCES table [(column)]`
and `CHECK (condition)`. A table constraint is `PRIMARY KEY (a, b, ...)`,
`UNIQUE (a, b, ...)`, `FOREIGN KEY (a, ...) REFERENCES table [(x, ...)]` or
`CHECK (condition)`, after an optional `CONSTRAINT name`, whose name is not
kept. Every table needs exactly one primary key; its columns are `NOT NULL`.
A check fails only when its condition is false; null passes.

**Defaults** are expressions without columns or subqueries; they may call
`current_principal()`. An insert works them out for each row.

**Unique constraints** allow any number of rows with a null in their columns,
as in PostgreSQL. Each is an index, named `table_column_..._key`. In a sealed
table, a unique constraint must include the sealed columns: rows in other
partitions are out of the transaction's reach
([D-117](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).

**Foreign keys** refer to the other table's primary key, or to the columns of
one of its unique constraints. A row whose referring columns are all set must
have a row to refer to. `ON DELETE` and `ON UPDATE` say what happens to the
rows that refer to a row that is deleted or whose key changes: `NO ACTION`
(the default) or `RESTRICT` refuses it, `CASCADE` deletes them or changes
them with it, and `SET NULL` sets their referring columns to null. Both
tables must be unsealed and in one keyspace, so that one transaction holds
both. Clients enforce foreign keys, as they do checks
([04](https://github.com/Kontordb/spec/blob/master/docs/04-transactions-consistency-and-sync.md)):
a writer that cheats can break them within what it may write.

After the parentheses come options, in any order:

- `SEALED BY (column, ...)`: each combination of values in these columns has
  its own partition, with its own keys
  ([D-46](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
  Rows can be written only after `CREATE PARTITION` for their values. The
  primary key is unique only within a partition.
- `SEALED BY SUBJECT (column) [AS kind]`: the column names a data subject, and
  each subject's rows have their own key
  ([D-18](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
  `kontor forget <kind> <subject>` makes them unreadable once `kontor tend`
  has run; it takes the subject as text, an integer or a UUID. Tables with the same
  kind share subjects; without `AS`, the kind is `keyspace.table`
  ([D-247](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
- `NONCRITICAL RETENTION n DAYS` (or `DAY`): the table keeps its history for
  `n` days instead of forever, with `n` from 1 to 4294967295. Only a table
  marked `NONCRITICAL` may shorten its keyspace's retention
  ([D-82](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
  Run `kontor tend` daily to remove what has expired. A table can have a
  subject and a retention together
  ([D-248](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).

- `TIME SERIES (column) EVERY length [KEEP length]`: the table is a time
  series, in chunks of `length` of its first key column, a `DATE`, a
  `TIMESTAMP`, a `TIMESTAMPTZ` (lengths are intervals without months) or an
  integer (lengths are integers). Its rows sort by time, so a range of time
  reads only the rows in it. With `KEEP`, of a time column only, each chunk is
  sealed as a subject of its own, and `kontor tend` deletes the rows of
  chunks that end more than `KEEP` before the node's time, with their index
  entries, and shreds the chunks. Such a table has no other subject or
  retention, and no foreign key may refer to it.

  `kontor tend` also packs the rows of each closed chunk (one the node's
  time is past; for an integer time, one before the latest with rows) into
  compressed column pages of up to 1024 rows: times and integers as deltas
  of deltas, floats as XOR with the one before (as Gorilla does), repeated
  texts in a dictionary, booleans and nulls as bits. A page is sealed and
  stored as one value, and reads, indexes, keys and writes see its rows as
  rows; a row that changes leaves its page, and the next `tend` packs it
  again. Tables sealed by subject or with a `NONCRITICAL RETENTION` are not
  packed.

Sealed and subject columns must be `NOT NULL` or part of the primary key,
because they decide where a row is kept.

```sql
CREATE TABLE shop.invoices (
  id       UUID PRIMARY KEY,
  customer TEXT NOT NULL,
  region   TEXT NOT NULL,
  total    INT
)
SEALED BY (region)
SEALED BY SUBJECT (customer) AS person;
CREATE TABLE shop.sessions (id UUID PRIMARY KEY, who BYTES NOT NULL)
  NONCRITICAL RETENTION 30 DAYS;
CREATE TABLE plant.readings (
  at     TIMESTAMP,
  sensor TEXT,
  temp   DOUBLE PRECISION,
  PRIMARY KEY (at, sensor)
)
TIME SERIES (at) EVERY INTERVAL '1 day' KEEP INTERVAL '90 days';
```

### CREATE INDEX

```sql
CREATE INDEX by_customer ON shop.orders (customer, id);
```

An index lets a query load fewer rows when it compares indexed columns with
values using `=`, `<`, `<=`, `>` or `>=`. Rows that exist already are indexed
when it is created. Index names are unique per keyspace.

`CREATE UNIQUE INDEX` also keeps two rows from having the same values there,
but for nulls; it fails, and is not made, if rows there have them already.

An index can also sort by values computed from each row, such as a path into
JSON. Then a query that compares the same expression with a value uses it:

```sql
CREATE INDEX by_sku ON shop.events (JSON_VALUE(body, '$.sku'));
CREATE UNIQUE INDEX by_ref ON shop.events ((CAST(body ->> 'ref' AS INT)));
SELECT id FROM shop.events WHERE JSON_VALUE(body, '$.sku') = 'A-7';
```

The expression goes in parentheses unless it is a call. It reads only the
row's columns: no subqueries and no parameters. It says the type of its
value, which has to be one an index can sort: `CAST(... AS type)`,
`JSON_VALUE` (text unless it says `RETURNING`), `JSON_EXISTS`, or `->>`
(text). JSON itself cannot be a key, since equal JSON can be written in more
than one way. A row for which the expression fails, as a `CAST` of text that
is not a number does, cannot be written; an index that fails for a row that
exists already is not made. A column that an index's expression reads cannot
be dropped or renamed. A query uses the index only for the same expression:
`JSON_VALUE(body, '$.sku')` does not match `body ->> 'sku'`.

### CREATE PARTITION

```sql
CREATE PARTITION OF shop.invoices FOR ('eu');
CREATE PARTITION OF shop.invoices FOR ('us')
  IN DOMAIN uuid '000102030405060708090a0b0c0d0e0f';
```

Creates the partition for one combination of a sealed table's values: one
literal for each column of `SEALED BY`, in its order. With `IN DOMAIN` and a
16-byte domain ID, the partition's keys belong to that child domain, and only
its members can read the rows
([D-240](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
Partitions cannot be removed.

### CREATE POLICY

```sql
CREATE TABLE shop.notes (id INT PRIMARY KEY, owner BYTES NOT NULL, body TEXT);
CREATE POLICY own ON shop.notes USING (owner = current_principal()) ADVISORY;
CREATE POLICY read_all ON shop.notes FOR SELECT USING (TRUE) ADVISORY;
INSERT INTO shop.notes (id, owner, body) VALUES (1, current_principal(), 'mine');
```

`FOR` names the action: `ALL` (the default), `SELECT`, `INSERT`, `UPDATE` or
`DELETE`. `USING` is a condition on the row, without aggregates. Once a table
has any policy, every action needs a policy that allows the row. Reads leave
out rows that no `SELECT` or `ALL` policy allows, wherever the table is used,
subqueries included. `UPDATE` and `DELETE` also leave out rows that no policy
for their action allows. An inserted or changed row that no policy allows makes
the statement fail. So a table with only a `FOR SELECT` policy cannot be
changed at all.

Every policy must end with `ADVISORY` or `DELEGATED`. A policy without one is
refused ([D-79](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)).
Reading is limited by keys: whoever has a partition's keys can decrypt its
rows. A policy is a rule that keys cannot enforce, so the schema has to say who
does. `ADVISORY` means honest clients apply it; a modified client can ignore
it. `DELEGATED` means a delegate evaluates it: a delegate applies the
policies of the member who signed the statement it runs ([delegates](cli.md#delegates)).
A member that holds the keys can read the rows on its own device, where its
client applies `DELEGATED` policies exactly like advisory ones. To keep rows
from someone, seal them into a partition that person has no keys for.

### CREATE VIEW

```sql
CREATE VIEW shop.big_orders (id, amount) AS
  SELECT id, amount FROM shop.orders WHERE amount > 100;
```

A view is a query with a name, which queries can read as a table. It reads
its tables with the policies of whoever queries it. It cannot be written to.

### CREATE PROPERTY GRAPH

```sql
CREATE PROPERTY GRAPH social.g
  VERTEX TABLES (
    social.people AS person,
    social.cities AS city LABEL city LABEL place PROPERTIES (name, pop / 1000 AS kpop)
  )
  EDGE TABLES (
    social.knows
      SOURCE KEY (a) REFERENCES person (id)
      DESTINATION KEY (b) REFERENCES person (id)
      LABEL knows PROPERTIES (since),
    social.lives AS lives_in SOURCE person DESTINATION city NO PROPERTIES
  );
```

```text
CREATE PROPERTY GRAPH [IF NOT EXISTS] graph
  {VERTEX | NODE} TABLES (element, ...)
  [{EDGE | RELATIONSHIP} TABLES (element, ...)]

element:  table [AS name] [KEY (column, ...)]
          [SOURCE [KEY (column, ...) REFERENCES] vertex [(column, ...)]
           DESTINATION [KEY (column, ...) REFERENCES] vertex [(column, ...)]]
          [labels]
labels:   [properties] | {LABEL name | DEFAULT LABEL} [properties] ...
properties: PROPERTIES (expression [AS name], ...)
          | PROPERTIES [ARE] ALL COLUMNS | NO PROPERTIES
```

A graph's name is a table's, and its tables are its elements, each with a
name in the graph (the table's, by default) and a key: its primary key, or
the columns `KEY` gives. Edge tables say which vertex table each end refers
to, by its name in the graph, and which columns: `KEY (columns) REFERENCES
vertex (columns)`, where the vertex's columns are its key if left out, or
just the vertex, when the edge table has one foreign key to it for that end.
An element has the labels it lists, or its own name as one; each label has
the properties it lists, or all of the table's columns as they are when the
graph is made. A property can be an expression of the row, without queries.
Tables with a label give it properties of the same names, and properties of
a name that are columns have one type across the graph. The tables, and the
columns that keys, ends and properties use, cannot be dropped or renamed
while the graph is there.

### ALTER TABLE

```sql
ALTER TABLE shop.orders ADD COLUMN placed DATE DEFAULT DATE '2024-01-01';
ALTER TABLE shop.orders DROP COLUMN note;
ALTER TABLE shop.orders RENAME COLUMN amount TO total;
ALTER TABLE shop.orders RENAME TO purchases;
ALTER TABLE shop.orders ALTER COLUMN placed SET DEFAULT DATE '2025-01-01';
ALTER TABLE shop.orders ALTER COLUMN placed DROP DEFAULT;
ALTER TABLE shop.orders ALTER COLUMN placed DROP NOT NULL;
```

A column that is added has its default in the rows there are, without
rewriting them; with `NOT NULL`, it needs a default that is one value for
everyone. A column that is dropped keeps its place in stored rows, as null
from then on. Nothing that is used can be dropped or renamed: a column in
the key, a sealing, an index or a foreign key, or one that a check, policy or
view names, and a table that a view names. Such statements are refused; drop
what uses it first.

### SEAL

```sql
SEAL shop.invoices BY (region, tier);
SEAL shop.invoices BY ();
SEAL shop.invoices BY SUBJECT (customer) AS person;
```

`SEAL` changes how a table that has rows is sealed: by other columns, by
none (`BY ()`, into its keyspace's partition), or by another data subject
(`BY SUBJECT ()` for none). Resealing is a migration
([D-81](https://github.com/Kontordb/spec/blob/master/docs/decisions.md)):

1. `SEAL` starts it. Queries go on reading the rows where they are, but
   nothing can change them, or the table's columns and indexes, until it
   is done. `CREATE PARTITION` now makes partitions for the new sealing.
2. `kontor reseal`, or the next `kontor tend`, writes each row again in its
   new partition, under that partition's keys and its new subject's. It
   stops, and changes nothing, if a row has no partition to go to, or if
   rows of two partitions would have one key in one. Run it again once
   the partitions are there.
3. Then the table is sealed the new way, and each old partition is
   retired: its keys are destroyed, it takes no more writes, and the
   control log records it.

`SEAL` with the sealing a table has calls off a reseal that has not
finished. Rows resealed by subject in the same partition are written over;
the versions before stay in its history, under the old subjects' keys. A
table that leaves its keyspace's partition has its rows deleted there, but
the partition is not retired: other tables use it.

### Extensions

Functions and triggers can be WebAssembly modules (D-34). An extension is
signed by its author, and it runs only once as many admins as
re-certification needs have approved it in the domain's log (D-35):
until then, its functions fail, and so does every write to a table with
one of its triggers. Changing its module, its author or what it may do
needs approving again. `kontor extension` adds one from a file and signs
it; in SQL it is

```sql
CREATE EXTENSION shop.maths FROM X'0061736d...' AUTHOR X'...' SIGNATURE X'...'
  WRITE (shop) NET ('hooks.example.com');
CREATE FUNCTION shop.score(INT, TEXT) RETURNS INT LANGUAGE WASM AS shop.maths 'score';
SELECT id FROM shop.orders WHERE shop.score(amount, region) > 10;
CREATE INDEX by_score ON shop.orders (shop.score(amount, region));
CREATE TRIGGER notify AFTER INSERT OR UPDATE ON shop.orders FOR EACH ROW
  EXECUTE EXTENSION shop.maths 'notify';
```

A function is called by its keyspace and name; the export defaults to its
name, and a trigger's to the trigger's. A function only computes: it gets
its arguments and gives a value. It can be used wherever an expression of
the row can, in indexes too, where it computes the keys.

A trigger runs after each row it is for changes, in the same transaction.
It gets the change, the column names, and the row before and after, and
gives null to let the change stand or text to refuse it with that reason.
It may run statements, as the principal whose write fired it: reading its
table's keyspace and those granted with `READ`, and writing in those
granted with `WRITE`. What it reads of other keyspaces it reads as of now,
outside the transaction, since a transaction is in one partition. It may
reach the hosts granted with `NET`, over `https` only, through what the
application gives the client (`Database::set_fetch`), which must follow no
redirects. Triggers that fire triggers go at most 8 deep, and the
triggers one statement fires ask the host at most 10,000 times. A
statement the application gives up on, by dropping its future while a
trigger waits for a host, writes nothing: the next statement undoes what
it left.

Triggers run in the client of the member who writes, and are no access
control: a member may write with a client that runs none. What only
members who may write a keyspace can do, grant with roles and keyspace
grants; triggers keep honest writers' rows in step. A withdrawn extension
stops running once the client next reads the domain's log: at the next
statement outside a transaction, so not in a transaction already open,
nor while the client is offline. A trigger's extension must be of its table's keyspace. An extension
once dropped cannot be created again as it was, so that an older version
admins approved is not brought back over a newer one; give it a new name or
change it, and have it approved again.

Each call runs in a fresh instance of the module, with no clock and no
randomness, and with limits on fuel (100 million instructions by default)
and memory (16 MiB). A call that runs out of either fails, on every
client alike: growing memory past the limit fails the call rather than
giving the module -1 to compute with. The interface a module implements is in the
documentation of the `kontor-ext` crate: numbers go in and out as `i64`
and `f64`, anything else in the IR's binary form.

### DROP

```sql
DROP TABLE shop.sessions;
DROP VIEW shop.big_orders;
DROP PROPERTY GRAPH social.g;
DROP INDEX shop.by_customer;
DROP POLICY own ON shop.orders;
DROP TRIGGER notify ON shop.orders;
DROP FUNCTION shop.score;
DROP EXTENSION shop.maths;
DROP KEYSPACE shop;
```

`DROP TABLE` removes a table from the schema; its rows can no longer be
queried. A table that another's foreign key refers to, or that a view or
property graph reads, stays, and so does a function that an index, check,
policy or view uses, and an extension that a function or trigger uses. A
keyspace must be empty to go. Only `RESTRICT` is supported, and is
the default.

`IF NOT EXISTS` after `CREATE KEYSPACE`, `CREATE TABLE`, `CREATE INDEX`,
`CREATE VIEW`, `CREATE PROPERTY GRAPH`, `CREATE FUNCTION` and `CREATE TRIGGER`, and `IF EXISTS` after `DROP`, make a statement do nothing when
what it would create is there, or what it would remove is not.

## Not supported yet

Each of these is refused by the parser or the planner:

- `LATERAL`; `SEARCH` and `CYCLE` clauses of recursive queries; named
  windows and frame `EXCLUDE`; ordered-set aggregates such as
  `percentile_cont`.
- Functions other than those listed, such as `overlay`, `format`, `to_char`,
  `age`, `generate_series` and `now()`.
- In gap filling: `start` and `finish` taken from `WHERE`; `locf`'s
  `treat_null_as_missing` and `prev`, and `interpolate`'s `prev` and
  `next`; `interpolate` of `DECIMAL` is Kontor's own (TimescaleDB has none).
- `JSON_ARRAY` of a query; `FORMAT JSON` outside the columns of
  `JSON_TABLE`; `JSON_TABLE`'s `PLAN` clauses; PostgreSQL's
  other JSON operators and functions, such as `@>`, `?` and `jsonb_set`.
- IVFFlat indexes, `hnsw.ef_search` and iterative index scans; `halfvec`,
  `sparsevec` and `bit` vectors; `avg` and `sum`
  of vectors; `subvector` and casts from vectors but to `real[]`.
- In graphs: `ALTER PROPERTY GRAPH`; unbounded quantifiers (`*`, `+`,
  `{m,}`); quantified and parenthesized path patterns other than single
  edges; path variables, `ANY`, `ALL` and `SHORTEST`; `~[...]~` edges;
  `ONE ROW PER`; `x.*` in `COLUMNS`; `GRAPH_TABLE` that uses the columns
  before it.
- `SIMILAR TO`, regular expressions; `SELECT ... FOR UPDATE`;
  `FETCH ... WITH TIES`.
- `DEFAULT` among an insert's values, `ON CONFLICT ON CONSTRAINT`,
  `UPDATE ... FROM`, `DELETE ... USING`, `TRUNCATE`.
- Foreign keys across partitions, `ON DELETE SET DEFAULT`, deferred
  constraints, and constraints added by `ALTER TABLE` (use `CREATE UNIQUE
  INDEX` instead of `ADD UNIQUE`).
- `ALTER COLUMN ... TYPE` and `SET NOT NULL`; `CASCADE` on `DROP`;
  `CREATE OR REPLACE VIEW`, writing to views, and materialized views;
  `GRANT` and `REVOKE`.
- `MODE MERGEABLE`, `ACCESS OBLIVIOUS`, a keyspace retention other than
  `FOREVER`, and `RETENTION` on a table without `NONCRITICAL`.
- Several statements in one string.
