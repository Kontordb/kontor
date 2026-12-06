//! Differential tests: generated queries over generated rows, run by Kontor
//! and by PostgreSQL or SQLite, whose answers must agree wherever both
//! engines define them (spec doc 17, W2 and P-58). Against PostgreSQL, every
//! fifth statement is an `INSERT`, `UPDATE` or `DELETE` with `RETURNING`,
//! which each engine undoes after it answers.
//!
//! The other engines run as programs, never linked in. Set
//! `KONTOR_DIFF_PG` to a `psql` connection string for a database created with
//! `LC_COLLATE 'C' LC_CTYPE 'C'`, and `KONTOR_DIFF_SQLITE=1` to use the
//! `sqlite3` program. Without them the tests only check that Kontor runs the
//! generated statements. `KONTOR_DIFF_SEED` picks the first seed and
//! `KONTOR_DIFF_QUERIES` how many queries to run (default 400).

#![expect(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]
#![expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    clippy::print_stderr,
    reason = "the other engines run as programs, configured from the environment, and the report is for people"
)]

extern crate alloc;

use alloc::collections::BTreeMap;
use core::fmt::Write as _;
use std::process::Command;

use kontor_ir::{Statement, Value};
use kontor_query::{Catalog, Place, Plan, QueryError, Row, read_row, write_row};
use kontor_types::{DomainId, PartitionId};

/// Rows in memory, as in `run.rs`.
#[derive(Clone, Default)]
struct Db {
    catalog: Catalog,
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Db {
    fn run(&mut self, sql: &str) -> Result<Vec<Row>, String> {
        let s = kontor_sql::parse(sql).map_err(|e| format!("parse: {e:?}"))?;
        self.statement(&s).map_err(|e| format!("{e:?}"))
    }

    fn statement(&mut self, s: &Statement) -> Result<Vec<Row>, QueryError> {
        if matches!(s, Statement::CreateKeyspace(_) | Statement::CreateTable(_)) {
            let place = Place {
                domain: DomainId::from_bytes([0; 16]),
                partition: PartitionId::from_bytes([0; 16]),
            };
            return self.catalog.apply(s, Some(place)).map(|()| Vec::new());
        }
        let plan = Plan::new(&self.catalog, s, &[], b"me")?;
        let mut loaded = Vec::new();
        for s in &plan.scans {
            let t = self.catalog.table(&s.table)?;
            let hi = s.hi.clone().unwrap_or_else(|| [&s.lo[..], &[0]].concat());
            // Bounds that contradict each other leave nothing.
            let hi = hi.max(s.lo.clone());
            let rows = self.rows.range(s.lo.clone()..hi);
            let rows: Result<Vec<Row>, _> = rows.map(|(k, v)| read_row(t, k, v)).collect();
            loaded.push(rows?);
        }
        let Some(table) = plan.table() else {
            return plan.rows(&loaded);
        };
        let t = self.catalog.table(table)?;
        let changes = plan.changes(&loaded)?;
        for c in &changes {
            if let Some(old) = &c.old {
                self.rows.remove(&write_row(t, old).0);
            }
        }
        for c in &changes {
            if let Some(new) = &c.new {
                let (k, v) = write_row(t, new);
                // A key that a row has already, as PostgreSQL refuses it.
                if self.rows.insert(k, v).is_some() {
                    return Err(QueryError::Conflict);
                }
            }
        }
        if !plan.returns() {
            return Ok(Vec::new());
        }
        changes.iter().map(|c| plan.returned(c, &loaded)).collect()
    }
}

/// A small, fast generator of numbers (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        items.get(self.below(items.len())).unwrap()
    }

    fn int(&mut self, lo: i64, hi: i64) -> i64 {
        let span = u64::try_from(hi - lo + 1).unwrap();
        lo + i64::try_from(self.next() % span).unwrap()
    }
}

/// Which engines a query may be compared with.
#[derive(Clone, Copy)]
struct Fit {
    sqlite: bool,
}

/// The tables. Every engine gets the same statements.
const SCHEMA: &[&str] = &[
    "CREATE TABLE s.t1 (id INT PRIMARY KEY, a INT, b INT, c TEXT, d DECIMAL(8, 2), f DOUBLE PRECISION, g BOOLEAN, dt DATE, j JSONB)",
    "CREATE TABLE s.t2 (id INT PRIMARY KEY, a INT, c TEXT, d DECIMAL(8, 2))",
    "CREATE TABLE s.t3 (k INT PRIMARY KEY, a INT, c TEXT)",
];

const TEXTS: &[&str] = &["a", "b", "ab", "B", "abc", "", "x y", "a%b", "_z", "Abc"];
const DECIMALS: &[&str] = &[
    "-3.50", "0.00", "1.25", "2.50", "10.00", "0.01", "-0.75", "99.99",
];
/// JSON documents, as `jsonb` reads them.
const DOCS: &[&str] = &[
    r#"{"a": 1, "b": "x"}"#,
    r#"{"a": [1, 2, {"c": null}], "n": 2.50}"#,
    r#"[1, "a", [true]]"#,
    r#"{"b": {"a": 3}, "x": []}"#,
    r#""x""#,
    "3",
    "null",
    "[]",
    "{}",
    r#"{"a": "1", "x": [false, 1.0]}"#,
    r#"[{"a": 2}, null, -1.5]"#,
    r#"{"a": "2024-01-02", "b": "2024-01-02 03:04:05.678+02", "x": ["03:04:05", "2024-02-30"]}"#,
    r#"["2024-01-02T10:00:00", "23:59:59.95", "2023-12-31", "12:00:00-03:30", "x"]"#,
];
const FLOATS: &[&str] = &["0.5", "-1.25", "3", "1000", "0", "0.1", "-7.5", "2.25"];

fn or_null(rng: &mut Rng, v: String) -> String {
    if rng.chance(15) { "NULL".into() } else { v }
}

/// A value, or sometimes null.
macro_rules! maybe {
    ($rng:ident, $v:expr) => {{
        let v = $v;
        or_null($rng, v)
    }};
}

fn data(rng: &mut Rng) -> Vec<String> {
    let mut out = Vec::new();
    let mut rows = Vec::new();
    for id in 1..=30 {
        let a = maybe!(rng, rng.int(-4, 4).to_string());
        let b = maybe!(rng, rng.int(-3, 6).to_string());
        let c = maybe!(rng, format!("'{}'", rng.pick(TEXTS)));
        let d = maybe!(rng, (*rng.pick(DECIMALS)).to_owned());
        let f = maybe!(rng, (*rng.pick(FLOATS)).to_owned());
        let g = maybe!(rng, (*rng.pick(&["TRUE", "FALSE"])).to_owned());
        let dt = maybe!(rng, format!("DATE '2024-01-{:02}'", rng.int(1, 28)));
        let j = maybe!(rng, format!("'{}'", rng.pick(DOCS)));
        rows.push(format!("({id}, {a}, {b}, {c}, {d}, {f}, {g}, {dt}, {j})"));
    }
    out.push(format!(
        "INSERT INTO s.t1 (id, a, b, c, d, f, g, dt, j) VALUES {}",
        rows.join(", ")
    ));
    let mut rows = Vec::new();
    for id in 1..=20 {
        let a = maybe!(rng, rng.int(-4, 4).to_string());
        let c = maybe!(rng, format!("'{}'", rng.pick(TEXTS)));
        let d = maybe!(rng, (*rng.pick(DECIMALS)).to_owned());
        rows.push(format!("({}, {a}, {c}, {d})", id * 2 - 5));
    }
    out.push(format!(
        "INSERT INTO s.t2 (id, a, c, d) VALUES {}",
        rows.join(", ")
    ));
    let mut rows = Vec::new();
    for k in 1..=12 {
        let a = maybe!(rng, rng.int(1, 12).to_string());
        let c = maybe!(rng, format!("'{}'", rng.pick(TEXTS)));
        rows.push(format!("({k}, {a}, {c})"));
    }
    out.push(format!(
        "INSERT INTO s.t3 (k, a, c) VALUES {}",
        rows.join(", ")
    ));
    out
}

/// A source of rows for a generated query: its alias and its columns by
/// type.
struct Source {
    alias: &'static str,
    ints: Vec<&'static str>,
    texts: Vec<&'static str>,
    decimals: Vec<&'static str>,
    floats: Vec<&'static str>,
    bools: Vec<&'static str>,
    dates: Vec<&'static str>,
    jsons: Vec<&'static str>,
}

fn t1(alias: &'static str) -> Source {
    Source {
        alias,
        ints: vec!["id", "a", "b"],
        texts: vec!["c"],
        decimals: vec!["d"],
        floats: vec!["f"],
        bools: vec!["g"],
        dates: vec!["dt"],
        jsons: vec!["j"],
    }
}

fn t2(alias: &'static str) -> Source {
    Source {
        alias,
        ints: vec!["id", "a"],
        texts: vec!["c"],
        decimals: vec!["d"],
        floats: Vec::new(),
        bools: Vec::new(),
        dates: Vec::new(),
        jsons: Vec::new(),
    }
}

fn t3(alias: &'static str) -> Source {
    Source {
        alias,
        ints: vec!["k", "a"],
        texts: vec!["c"],
        decimals: Vec::new(),
        floats: Vec::new(),
        bools: Vec::new(),
        dates: Vec::new(),
        jsons: Vec::new(),
    }
}

/// Generates queries for both engines.
struct Gen<'a> {
    rng: &'a mut Rng,
    scope: Vec<Source>,
    fit: Fit,
}

impl Gen<'_> {
    fn col(&mut self, of: fn(&Source) -> &Vec<&'static str>) -> Option<String> {
        let mut all = Vec::new();
        for s in &self.scope {
            for c in of(s) {
                all.push(format!("{}.{c}", s.alias));
            }
        }
        (!all.is_empty()).then(|| self.rng.pick(&all).clone())
    }

    fn int(&mut self, depth: u32) -> String {
        let leaf = depth == 0 || self.rng.chance(40);
        if leaf {
            return match self.col(|s| &s.ints) {
                Some(c) if self.rng.chance(75) => c,
                _ => self.rng.int(-3, 5).to_string(),
            };
        }
        let d = depth - 1;
        match self.rng.below(9) {
            0 | 1 => {
                let op = *self.rng.pick(&["+", "-", "*"]);
                format!("({} {op} {})", self.int(d), self.int(d))
            }
            2 => format!("({} / {})", self.int(d), self.rng.pick(&["2", "3", "-2"])),
            3 => format!("({} % {})", self.int(d), self.rng.pick(&["2", "3", "-4"])),
            4 => format!("abs({})", self.int(d)),
            5 => format!("coalesce({}, {})", self.int(d), self.int(d)),
            6 => format!(
                "CASE WHEN {} THEN {} ELSE {} END",
                self.boolean(d),
                self.int(d),
                self.int(d)
            ),
            7 => format!("length({})", self.text(d)),
            8 if !self.fit.sqlite => self.int_function(d),
            _ => format!("(- {})", self.int(d)),
        }
    }

    /// Functions of integers that SQLite lacks or has otherwise.
    fn int_function(&mut self, d: u32) -> String {
        match self.rng.below(11) {
            0 => format!("position({} IN {})", self.text(d), self.text(d)),
            9 if self.rng.chance(50) => format!(
                "time_bucket({}, {})",
                self.rng.pick(&["5", "1", "-2", "0", "100"]),
                self.int(d)
            ),
            9 => format!(
                "time_bucket({}, {}, {})",
                self.rng.pick(&["5", "3", "7"]),
                self.int(d),
                self.int(d)
            ),
            1 => format!("sign({})", self.int(d)),
            2 => format!("div({}, {})", self.int(d), self.rng.pick(&["2", "-3", "5"])),
            3 => {
                let f = *self.rng.pick(&["greatest", "least"]);
                format!("{f}({}, {}, {})", self.int(d), self.int(d), self.int(d))
            }
            4 => format!("nullif({}, {})", self.int(d), self.int(d)),
            5 => format!("ascii({})", self.text(d)),
            6 => format!("octet_length({})", self.text(d)),
            7 => format!("strpos({}, {})", self.text(d), self.text(d)),
            8 => {
                let field = *self
                    .rng
                    .pick(&["day", "month", "dow", "doy", "week", "isodow", "year"]);
                format!("CAST(extract({field} FROM {}) AS INT)", self.date(d))
            }
            _ => format!("cardinality(ARRAY[{}, {}])", self.int(d), self.int(d)),
        }
    }

    /// A date: a column, a literal, or one moved by days.
    fn date(&mut self, depth: u32) -> String {
        let leaf = match self.col(|s| &s.dates) {
            Some(c) if self.rng.chance(75) => c,
            _ => format!(
                "DATE '{}'",
                self.rng
                    .pick(&["2024-02-29", "2023-12-31", "2024-01-01", "2021-01-03"])
            ),
        };
        if depth == 0 || self.rng.chance(50) {
            leaf
        } else {
            format!("({leaf} + {})", self.int(0))
        }
    }

    fn text(&mut self, depth: u32) -> String {
        let leaf = depth == 0 || self.rng.chance(50);
        if leaf {
            return match self.col(|s| &s.texts) {
                Some(c) if self.rng.chance(75) => c,
                _ => format!("'{}'", self.rng.pick(TEXTS)),
            };
        }
        let d = depth - 1;
        // SQLite's replace of an empty pattern is not null when the
        // replacement is.
        let n = if self.fit.sqlite { 6 } else { 10 };
        match self.rng.below(n) {
            9 => match self.rng.below(3) {
                2 => {
                    let (path, passing) = self.path_call();
                    let fail = *self.rng.pick(&[
                        "",
                        " NULL ON ERROR",
                        " ERROR ON ERROR",
                        " DEFAULT 'e' ON EMPTY",
                    ]);
                    format!(
                        "JSON_VALUE(coalesce({}, '{{}}'::jsonb), '{path}'{passing}{fail})",
                        self.json(d)
                    )
                }
                0 => format!(
                    "({} ->> '{}')",
                    self.json(d),
                    self.rng.pick(&["a", "b", "x"])
                ),
                _ => format!(
                    "({} ->> {})",
                    self.json(d),
                    self.rng.pick(&["0", "1", "-1"])
                ),
            },
            5 => format!("nullif({}, {})", self.text(d), self.text(d)),
            6 => format!(
                "replace({}, {}, {})",
                self.text(d),
                self.text(0),
                self.text(0)
            ),
            7 | 8 => self.text_function(d),
            0 => format!("({} || {})", self.text(d), self.text(d)),
            1 => format!("lower({})", self.text(d)),
            2 => format!("upper({})", self.text(d)),
            3 => format!("coalesce({}, {})", self.text(d), self.text(d)),
            _ => format!(
                "CASE WHEN {} THEN {} ELSE {} END",
                self.boolean(d),
                self.text(d),
                self.text(d)
            ),
        }
    }

    /// Functions of text that SQLite lacks or has otherwise.
    fn text_function(&mut self, d: u32) -> String {
        let n = self.rng.int(-2, 4);
        match self.rng.below(17) {
            0 => format!(
                "substring({} FROM {} FOR {})",
                self.text(d),
                self.int(0),
                self.rng.int(0, 4)
            ),
            1 => format!("substring({}, {})", self.text(d), self.int(0)),
            2 => {
                let how = *self.rng.pick(&["", "LEADING ", "TRAILING ", "BOTH "]);
                format!("trim({how}{} FROM {})", self.text(0), self.text(d))
            }
            3 => format!(
                "{}({}, {n})",
                self.rng.pick(&["left", "right"]),
                self.text(d)
            ),
            4 => format!(
                "{}({}, {}, {})",
                self.rng.pick(&["lpad", "rpad"]),
                self.text(d),
                self.rng.int(0, 6),
                self.text(0)
            ),
            5 => format!("repeat({}, {})", self.text(d), self.rng.int(-1, 3)),
            6 => format!("reverse({})", self.text(d)),
            7 => format!(
                "concat({}, {}, {})",
                self.text(d),
                self.int(d),
                self.decimal(d)
            ),
            8 => format!(
                "concat_ws({}, {}, {})",
                self.text(0),
                self.text(d),
                self.int(d)
            ),
            9 => format!(
                "split_part({}, {}, {})",
                self.text(d),
                self.text(0),
                self.rng.pick(&["1", "2", "-1"])
            ),
            10 => format!("initcap({})", self.text(d)),
            11 => format!(
                "array_to_string(ARRAY[{}, {}], {}, {})",
                self.text(d),
                self.text(d),
                self.text(0),
                self.text(0)
            ),
            12 => format!(
                "CAST(date_trunc({}, CAST({} AS TIMESTAMP)) AS TEXT)",
                self.rng
                    .pick(&["'month'", "'week'", "'quarter'", "'year'", "'decade'"]),
                self.date(d)
            ),
            13 | 14 => {
                let stride = *self.rng.pick(&[
                    "INTERVAL '15 minutes'",
                    "INTERVAL '1 day'",
                    "INTERVAL '7 days'",
                    "INTERVAL '1 hour 30 minutes'",
                    "INTERVAL '2 days 3 hours'",
                    "INTERVAL '1 second'",
                    "INTERVAL '0.25 seconds'",
                    "INTERVAL '1 month'",
                    "INTERVAL '0 days'",
                    "INTERVAL '-1 hours'",
                ]);
                let zone = self.rng.chance(30);
                let ts = format!(
                    "(CAST({} AS {}) + INTERVAL '{} hours {} minutes {}.5 seconds')",
                    self.date(d),
                    if zone { "TIMESTAMPTZ" } else { "TIMESTAMP" },
                    self.rng.int(-30, 30),
                    self.rng.int(0, 59),
                    self.rng.int(0, 59)
                );
                let origin = *self.rng.pick(&[
                    "TIMESTAMP '2001-01-01'",
                    "TIMESTAMP '2024-02-29 13:00:00'",
                    "TIMESTAMP '1999-12-31 23:59:59.5'",
                    "TIMESTAMPTZ '2020-06-01 00:00:00+00'",
                    "DATE '2023-03-15'",
                ]);
                if self.rng.chance(50) {
                    format!("CAST(date_bin({stride}, {ts}, {origin}) AS TEXT)")
                } else if self.rng.chance(50) || stride.contains("month") {
                    format!("CAST(time_bucket({stride}, {ts}) AS TEXT)")
                } else {
                    format!("CAST(time_bucket({stride}, {ts}, {origin}) AS TEXT)")
                }
            }
            _ => format!(
                "{}({})",
                self.rng.pick(&["upper", "lower", "btrim"]),
                self.text(d)
            ),
        }
    }

    fn decimal(&mut self, depth: u32) -> String {
        let leaf = depth == 0 || self.rng.chance(40);
        if leaf {
            return match self.col(|s| &s.decimals) {
                Some(c) if self.rng.chance(75) => c,
                _ => (*self.rng.pick(DECIMALS)).to_owned(),
            };
        }
        let d = depth - 1;
        match self.rng.below(10) {
            0 => format!("({} + {})", self.decimal(d), self.decimal(d)),
            1 => format!("({} - {})", self.decimal(d), self.int(d)),
            // Kontor's decimals have 38 digits, so a product of two
            // quotients does not fit.
            2 => format!("({} * {})", self.decimal(d), self.decimal(0)),
            3 => format!(
                "({} / {})",
                self.decimal(d),
                self.rng.pick(&["4", "3", "0.5", "7.00"])
            ),
            4 => format!("abs({})", self.decimal(d)),
            6 if !self.fit.sqlite => {
                let f = *self.rng.pick(&["round", "trunc"]);
                format!("{f}({}, {})", self.decimal(d), self.rng.int(-2, 3))
            }
            7 if !self.fit.sqlite => {
                let f = *self.rng.pick(&["ceil", "floor", "round", "trunc", "sign"]);
                format!("{f}({})", self.decimal(d))
            }
            8 if !self.fit.sqlite => format!("extract(epoch FROM {})", self.date(d)),
            // PostgreSQL types the result from the arguments' types, Kontor
            // from their values, which differ when the decimal is null.
            9 if !self.fit.sqlite => format!(
                "greatest({}, CAST({} AS DECIMAL))",
                self.decimal(d),
                self.int(d)
            ),
            _ => format!("coalesce({}, {})", self.decimal(d), self.decimal(d)),
        }
    }

    fn float(&mut self, depth: u32) -> String {
        let leaf = depth == 0 || self.rng.chance(50);
        if leaf {
            return match self.col(|s| &s.floats) {
                Some(c) if self.rng.chance(75) => c,
                _ => format!("CAST({} AS DOUBLE PRECISION)", self.rng.pick(FLOATS)),
            };
        }
        let d = depth - 1;
        match self.rng.below(6) {
            0 => format!("({} + {})", self.float(d), self.float(d)),
            1 => format!("({} * {})", self.float(d), self.float(d)),
            2 => format!("({} - {})", self.float(d), self.int(d)),
            3 if !self.fit.sqlite => {
                let f = *self.rng.pick(&[
                    "exp", "sqrt", "ln", "sin", "cos", "atan", "cbrt", "round", "ceil", "floor",
                    "degrees",
                ]);
                // Keep to the functions' domains.
                let x = match f {
                    "sqrt" | "ln" => format!("(abs({}) + 0.5)", self.float(d)),
                    "exp" => format!("({} / 1000)", self.float(d)),
                    _ => self.float(d),
                };
                format!("{f}({x})")
            }
            4 if !self.fit.sqlite => format!(
                "power(abs({}) + 1, {})",
                self.float(d),
                self.rng.pick(&["0.5", "2", "-1", "3"])
            ),
            _ => format!("abs({})", self.float(d)),
        }
    }

    fn boolean(&mut self, depth: u32) -> String {
        if depth == 0 {
            return match self.col(|s| &s.bools) {
                Some(c) if self.rng.chance(30) => c,
                _ => format!("({} < {})", self.int(0), self.int(0)),
            };
        }
        let d = depth - 1;
        let cmp = *self.rng.pick(&["=", "<>", "<", "<=", ">", ">="]);
        match self.rng.below(if self.fit.sqlite { 14 } else { 16 }) {
            14 if self.rng.chance(50) => {
                let (path, passing) = self.path_call();
                let fail =
                    *self
                        .rng
                        .pick(&["", " TRUE ON ERROR", " UNKNOWN ON ERROR", " ERROR ON ERROR"]);
                format!(
                    "JSON_EXISTS(coalesce({}, '{{}}'::jsonb), '{path}'{passing}{fail})",
                    self.json(d)
                )
            }
            14 => format!("({} {cmp} {})", self.json(d), self.json(d)),
            15 => {
                let kind = *self
                    .rng
                    .pick(&["", " OBJECT", " ARRAY", " SCALAR", " VALUE"]);
                let not = if self.rng.chance(30) { " NOT" } else { "" };
                let x = match self.rng.below(3) {
                    0 => self.text(d),
                    1 => format!("'{}'", self.rng.pick(DOCS)),
                    _ => format!("CAST({} AS TEXT)", self.json(d)),
                };
                format!("({x} IS{not} JSON{kind})")
            }
            0 | 1 => format!("({} {cmp} {})", self.int(d), self.int(d)),
            2 => format!("({} {cmp} {})", self.text(d), self.text(d)),
            3 => format!("({} {cmp} {})", self.decimal(d), self.int(d)),
            4 => {
                let op = *self.rng.pick(&["AND", "OR"]);
                format!("({} {op} {})", self.boolean(d), self.boolean(d))
            }
            5 => format!("(NOT {})", self.boolean(d)),
            6 => {
                let not = if self.rng.chance(50) { " NOT" } else { "" };
                format!("({} IS{not} NULL)", self.any(d))
            }
            7 => {
                let not = if self.rng.chance(50) { " NOT" } else { "" };
                format!("({} IS{not} DISTINCT FROM {})", self.int(d), self.int(d))
            }
            8 => format!(
                "({} BETWEEN {} AND {})",
                self.int(d),
                self.int(0),
                self.int(0)
            ),
            9 => {
                let items: Vec<String> = (0..self.rng.int(1, 3)).map(|_| self.int(0)).collect();
                let not = if self.rng.chance(30) { " NOT" } else { "" };
                format!("({}{not} IN ({}))", self.int(d), items.join(", "))
            }
            10 => {
                // SQLite has no escape character unless one is named.
                let pats: &[&str] = if self.fit.sqlite {
                    &["a%", "%b", "_", "%", "a_c", "A%"]
                } else {
                    &["a%", "%b", "_", "%", "a_c", "%\\%%", "A%"]
                };
                let pat = *self.rng.pick(pats);
                let op = if self.fit.sqlite {
                    "LIKE"
                } else {
                    *self.rng.pick(&["LIKE", "ILIKE", "NOT LIKE"])
                };
                format!("({} {op} '{pat}')", self.text(d))
            }
            11 => format!("EXISTS (SELECT 1 FROM s.t3 z WHERE z.a = {})", self.int(0)),
            12 => format!(
                "({} IN (SELECT z.a FROM s.t3 z WHERE z.k > {}))",
                self.int(d),
                self.rng.int(0, 10)
            ),
            _ => match self.col(|s| &s.bools) {
                Some(c) => {
                    // SQLite has no IS UNKNOWN.
                    let n = if self.fit.sqlite { 2 } else { 3 };
                    let is = *self
                        .rng
                        .pick(["IS TRUE", "IS NOT FALSE", "IS UNKNOWN"].get(..n).unwrap());
                    format!("({c} {is})")
                }
                None => format!("({} = {})", self.int(d), self.int(d)),
            },
        }
    }

    /// A value of any type, which the result shows as text.
    fn any(&mut self, depth: u32) -> String {
        let choices = if self.fit.sqlite { 2 } else { 5 };
        match self.rng.below(choices) {
            0 => self.int(depth),
            1 => self.text(depth),
            2 => self.decimal(depth),
            3 => self.float(depth),
            _ => self.json(depth),
        }
    }

    // PostgreSQL 17.11 gives a null input the result `ON EMPTY` or `ON
    // ERROR` gave the row before, so the functions below never see null.

    /// A path for `JSON_QUERY` and the like, and maybe a `PASSING` clause
    /// for its variable.
    fn path_call(&mut self) -> (String, String) {
        let mode = *self.rng.pick(&["", "", "strict ", "lax "]);
        let passing = self.rng.chance(30);
        let path = if self.rng.chance(15) {
            self.path_pred(1, false, passing)
        } else {
            self.path(2, false, passing)
        };
        let clause = if passing {
            format!(" PASSING {} AS v", self.int(0))
        } else {
            String::new()
        };
        (format!("{mode}{path}"), clause)
    }

    /// A path expression; `@` only in a filter, `$v` only if it is passed.
    fn path(&mut self, depth: u32, filter: bool, var: bool) -> String {
        let mut p = if filter && self.rng.chance(60) {
            "@".to_owned()
        } else {
            "$".to_owned()
        };
        for _ in 0..self.rng.int(0, 3) {
            let step = match self.rng.below(22) {
                0..=3 => format!(".{}", self.rng.pick(&["a", "b", "n", "x", "c"])),
                4 => ".*".to_owned(),
                5 | 6 => "[*]".to_owned(),
                7 => format!(
                    "[{}]",
                    self.rng.pick(&[
                        "0",
                        "1",
                        "last",
                        "-1",
                        "0 to 1",
                        "1 to last",
                        "last - 1",
                        "0, 2",
                        "5",
                        "1.5"
                    ])
                ),
                8 | 9 if depth > 0 => format!(" ? ({})", self.path_pred(depth - 1, true, var)),
                10 => ".type()".to_owned(),
                11 => ".size()".to_owned(),
                12 => format!(
                    ".{}()",
                    self.rng.pick(&[
                        "double", "abs", "floor", "ceiling", "string", "number", "bigint",
                        "integer", "boolean"
                    ])
                ),
                13 => ".decimal(4, 1)".to_owned(),
                14 => format!(".keyvalue().{}", self.rng.pick(&["key", "value"])),
                15 | 16 => (*self.rng.pick(&[
                    ".datetime()",
                    ".date()",
                    ".time()",
                    ".time(1)",
                    ".time_tz()",
                    ".timestamp()",
                    ".timestamp(0)",
                    ".timestamp_tz()",
                    ".datetime().type()",
                    ".datetime().string()",
                ]))
                .to_owned(),
                _ => continue,
            };
            p.push_str(&step);
        }
        if depth > 0 && self.rng.chance(15) {
            let op = *self.rng.pick(&["+", "-", "*", "/", "%"]);
            let other = self.path_operand(var);
            p = format!("{p} {op} {other}");
        } else if depth > 0 && self.rng.chance(5) {
            p = format!("-{p}");
        }
        p
    }

    fn path_operand(&mut self, var: bool) -> String {
        match self.rng.below(if var { 6 } else { 5 }) {
            0 => "1".to_owned(),
            1 => "2.5".to_owned(),
            2 => "0".to_owned(),
            3 => "\"a\"".to_owned(),
            4 => "$.a".to_owned(),
            _ => "$v".to_owned(),
        }
    }

    /// A predicate, for a filter or a whole path.
    fn path_pred(&mut self, depth: u32, filter: bool, var: bool) -> String {
        match self.rng.below(if depth > 0 { 8 } else { 4 }) {
            0..=2 => {
                let cmp = *self.rng.pick(&["==", "!=", "<", "<=", ">", ">=", "<>"]);
                let lit = *self.rng.pick(&[
                    "1",
                    "2.5",
                    "0",
                    "\"a\"",
                    "\"x\"",
                    "true",
                    "null",
                    "$.a",
                    "@",
                    "\"2024-01-02\".datetime()",
                    "\"12:00:00+01\".datetime()",
                    "\"2024-01-02 03:00:00\".datetime()",
                ]);
                let lit = if lit == "@" && !filter { "1" } else { lit };
                let lit = if var && self.rng.chance(20) {
                    "$v"
                } else {
                    lit
                };
                format!("{} {cmp} {lit}", self.path(0, filter, var))
            }
            3 => format!("exists ({})", self.path(depth, filter, var)),
            4 => format!(
                "{} starts with \"{}\"",
                self.path(0, filter, var),
                self.rng.pick(&["a", "x", ""])
            ),
            5 => {
                let op = *self.rng.pick(&["&&", "||"]);
                format!(
                    "({}) {op} ({})",
                    self.path_pred(depth - 1, filter, var),
                    self.path_pred(depth - 1, filter, var)
                )
            }
            6 => format!("!({})", self.path_pred(depth - 1, filter, var)),
            _ => format!("({}) is unknown", self.path_pred(depth - 1, filter, var)),
        }
    }

    /// A value that is not a float.
    fn exact(&mut self, depth: u32) -> String {
        match self.rng.below(4) {
            0 => self.int(depth),
            1 => self.text(depth),
            2 => self.decimal(depth),
            _ => self.json(depth),
        }
    }

    /// JSON, for PostgreSQL's `jsonb`.
    fn json(&mut self, depth: u32) -> String {
        let leaf = depth == 0 || self.rng.chance(40);
        if leaf {
            return match self.col(|s| &s.jsons) {
                Some(c) if self.rng.chance(70) => c,
                _ => format!("'{}'::jsonb", self.rng.pick(DOCS)),
            };
        }
        let d = depth - 1;
        let nulls = *self.rng.pick(&["", " NULL ON NULL", " ABSENT ON NULL"]);
        match self.rng.below(7) {
            6 => {
                let (path, passing) = self.path_call();
                let wrapper = *self.rng.pick(&[
                    " WITH WRAPPER",
                    " WITH CONDITIONAL WRAPPER",
                    " WITHOUT WRAPPER",
                    "",
                ]);
                let fail = *self.rng.pick(&[
                    "",
                    " NULL ON ERROR",
                    " ERROR ON ERROR",
                    " EMPTY ARRAY ON EMPTY",
                ]);
                format!(
                    "JSON_QUERY(coalesce({}, '{{}}'::jsonb), '{path}'{passing} RETURNING jsonb{wrapper}{fail})",
                    self.json(d)
                )
            }
            0 => format!(
                "({} -> '{}')",
                self.json(d),
                self.rng.pick(&["a", "b", "n", "x"])
            ),
            1 => format!("({} -> {})", self.json(d), self.rng.pick(&["0", "1", "-1"])),
            2 => {
                let v = match self.rng.below(3) {
                    0 => self.int(d),
                    1 => self.text(d),
                    _ => self.decimal(d),
                };
                format!(
                    "JSON_OBJECT('a': {v}, 'b' VALUE {}{nulls} RETURNING jsonb)",
                    self.json(d)
                )
            }
            3 => format!(
                "JSON_ARRAY({}, {}, {}{nulls} RETURNING jsonb)",
                self.int(d),
                self.json(d),
                self.text(d)
            ),
            4 => {
                let v = match self.rng.below(3) {
                    0 => self.int(d),
                    1 => self.text(d),
                    _ => self.decimal(d),
                };
                format!("CAST(JSON_SCALAR({v}) AS JSONB)")
            }
            _ => format!("coalesce({}, {})", self.json(d), self.json(d)),
        }
    }

    /// A `FROM` clause and its scope.
    fn from(&mut self) -> String {
        self.scope.clear();
        if self.rng.chance(45) {
            self.scope.push(t1("x"));
            return "s.t1 x".into();
        }
        if self.rng.chance(25) {
            self.scope.push(t2("y"));
            return "s.t2 y".into();
        }
        let kind = *self
            .rng
            .pick(&["JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN", "CROSS JOIN"]);
        self.scope.push(t1("x"));
        self.scope.push(t2("y"));
        if kind == "CROSS JOIN" {
            return "s.t1 x CROSS JOIN s.t2 y".into();
        }
        let on = match self.rng.below(4) {
            0 => "x.a = y.a".to_owned(),
            1 => "x.id = y.id".to_owned(),
            2 => format!("x.a = y.a AND {}", self.boolean(1)),
            _ => "x.c = y.c AND x.a < y.id".to_owned(),
        };
        format!("s.t1 x {kind} s.t2 y ON {on}")
    }

    /// A query with `n` results, and how they are listed in it.
    fn query(&mut self) -> (String, usize) {
        let sqlite = self.fit.sqlite;
        match self.rng.below(if sqlite { 9 } else { 12 }) {
            11 => self.json_table(),
            0..=2 => self.select(),
            3 => self.grouped(),
            4 => self.windowed(),
            5 => self.set_op(),
            6 => self.with(),
            7 => self.recursive(),
            8 => self.limited(),
            9 => self.using(),
            _ => self.grouped(),
        }
    }

    /// An `INSERT`, `UPDATE` or `DELETE` that returns what it wrote, as
    /// text, as [`wrapped`] has it.
    fn change(&mut self) -> String {
        self.scope.clear();
        let s = match self.rng.below(4) {
            0 => {
                self.scope.push(t1("t1"));
                let mut set = vec![format!("a = {}", self.int(2))];
                if self.rng.chance(50) {
                    set.push(format!("c = {}", self.text(2)));
                }
                if self.rng.chance(30) {
                    set.push(format!("d = {}", self.decimal(1)));
                }
                if self.rng.chance(15) {
                    set.push(format!("id = {}", self.int(1)));
                }
                format!(
                    "UPDATE s.t1 SET {} WHERE {}",
                    set.join(", "),
                    self.boolean(2)
                )
            }
            1 => {
                self.scope.push(t1("t1"));
                format!("DELETE FROM s.t1 WHERE {}", self.boolean(2))
            }
            2 => {
                self.scope.push(t1("x"));
                let row = [
                    format!("x.id + {}", self.rng.pick(&["100", "0", "3"])),
                    self.int(2),
                    self.text(1),
                    self.decimal(1),
                ];
                let q = format!(
                    "INSERT INTO s.t2 (id, a, c, d) SELECT {} FROM s.t1 x WHERE {}",
                    row.join(", "),
                    self.boolean(2)
                );
                self.scope.clear();
                self.scope.push(t2("t2"));
                q
            }
            _ => {
                let k = self.rng.int(10, 15);
                let (a, c) = (self.int(1), self.text(1));
                self.scope.push(t3("t3"));
                format!("INSERT INTO s.t3 VALUES ({k}, {a}, {c})")
            }
        };
        let n = usize::try_from(self.rng.int(1, 3)).unwrap();
        let items: Vec<String> = self
            .items(n)
            .iter()
            .map(|e| format!("CAST({e} AS TEXT)"))
            .collect();
        format!("{s} RETURNING 'r', {}", items.join(", "))
    }

    fn items(&mut self, n: usize) -> Vec<String> {
        (0..n).map(|_| self.any(2)).collect()
    }

    fn select(&mut self) -> (String, usize) {
        let from = self.from();
        let n = self.rng.int(1, 3);
        let items = self.items(usize::try_from(n).unwrap());
        let distinct = if self.rng.chance(15) { "DISTINCT " } else { "" };
        let mut q = format!("SELECT {distinct}{} FROM {from}", items.join(", "));
        if self.rng.chance(60) {
            write!(q, " WHERE {}", self.boolean(2)).unwrap();
        }
        (q, items.len())
    }

    fn aggregate(&mut self) -> String {
        let sqlite = self.fit.sqlite;
        let filter = if !sqlite && self.rng.chance(20) {
            format!(" FILTER (WHERE {})", self.boolean(1))
        } else {
            String::new()
        };
        let a = match self.rng.below(if sqlite { 8 } else { 15 }) {
            // Not floats, whose last digits may differ inside JSON text.
            13 => format!(
                "JSON_ARRAYAGG({} ORDER BY x.id NULL ON NULL RETURNING jsonb)",
                self.exact(1)
            ),
            14 => format!(
                "JSON_OBJECTAGG(CAST(x.id AS TEXT) : {} RETURNING jsonb)",
                self.exact(1)
            ),
            0 => "count(*)".to_owned(),
            1 => format!("count({})", self.any(1)),
            2 => format!("count(DISTINCT {})", self.int(1)),
            3 => format!("sum({})", self.int(1)),
            4 => format!("min({})", self.any(1)),
            5 => format!("max({})", self.any(1)),
            6 => format!("string_agg({}, ',' ORDER BY x.id)", self.text(1)),
            7 => format!("sum(DISTINCT {})", self.int(1)),
            8 => format!("avg({})", self.int(1)),
            9 => format!("sum({})", self.decimal(1)),
            10 => format!("avg({})", self.decimal(1)),
            11 => format!("bool_and({})", self.boolean(1)),
            _ => format!("array_agg({} ORDER BY x.id)", self.int(1)),
        };
        format!("{a}{filter}")
    }

    fn grouped(&mut self) -> (String, usize) {
        self.scope.clear();
        self.scope.push(t1("x"));
        let key = match self.rng.below(3) {
            0 => "x.a".to_owned(),
            1 => "x.c".to_owned(),
            _ => "(x.b % 3)".to_owned(),
        };
        let n = self.rng.int(1, 3);
        let aggs: Vec<String> = (0..n).map(|_| self.aggregate()).collect();
        let mut q = format!("SELECT {key}, {} FROM s.t1 x", aggs.join(", "));
        if self.rng.chance(40) {
            write!(q, " WHERE {}", self.boolean(1)).unwrap();
        }
        write!(q, " GROUP BY {key}").unwrap();
        if self.rng.chance(30) {
            write!(q, " HAVING count(*) > {}", self.rng.int(0, 3)).unwrap();
        }
        (q, aggs.len() + 1)
    }

    fn windowed(&mut self) -> (String, usize) {
        self.scope.clear();
        self.scope.push(t1("x"));
        let partition = *self
            .rng
            .pick(&["", "PARTITION BY x.a ", "PARTITION BY x.c "]);
        // Functions that see single rows need a total order.
        // Null sorts differently by default in each engine, so say where.
        let nulls = *self.rng.pick(&[" NULLS FIRST", " NULLS LAST"]);
        let (f, total) = match self.rng.below(16) {
            0 => ("row_number()".to_owned(), true),
            1 => ("rank()".to_owned(), false),
            2 => ("dense_rank()".to_owned(), false),
            3 => ("percent_rank()".to_owned(), false),
            4 => ("cume_dist()".to_owned(), false),
            5 => ("ntile(3)".to_owned(), true),
            6 => ("lag(x.b)".to_owned(), true),
            7 => ("lead(x.b, 2, 0)".to_owned(), true),
            8 => ("first_value(x.b)".to_owned(), true),
            9 => ("last_value(x.b)".to_owned(), true),
            10 => ("nth_value(x.b, 2)".to_owned(), true),
            11 => ("sum(x.b)".to_owned(), false),
            12 => ("count(*)".to_owned(), false),
            13 => ("min(x.a)".to_owned(), false),
            14 => ("max(x.c)".to_owned(), false),
            _ => ("count(x.a)".to_owned(), false),
        };
        let order = if total {
            format!("ORDER BY x.b{nulls}, x.id")
        } else {
            match self.rng.below(4) {
                0 => format!("ORDER BY x.b{nulls}"),
                1 => format!("ORDER BY x.b DESC{nulls}"),
                2 => String::new(),
                _ => format!("ORDER BY x.b{nulls}, x.id"),
            }
        };
        let aggregate = matches!(
            f.split('(').next(),
            Some("sum" | "count" | "min" | "max" | "first_value" | "last_value" | "nth_value")
        );
        let mut frame = "";
        if aggregate && !order.is_empty() && self.rng.chance(60) {
            frame = if order.ends_with("x.id") {
                *self.rng.pick(&[
                    " ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING",
                    " ROWS UNBOUNDED PRECEDING",
                    " ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING",
                    " ROWS BETWEEN 2 PRECEDING AND 1 PRECEDING",
                    " GROUPS BETWEEN 1 PRECEDING AND CURRENT ROW",
                ])
            } else if total {
                ""
            } else {
                *self.rng.pick(&[
                    " RANGE BETWEEN 2 PRECEDING AND 1 FOLLOWING",
                    " RANGE BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING",
                    " GROUPS BETWEEN 1 PRECEDING AND 1 FOLLOWING",
                    " RANGE BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING",
                ])
            };
        }
        let q = format!("SELECT x.id, x.b, {f} OVER ({partition}{order}{frame}) FROM s.t1 x");
        (q, 3)
    }

    fn simple_one(&mut self, table: &str) -> String {
        let (src, alias): (fn(&'static str) -> Source, &'static str) = if table == "s.t1" {
            (t1, "x")
        } else {
            (t2, "y")
        };
        self.scope.clear();
        self.scope.push(src(alias));
        let e = if self.rng.chance(50) {
            self.int(1)
        } else {
            self.text(0)
        };
        let mut q = format!("SELECT {e} FROM {table} {alias}");
        if self.rng.chance(50) {
            write!(q, " WHERE {}", self.boolean(1)).unwrap();
        }
        q
    }

    fn set_op(&mut self) -> (String, usize) {
        // The two sides need one type; text and integers do not mix.
        let ints = self.rng.chance(50);
        let side = |g: &mut Self, table: &str| {
            let (src, alias): (fn(&'static str) -> Source, &'static str) = if table == "s.t1" {
                (t1, "x")
            } else {
                (t2, "y")
            };
            g.scope.clear();
            g.scope.push(src(alias));
            let e = if ints { g.int(1) } else { g.text(1) };
            let mut q = format!("SELECT {e} FROM {table} {alias}");
            if g.rng.chance(50) {
                write!(q, " WHERE {}", g.boolean(1)).unwrap();
            }
            q
        };
        let ops: &[&str] = if self.fit.sqlite {
            &["UNION", "UNION ALL", "INTERSECT", "EXCEPT"]
        } else {
            &[
                "UNION",
                "UNION ALL",
                "INTERSECT",
                "INTERSECT ALL",
                "EXCEPT",
                "EXCEPT ALL",
            ]
        };
        let op = *self.rng.pick(ops);
        let (a, b) = (side(self, "s.t1"), side(self, "s.t2"));
        let mut q = format!("{a} {op} {b}");
        // In SQLite INTERSECT does not bind more tightly than the others.
        if !self.fit.sqlite && self.rng.chance(30) {
            let op = *self.rng.pick(ops);
            let c = side(self, "s.t1");
            write!(q, " {op} {c}").unwrap();
        }
        (q, 1)
    }

    fn with(&mut self) -> (String, usize) {
        let inner = self.simple_one("s.t1");
        let q = format!("WITH w (v) AS ({inner}) SELECT w.v, count(*) FROM w GROUP BY w.v");
        (q, 2)
    }

    fn recursive(&mut self) -> (String, usize) {
        let all = if self.rng.chance(50) {
            "UNION ALL"
        } else {
            "UNION"
        };
        let q = match self.rng.below(2) {
            0 => {
                let stop = self.rng.int(1, 12);
                let step = self.rng.int(1, 3);
                format!(
                    "WITH RECURSIVE r (n) AS (SELECT 1 {all} SELECT n + {step} FROM r WHERE n < {stop}) SELECT n FROM r"
                )
            }
            _ => {
                let from = self.rng.int(1, 12);
                format!(
                    "WITH RECURSIVE r (k, depth) AS (SELECT k, 0 FROM s.t3 WHERE k = {from} \
                     {all} SELECT z.k, r.depth + 1 FROM s.t3 z JOIN r ON z.k = (r.k * 2) % 13 WHERE r.depth < 5) \
                     SELECT k, depth FROM r"
                )
            }
        };
        let n = if q.contains("r (n)") { 1 } else { 2 };
        (q, n)
    }

    fn limited(&mut self) -> (String, usize) {
        let (q, n) = self.select();
        // A total order over the results, so the rows kept are known.
        let order: Vec<String> = (1..=n).map(|i| format!("{i} NULLS FIRST")).collect();
        let limit = self.rng.int(0, 8);
        let offset = self.rng.int(0, 5);
        let q = format!(
            "{q} ORDER BY {} LIMIT {limit} OFFSET {offset}",
            order.join(", ")
        );
        (q, n)
    }

    /// Rows of `s.t1`, each with the rows `JSON_TABLE` makes from its JSON.
    fn json_table(&mut self) -> (String, usize) {
        self.scope.clear();
        self.scope.push(t1("x"));
        let (path, passing) = self.path_call();
        let var = !passing.is_empty();
        let mut n = 1;
        let mut columns = self.table_columns(var, 0, &mut n);
        if self.rng.chance(30) {
            let mut inner_n = n;
            let inner = self.table_columns(var, 1, &mut inner_n);
            let mode = *self.rng.pick(&["", "strict ", "lax "]);
            let p = self.path(2, false, var);
            columns.push(format!(
                "NESTED PATH '{mode}{p}' COLUMNS ({})",
                inner.join(", ")
            ));
            n = inner_n;
        }
        let of = if self.rng.chance(50) {
            "x.j".to_owned()
        } else {
            format!("'{}'::jsonb", self.rng.pick(DOCS))
        };
        let error = *self
            .rng
            .pick(&["", "", " ERROR ON ERROR", " EMPTY ON ERROR"]);
        let table = format!(
            "JSON_TABLE({of}, '{path}'{passing} COLUMNS ({}){error}) jt",
            columns.join(", ")
        );
        let names: Vec<String> = (1..n).map(|i| format!("jt.c{i}")).collect();
        let q = if self.rng.chance(50) {
            format!("SELECT x.id, {} FROM s.t1 x, {table}", names.join(", "))
        } else {
            format!(
                "SELECT x.id, {} FROM s.t1 x LEFT JOIN {table} ON true",
                names.join(", ")
            )
        };
        (q, n)
    }

    /// Columns for `JSON_TABLE`, named from `c{n}` on.
    fn table_columns(&mut self, var: bool, level: u32, n: &mut usize) -> Vec<String> {
        let mut out = Vec::new();
        for _ in 0..self.rng.int(1, 3) {
            let name = format!("c{n}");
            *n += 1;
            let mode = *self.rng.pick(&["", "", "strict ", "lax "]);
            let path = format!("{mode}{}", self.path(2, false, var));
            let fail = *self
                .rng
                .pick(&["", "", " NULL ON ERROR", " ERROR ON ERROR"]);
            out.push(match self.rng.below(7) {
                0 => format!("{name} FOR ORDINALITY"),
                1 => format!("{name} int PATH '{path}'{fail}"),
                2 => format!("{name} text PATH '{path}' DEFAULT 'e' ON EMPTY{fail}"),
                3 => format!("{name} numeric PATH '{path}'{fail}"),
                4 => format!("{name} boolean EXISTS PATH '{path}'"),
                5 => {
                    let wrapper =
                        *self
                            .rng
                            .pick(&["", " WITH WRAPPER", " WITH CONDITIONAL WRAPPER"]);
                    format!("{name} jsonb PATH '{path}'{wrapper}{fail}")
                }
                _ if level == 0 => format!("{name} text"),
                _ => format!(
                    "{name} int PATH '{path}' DEFAULT {} ON EMPTY",
                    self.rng.int(-2, 2)
                ),
            });
        }
        out
    }

    fn using(&mut self) -> (String, usize) {
        let kind = *self
            .rng
            .pick(&["JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN"]);
        let on = *self.rng.pick(&["USING (a)", "USING (id)", "USING (a, c)"]);
        if self.rng.chance(30) {
            let kind = kind.replace("JOIN", "");
            let q = format!("SELECT * FROM s.t2 NATURAL {kind}JOIN s.t3");
            return (q, 5);
        }
        let q = format!("SELECT * FROM s.t1 {kind} s.t2 {on}");
        // The shared columns once, then the others of each side.
        let n = if on.contains(", c") { 10 } else { 11 };
        (q, n)
    }
}

/// The statement every engine runs: the query, with each result as text.
fn wrapped(q: &str, n: usize) -> String {
    let names: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
    let casts: Vec<String> = names
        .iter()
        .map(|c| format!("CAST(q.{c} AS TEXT)"))
        .collect();
    // A first column that is never empty, so that each row shows. SQLite
    // names a subquery's columns only in `WITH`.
    format!(
        "WITH q ({}) AS ({q}) SELECT 'r', {} FROM q",
        names.join(", "),
        casts.join(", ")
    )
}

/// What an engine answered: its rows as text, or that it failed.
#[derive(Debug, PartialEq)]
enum Answer {
    Rows(Vec<Vec<String>>),
    Failed(String),
}

const FIELD: char = '\u{1f}';
const RECORD: char = '\u{1e}';

fn parse_output(out: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = out
        .trim_end_matches('\n')
        .split(RECORD)
        .map(|r| r.trim_start_matches('\n'))
        .filter(|r| !r.is_empty())
        .map(|r| {
            // Kontor has no negative zero.
            let cell = |c: &str| {
                if c == "-0" {
                    "0".to_owned()
                } else {
                    c.to_owned()
                }
            };
            r.split(FIELD).map(cell).collect()
        })
        .collect();
    rows.sort();
    rows
}

fn postgres(conn: &str, sql: &str) -> Answer {
    let out = Command::new("psql")
        .args([conn, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1"])
        .args(["-P", "null=NULL", "-F", "\u{1f}", "-R", "\u{1e}", "-c", sql])
        .output()
        .unwrap();
    if out.status.success() {
        Answer::Rows(parse_output(&String::from_utf8_lossy(&out.stdout)))
    } else {
        Answer::Failed(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

/// The same, for statements too long for a program's arguments.
fn postgres_long(conn: &str, sql: &str) -> Answer {
    use std::io::Write as _;
    let mut child = Command::new("psql")
        .args([conn, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1"])
        .args(["-P", "null=NULL", "-F", "\u{1f}", "-R", "\u{1e}"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(sql.as_bytes()).unwrap();
    stdin.write_all(b";\n").unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    if out.status.success() {
        Answer::Rows(parse_output(&String::from_utf8_lossy(&out.stdout)))
    } else {
        Answer::Failed(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

/// What a statement that changes rows answers, in a transaction that is
/// then rolled back.
fn postgres_undone(conn: &str, sql: &str) -> Answer {
    let out = Command::new("psql")
        .args([conn, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1"])
        .args(["-P", "null=NULL", "-F", "\u{1f}", "-R", "\u{1e}"])
        .args(["-c", "BEGIN", "-c", sql, "-c", "ROLLBACK"])
        .output()
        .unwrap();
    if out.status.success() {
        let mut rows = parse_output(&String::from_utf8_lossy(&out.stdout));
        rows.sort();
        Answer::Rows(rows)
    } else {
        Answer::Failed(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

fn sqlite(file: &str, sql: &str) -> Answer {
    let out = Command::new("sqlite3")
        .args([":memory:", "-batch", "-nullvalue", "NULL"])
        .args(["-separator", "\u{1f}", "-newline", "\u{1e}"])
        .args([
            "-cmd",
            &format!("ATTACH '{file}' AS s"),
            "-cmd",
            "PRAGMA case_sensitive_like = ON",
        ])
        .arg(sql)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if out.status.success() && err.is_empty() {
        Answer::Rows(parse_output(&String::from_utf8_lossy(&out.stdout)))
    } else {
        Answer::Failed(err)
    }
}

fn kontor(db: &mut Db, sql: &str) -> Answer {
    match db.run(sql) {
        Ok(rows) => {
            let cell = |v: &Value| match v {
                Value::Text(s) => s.clone(),
                Value::Null => "NULL".into(),
                v => format!("{v:?}"),
            };
            let mut rows: Vec<Vec<String>> =
                rows.iter().map(|r| r.iter().map(cell).collect()).collect();
            rows.sort();
            Answer::Rows(rows)
        }
        Err(e) => Answer::Failed(e),
    }
}

/// Whether two answers agree. Floats may differ in their last digits, since
/// the engines add them in different orders.
fn agree(a: &Answer, b: &Answer) -> bool {
    match (a, b) {
        (Answer::Rows(a), Answer::Rows(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(x, y)| x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q)))
        }
        (Answer::Failed(_), Answer::Failed(_)) => true,
        _ => false,
    }
}

/// Whether a query keeps one of equal values.
fn merges(sql: &str) -> bool {
    ["DISTINCT", "UNION", "INTERSECT", "EXCEPT", "GROUP BY"]
        .iter()
        .any(|w| sql.contains(w))
}

/// The rows with trailing zeros after points removed, sorted again.
fn unscaled(a: &Answer) -> Answer {
    match a {
        Answer::Rows(rows) => {
            let mut rows: Vec<Vec<String>> = rows
                .iter()
                .map(|r| {
                    r.iter()
                        .map(|v| {
                            let decimal = v.contains('.')
                                && v.bytes()
                                    .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-');
                            if decimal {
                                v.trim_end_matches('0').trim_end_matches('.').to_owned()
                            } else {
                                v.clone()
                            }
                        })
                        .collect()
                })
                .collect();
            rows.sort();
            Answer::Rows(rows)
        }
        Answer::Failed(e) => Answer::Failed(e.clone()),
    }
}

fn same(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (a.parse::<f64>(), b.parse::<f64>()) {
        (Ok(x), Ok(y)) if a.contains(['.', 'e']) || b.contains(['.', 'e']) => {
            (x - y).abs() <= 1e-9 * x.abs().max(y.abs()).max(1.0)
        }
        _ => false,
    }
}

struct Run {
    other: &'static str,
    checked: usize,
    failures: Vec<String>,
    lenient: Vec<String>,
    /// Statements that failed here on an error the other engine never
    /// evaluated, and that agree without `ERROR ON ERROR`.
    skipped: Vec<String>,
}

fn compare(
    other: &'static str,
    sqlite_fit: bool,
    oracle: &dyn Fn(&str) -> Answer,
    changes: Option<&dyn Fn(&str) -> Answer>,
    setup: &dyn Fn(&[String]),
) {
    let first: u64 = std::env::var("KONTOR_DIFF_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let queries: usize = std::env::var("KONTOR_DIFF_QUERIES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(400);
    let mut rng = Rng(first);
    let mut db = Db::default();
    db.run("CREATE KEYSPACE s").unwrap();
    let mut statements: Vec<String> = SCHEMA.iter().map(|s| (*s).to_owned()).collect();
    statements.extend(data(&mut rng));
    for s in &statements {
        db.run(s).unwrap();
    }
    setup(&statements);
    let mut run = Run {
        other,
        checked: 0,
        failures: Vec::new(),
        lenient: Vec::new(),
        skipped: Vec::new(),
    };
    for i in 0..queries {
        let mut g = Gen {
            rng: &mut rng,
            scope: Vec::new(),
            fit: Fit { sqlite: sqlite_fit },
        };
        // Every fifth statement changes rows, which both engines undo.
        let (sql, mine, theirs) = match changes {
            Some(changes) if i % 5 == 4 => {
                let sql = g.change();
                let mine = kontor(&mut db.clone(), &sql);
                (sql.clone(), mine, changes(&sql))
            }
            _ => {
                let (q, n) = g.query();
                let sql = wrapped(&q, n);
                let mine = kontor(&mut db, &sql);
                let theirs = oracle(&sql);
                (sql, mine, theirs)
            }
        };
        run.checked += 1;
        match (&mine, &theirs) {
            (Answer::Rows(_), Answer::Failed(e)) => {
                run.lenient.push(format!("#{i} {sql}\n  {other}: {e}"));
            }
            _ if agree(&mine, &theirs) => {}
            // PostgreSQL leaves out what cannot change the result, such as
            // the other side of `NULL =` or anything under `LIMIT 0`, and
            // so never meets the error `ERROR ON ERROR` raises; the order
            // of evaluation is the implementation's (SQL:2023 6.1.1). The
            // same statement without those errors still has to agree.
            (Answer::Failed(_), Answer::Rows(_)) if sql.contains(" ERROR ON ERROR") => {
                let calm = sql.replace(" ERROR ON ERROR", "");
                let (a, b) = (kontor(&mut db.clone(), &calm), oracle(&calm));
                if matches!(a, Answer::Rows(_)) && agree(&a, &b) {
                    run.skipped.push(format!("#{i} {sql}"));
                } else {
                    run.failures.push(format!(
                        "#{i} {sql}\n  kontor: {mine:?}\n  {other}: {theirs:?}\n  without the errors, kontor: {a:?}\n  {other}: {b:?}"
                    ));
                }
            }
            // Of equal decimals, such as 0.00 and 0.0000, DISTINCT and its
            // kin keep any one: compare those without their scales.
            _ if merges(&sql) && agree(&unscaled(&mine), &unscaled(&theirs)) => {}
            _ => run.failures.push(format!(
                "#{i} {sql}\n  kontor: {mine:?}\n  {other}: {theirs:?}"
            )),
        }
    }
    report(&run);
}

fn report(run: &Run) {
    eprintln!(
        "{} queries against {}: {} disagree; {} that {} refused ran here; {} failed on an error {} skipped",
        run.checked,
        run.other,
        run.failures.len(),
        run.lenient.len(),
        run.other,
        run.skipped.len(),
        run.other
    );
    for s in run.skipped.iter().take(5) {
        eprintln!("skipped there: {s}");
    }
    for l in run.lenient.iter().take(20) {
        eprintln!("refused there: {l}");
    }
    for f in &run.failures {
        eprintln!("DISAGREE {f}");
    }
    assert!(
        run.failures.is_empty(),
        "{} queries disagree",
        run.failures.len()
    );
}

#[test]
fn against_postgresql() {
    let Ok(conn) = std::env::var("KONTOR_DIFF_PG") else {
        eprintln!("KONTOR_DIFF_PG is not set: skipped");
        return;
    };
    let setup = |statements: &[String]| {
        let mut script = String::from(
            "DROP SCHEMA IF EXISTS s CASCADE; CREATE SCHEMA s; SET client_min_messages = warning;\n",
        );
        script.push_str(TIME_BUCKET);
        for s in statements {
            script.push_str(s);
            script.push_str(";\n");
        }
        let out = Command::new("psql")
            .args([
                conn.as_str(),
                "-X",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                &script,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let changes = |sql: &str| postgres_undone(&conn, sql);
    compare(
        "postgresql",
        false,
        &|sql| postgres(&conn, sql),
        Some(&changes),
        &setup,
    );
}

#[test]
fn against_sqlite() {
    if std::env::var("KONTOR_DIFF_SQLITE").is_err() {
        eprintln!("KONTOR_DIFF_SQLITE is not set: skipped");
        return;
    }
    let dir = std::env::temp_dir().join(format!("kontor-diff-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("s.db");
    let file = file.to_str().unwrap().to_owned();
    let _ = std::fs::remove_file(&file);
    let setup = |statements: &[String]| {
        let mut script = String::new();
        for s in statements {
            // SQLite has no keyspaces: the attached file is `s`.
            let s = s
                .replace("CREATE TABLE s.", "CREATE TABLE ")
                .replace("INSERT INTO s.", "INSERT INTO ")
                .replace("DATE '", "'");
            script.push_str(&s);
            script.push_str(";\n");
        }
        let out = Command::new("sqlite3")
            .arg(&file)
            .arg(&script)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    compare("sqlite", true, &|sql| sqlite(&file, sql), None, &setup);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Without other engines, every generated statement still has to run or
/// fail cleanly.
#[test]
fn generated_statements_run() {
    let mut rng = Rng(7);
    let mut db = Db::default();
    db.run("CREATE KEYSPACE s").unwrap();
    for s in SCHEMA.iter().map(|s| (*s).to_owned()).chain(data(&mut rng)) {
        db.run(&s).unwrap();
    }
    let mut ran = 0;
    for i in 0..300 {
        let mut g = Gen {
            rng: &mut rng,
            scope: Vec::new(),
            fit: Fit { sqlite: false },
        };
        let sql = if i % 5 == 4 {
            g.change()
        } else {
            let (q, n) = g.query();
            wrapped(&q, n)
        };
        assert!(kontor_sql::parse(&sql).is_ok(), "{sql}");
        if matches!(kontor(&mut db, &sql), Answer::Rows(_)) {
            ran += 1;
        }
    }
    assert!(ran > 250, "only {ran} of 300 ran");
}

/// TimescaleDB's `time_bucket` for PostgreSQL, but for widths in months:
/// `date_bin` from a Monday, and integers counted from an offset. They are
/// volatile, so that PostgreSQL calls them only where it evaluates them, as
/// Kontor does, and does not fold them into constants first.
const TIME_BUCKET: &str = "
CREATE OR REPLACE FUNCTION public.time_bucket(w interval, t timestamp) RETURNS timestamp
  LANGUAGE plpgsql VOLATILE AS $$ BEGIN RETURN date_bin(w, t, TIMESTAMP '2000-01-03'); END $$;
CREATE OR REPLACE FUNCTION public.time_bucket(w interval, t timestamptz) RETURNS timestamptz
  LANGUAGE plpgsql VOLATILE AS $$ BEGIN RETURN date_bin(w, t, TIMESTAMPTZ '2000-01-03 00:00:00+00'); END $$;
CREATE OR REPLACE FUNCTION public.time_bucket(w interval, t timestamp, o timestamp) RETURNS timestamp
  LANGUAGE plpgsql VOLATILE AS $$ BEGIN RETURN date_bin(w, t, o); END $$;
CREATE OR REPLACE FUNCTION public.time_bucket(w interval, t timestamptz, o timestamptz) RETURNS timestamptz
  LANGUAGE plpgsql VOLATILE AS $$ BEGIN RETURN date_bin(w, t, o); END $$;
CREATE OR REPLACE FUNCTION public.time_bucket(w bigint, t bigint) RETURNS bigint
  LANGUAGE plpgsql VOLATILE AS $$ BEGIN
    IF w <= 0 THEN RAISE EXCEPTION 'width'; END IF;
    RETURN t - mod(mod(t, w) + w, w); END $$;
CREATE OR REPLACE FUNCTION public.time_bucket(w bigint, t bigint, o bigint) RETURNS bigint
  LANGUAGE plpgsql VOLATILE AS $$ BEGIN
    IF w <= 0 THEN RAISE EXCEPTION 'width'; END IF;
    RETURN (t - o) - mod(mod(t - o, w) + w, w) + o; END $$;
";

/// Tables of the graph tests, the same in both engines.
const GRAPH_SCHEMA: &[&str] = &[
    "CREATE TABLE gr.v1 (id INT PRIMARY KEY, x INT, t TEXT)",
    "CREATE TABLE gr.v2 (id INT PRIMARY KEY, x INT, t TEXT)",
    "CREATE TABLE gr.e1 (id INT PRIMARY KEY, s INT, d INT, w INT)",
    "CREATE TABLE gr.e2 (id INT, s INT, d INT, w INT, PRIMARY KEY (s, d))",
    "CREATE TABLE gr.e3 (id INT PRIMARY KEY, s INT, d INT, w INT)",
];

/// The graph, which only Kontor has.
const GRAPH: &str = "CREATE PROPERTY GRAPH gr.g \
    VERTEX TABLES (gr.v1 LABEL v1 LABEL a LABEL n, gr.v2 LABEL v2 LABEL b LABEL n) \
    EDGE TABLES ( \
      gr.e1 SOURCE KEY (s) REFERENCES v1 (id) DESTINATION KEY (d) REFERENCES v1 (id) LABEL e1 LABEL r, \
      gr.e2 SOURCE KEY (s) REFERENCES v1 (id) DESTINATION KEY (d) REFERENCES v2 (id) LABEL e2 LABEL r, \
      gr.e3 SOURCE KEY (s) REFERENCES v2 (id) DESTINATION KEY (d) REFERENCES v2 (id) LABEL e3)";

/// Each table's labels, and for edges the vertex tables of their ends.
const VERTEX_LABELS: &[(&str, &[&str])] = &[("v1", &["v1", "a", "n"]), ("v2", &["v2", "b", "n"])];
const EDGE_LABELS: &[(&str, &[&str], &str, &str, &str)] = &[
    ("e1", &["e1", "r"], "v1", "v1", "id"),
    ("e2", &["e2", "r"], "v1", "v2", "(s, d)"),
    ("e3", &["e3"], "v2", "v2", "id"),
];

fn graph_data(rng: &mut Rng) -> Vec<String> {
    let mut out = Vec::new();
    let small = |rng: &mut Rng| {
        let v = rng.int(0, 4).to_string();
        or_null(rng, v)
    };
    let text = |rng: &mut Rng| {
        let v = format!("'{}'", rng.pick(&["a", "b", "c"]));
        or_null(rng, v)
    };
    for (t, n) in [("v1", 6), ("v2", 5)] {
        let rows: Vec<String> = (1..=n)
            .map(|id| format!("({id}, {}, {})", small(rng), text(rng)))
            .collect();
        out.push(format!("INSERT INTO gr.{t} VALUES {}", rows.join(", ")));
    }
    for (t, n, keyed) in [("e1", 12, true), ("e2", 8, false), ("e3", 6, true)] {
        let mut rows = Vec::new();
        let mut pairs = Vec::new();
        for id in 1..=n {
            // Ends past the vertices, which match nothing.
            let (s, d) = (rng.int(1, 7), rng.int(1, 7));
            if !keyed {
                if pairs.contains(&(s, d)) {
                    continue;
                }
                pairs.push((s, d));
            }
            rows.push(format!("({id}, {s}, {d}, {})", small(rng)));
        }
        out.push(format!("INSERT INTO gr.{t} VALUES {}", rows.join(", ")));
    }
    out
}

/// A label expression, as SQL/PGQ writes it and as a test of a table's
/// labels.
#[derive(Clone)]
enum Labels {
    Any,
    Is(&'static str),
    Not(Box<Labels>),
    Or(Box<Labels>, Box<Labels>),
    And(Box<Labels>, Box<Labels>),
}

impl Labels {
    fn sql(&self) -> String {
        match self {
            Self::Any => "%".into(),
            Self::Is(l) => (*l).into(),
            Self::Not(e) => format!("!{}", e.sql()),
            Self::Or(a, b) => format!("({} | {})", a.sql(), b.sql()),
            Self::And(a, b) => format!("({} & {})", a.sql(), b.sql()),
        }
    }

    fn holds(&self, labels: &[&str]) -> bool {
        match self {
            Self::Any => true,
            Self::Is(l) => labels.contains(l),
            Self::Not(e) => !e.holds(labels),
            Self::Or(a, b) => a.holds(labels) || b.holds(labels),
            Self::And(a, b) => a.holds(labels) && b.holds(labels),
        }
    }
}

/// An element of a generated pattern.
#[derive(Clone)]
struct Elem {
    name: Option<String>,
    labels: Option<Labels>,
    /// A filter, with `@` for the element's own name.
    filter: Option<String>,
    /// For an edge: `->`, `<-` or `-`, and how many times, at least and at
    /// most.
    edge: Option<(&'static str, u32, u32)>,
}

struct GraphPattern {
    paths: Vec<(&'static str, Vec<Elem>)>,
    filter: Option<String>,
    columns: Vec<String>,
}

fn label_expr(rng: &mut Rng, names: &[&'static str], depth: u32) -> Labels {
    match rng.below(if depth > 0 { 7 } else { 4 }) {
        0 => Labels::Any,
        1..=3 => Labels::Is(rng.pick(names)),
        4 => Labels::Not(Box::new(label_expr(rng, names, depth - 1))),
        5 => Labels::Or(
            Box::new(label_expr(rng, names, depth - 1)),
            Box::new(label_expr(rng, names, depth - 1)),
        ),
        _ => Labels::And(
            Box::new(label_expr(rng, names, depth - 1)),
            Box::new(label_expr(rng, names, depth - 1)),
        ),
    }
}

fn graph_pattern(rng: &mut Rng) -> GraphPattern {
    const VERTEX_NAMES: &[&str] = &["p", "q", "u", "v"];
    let vertex_labels = &["v1", "v2", "a", "b", "n"];
    let edge_labels = &["e1", "e2", "e3", "r"];
    let mut singles: Vec<(String, bool)> = Vec::new();
    let mut fresh = 0;
    let mut paths = Vec::new();
    for _ in 0..rng.int(1, 2) {
        let mode = *rng.pick(&["", "", "", "WALK ", "TRAIL ", "ACYCLIC ", "SIMPLE PATH "]);
        let mut elems = Vec::new();
        let hops = rng.int(0, 3);
        for i in 0..=hops * 2 {
            let edge = i % 2 == 1;
            let mut e = Elem {
                name: None,
                labels: None,
                filter: None,
                edge: None,
            };
            if edge {
                let d = *rng.pick(&["->", "<-", "-"]);
                let (lo, hi) = if rng.chance(25) {
                    *rng.pick(&[(1, 2), (0, 1), (2, 2), (0, 2), (1, 3)])
                } else {
                    (1, 1)
                };
                e.edge = Some((d, lo, hi));
                if rng.chance(60) {
                    fresh += 1;
                    e.name = Some(format!("e{fresh}"));
                }
                if rng.chance(60) {
                    e.labels = Some(label_expr(rng, edge_labels, 2));
                }
            } else {
                if rng.chance(85) {
                    e.name = Some((*rng.pick(VERTEX_NAMES)).to_owned());
                }
                if rng.chance(60) {
                    e.labels = Some(label_expr(rng, vertex_labels, 2));
                }
            }
            if e.name.is_some() && rng.chance(25) {
                e.filter = Some(if edge {
                    format!("@.w {} {}", rng.pick(&["<", ">", "=", "<>"]), rng.int(0, 4))
                } else if rng.chance(50) {
                    format!("@.x {} {}", rng.pick(&["<", ">", "=", "<>"]), rng.int(0, 4))
                } else {
                    format!("@.t = '{}'", rng.pick(&["a", "b"]))
                });
            }
            let quantified = e.edge.is_some_and(|(_, lo, hi)| (lo, hi) != (1, 1));
            if let Some(n) = &e.name
                && !quantified
                && !singles.iter().any(|(m, _)| m == n)
            {
                singles.push((n.clone(), edge));
            }
            elems.push(e);
        }
        // Patterns without a name show nothing.
        if elems.first().is_some_and(|e| e.name.is_none()) {
            if let Some(first) = elems.first_mut() {
                first.name = Some("p".into());
            }
            if !singles.iter().any(|(m, _)| m == "p") {
                singles.push(("p".into(), false));
            }
        }
        paths.push((mode, elems));
    }
    let prop = |rng: &mut Rng, (n, edge): &(String, bool)| {
        let p = if *edge {
            *rng.pick(&["id", "w", "s", "d"])
        } else {
            *rng.pick(&["id", "x", "t"])
        };
        format!("{n}.{p}")
    };
    let columns: Vec<String> = (0..rng.int(1, 3))
        .map(|_| {
            let s = rng.pick(&singles).clone();
            prop(rng, &s)
        })
        .collect();
    let filter = rng.chance(30).then(|| {
        let a = rng.pick(&singles).clone();
        let b = rng.pick(&singles).clone();
        let (pa, pb) = (prop(rng, &a), prop(rng, &b));
        let op = *rng.pick(&["=", "<", "<>"]);
        // Text with numbers is refused by both, so compare like with like.
        if pa.ends_with(".t") != pb.ends_with(".t") {
            format!("{pa} IS NOT NULL")
        } else {
            format!("{pa} {op} {pb}")
        }
    });
    GraphPattern {
        paths,
        filter,
        columns,
    }
}

impl GraphPattern {
    /// As `GRAPH_TABLE`, for Kontor.
    fn kontor(&self) -> String {
        let elem = |e: &Elem| {
            let mut s = e.name.clone().unwrap_or_default();
            if let Some(l) = &e.labels {
                let _ = write!(s, " IS {}", l.sql());
            }
            if let (Some(f), Some(n)) = (&e.filter, &e.name) {
                let _ = write!(s, " WHERE {}", f.replace('@', n));
            }
            s
        };
        let mut paths = Vec::new();
        for (mode, elems) in &self.paths {
            let mut p = String::from(*mode);
            for e in elems {
                match e.edge {
                    None => {
                        let _ = write!(p, "({})", elem(e));
                    }
                    Some((d, lo, hi)) => {
                        let inner = elem(e);
                        let q = match (lo, hi) {
                            (1, 1) => String::new(),
                            (0, 1) => "?".into(),
                            (lo, hi) if lo == hi => format!("{{{lo}}}"),
                            (0, hi) => format!("{{,{hi}}}"),
                            (lo, hi) => format!("{{{lo},{hi}}}"),
                        };
                        let short = inner.is_empty();
                        let _ = match (d, short) {
                            ("->", true) => write!(p, "->{q}"),
                            ("<-", true) => write!(p, "<-{q}"),
                            ("-", true) => write!(p, "-{q}"),
                            ("->", false) => write!(p, "-[{inner}]->{q}"),
                            ("<-", false) => write!(p, "<-[{inner}]-{q}"),
                            _ => write!(p, "-[{inner}]-{q}"),
                        };
                    }
                }
            }
            paths.push(p);
        }
        let columns: Vec<String> = self
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c} AS r{}", i + 1))
            .collect();
        let filter = self
            .filter
            .as_ref()
            .map(|f| format!(" WHERE {f}"))
            .unwrap_or_default();
        format!(
            "SELECT * FROM GRAPH_TABLE (gr.g MATCH {}{filter} COLUMNS ({})) g",
            paths.join(", "),
            columns.join(", ")
        )
    }

    /// As joins over every vertex and every edge, for PostgreSQL: each
    /// edge goes either way by `OR`, so one from a vertex to itself
    /// matches once.
    fn postgres(&self) -> String {
        let vertices = VERTEX_LABELS
            .iter()
            .map(|(t, _)| format!("SELECT '{t}' AS tab, id, x, t FROM gr.{t}"))
            .collect::<Vec<_>>()
            .join(" UNION ALL ");
        let edges = EDGE_LABELS
            .iter()
            .map(|(t, _, from, to, key)| {
                format!(
                    "SELECT '{t}' AS tab, {key}::text AS k, id, s, d, w, '{from}' AS st, '{to}' AS dt FROM gr.{t}"
                )
            })
            .collect::<Vec<_>>()
            .join(" UNION ALL ");
        // How many times each quantified edge matches, in turn.
        let ranges: Vec<(u32, u32)> = self
            .paths
            .iter()
            .flat_map(|(_, es)| es.iter())
            .filter_map(|e| e.edge)
            .filter(|(_, lo, hi)| (*lo, *hi) != (1, 1))
            .map(|(_, lo, hi)| (lo, hi))
            .collect();
        let mut counts: Vec<u32> = ranges.iter().map(|r| r.0).collect();
        let mut selects = Vec::new();
        loop {
            selects.push(self.postgres_one(&counts));
            let mut done = true;
            for (c, (lo, hi)) in counts.iter_mut().zip(&ranges) {
                if *c < *hi {
                    *c += 1;
                    done = false;
                    break;
                }
                *c = *lo;
            }
            if done {
                break;
            }
        }
        let names: Vec<String> = (1..=self.columns.len()).map(|i| format!("r{i}")).collect();
        format!(
            "WITH vx AS ({vertices}), ex AS ({edges}) SELECT {} FROM ({}) g",
            names.join(", "),
            selects.join(" UNION ALL ")
        )
    }

    fn postgres_one(&self, counts: &[u32]) -> String {
        let mut from: Vec<String> = Vec::new();
        let mut cond: Vec<String> = Vec::new();
        let mut names: BTreeMap<String, String> = BTreeMap::new();
        let mut n = 0;
        let mut counts = counts.iter();
        // A new alias, or the one of a name.
        let mut alias = |name: Option<&String>,
                         edge: bool,
                         from: &mut Vec<String>,
                         names: &mut BTreeMap<String, String>| {
            if let Some(a) = name.and_then(|m| names.get(m)) {
                return (a.clone(), false);
            }
            n += 1;
            let a = format!("g{n}");
            from.push(format!("{} {a}", if edge { "ex" } else { "vx" }));
            if let Some(m) = name {
                names.insert(m.clone(), a.clone());
            }
            (a, true)
        };
        let labels = |a: &str, l: &Labels, edge: bool| {
            let tabs: Vec<String> = if edge {
                EDGE_LABELS
                    .iter()
                    .filter(|(_, ls, ..)| l.holds(ls))
                    .map(|(t, ..)| format!("'{t}'"))
                    .collect()
            } else {
                VERTEX_LABELS
                    .iter()
                    .filter(|(_, ls)| l.holds(ls))
                    .map(|(t, _)| format!("'{t}'"))
                    .collect()
            };
            if tabs.is_empty() {
                "false".to_owned()
            } else {
                format!("{a}.tab IN ({})", tabs.join(", "))
            }
        };
        let same = |a: &str, b: &str| format!("({a}.tab = {b}.tab AND {a}.id = {b}.id)");
        let same_edge = |a: &str, b: &str| format!("({a}.tab = {b}.tab AND {a}.k = {b}.k)");
        for (mode, elems) in &self.paths {
            let mut vs: Vec<String> = Vec::new();
            let mut es: Vec<String> = Vec::new();
            let first = elems.first().unwrap();
            let (mut left, _) = alias(first.name.as_ref(), false, &mut from, &mut names);
            vs.push(left.clone());
            let put = |a: &str, e: &Elem, own: bool, cond: &mut Vec<String>| {
                if let Some(l) = &e.labels {
                    cond.push(labels(a, l, e.edge.is_some()));
                }
                if let (Some(f), true) = (&e.filter, own || e.name.is_some()) {
                    cond.push(f.replace('@', a));
                }
            };
            put(&left, first, true, &mut cond);
            let mut rest = elems.iter().skip(1);
            while let (Some(e), Some(v)) = (rest.next(), rest.next()) {
                let (d, lo, hi) = e.edge.unwrap();
                let quantified = (lo, hi) != (1, 1);
                let times = if quantified {
                    *counts.next().unwrap()
                } else {
                    1
                };
                let (right, _) = alias(v.name.as_ref(), false, &mut from, &mut names);
                put(&right, v, true, &mut cond);
                if times == 0 {
                    cond.push(same(&left, &right));
                }
                let mut at = left.clone();
                for i in 0..times {
                    let name = if quantified { None } else { e.name.as_ref() };
                    let (ea, _) = alias(name, true, &mut from, &mut names);
                    put(&ea, e, true, &mut cond);
                    let to = if i + 1 == times {
                        right.clone()
                    } else {
                        let (m, _) = alias(None, false, &mut from, &mut names);
                        vs.push(m.clone());
                        m
                    };
                    let fwd = format!(
                        "({ea}.st = {at}.tab AND {ea}.s = {at}.id AND {ea}.dt = {to}.tab AND {ea}.d = {to}.id)"
                    );
                    let back = format!(
                        "({ea}.st = {to}.tab AND {ea}.s = {to}.id AND {ea}.dt = {at}.tab AND {ea}.d = {at}.id)"
                    );
                    cond.push(match d {
                        "->" => fwd,
                        "<-" => back,
                        _ => format!("({fwd} OR {back})"),
                    });
                    es.push(ea);
                    at = to;
                }
                if times > 0 {
                    vs.push(right.clone());
                }
                left = right;
            }
            let distinct = |list: &[String], f: &dyn Fn(&str, &str) -> String, ends: bool| {
                let mut out = Vec::new();
                for i in 0..list.len() {
                    for j in i + 1..list.len() {
                        if ends && i == 0 && j + 1 == list.len() {
                            continue;
                        }
                        out.push(format!(
                            "NOT {}",
                            f(list.get(i).unwrap(), list.get(j).unwrap())
                        ));
                    }
                }
                out
            };
            cond.extend(match mode.trim() {
                "TRAIL" => distinct(&es, &same_edge, false),
                "ACYCLIC" => distinct(&vs, &same, false),
                "SIMPLE PATH" => distinct(&vs, &same, true),
                _ => Vec::new(),
            });
        }
        if let Some(f) = &self.filter {
            cond.push(f.clone());
        }
        let columns: Vec<String> = self
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let (var, p) = c.split_once('.').unwrap();
                format!("{}.{p} AS r{}", names.get(var).unwrap(), i + 1)
            })
            .collect();
        let rewrite = |s: &str| {
            // Names in filters, as aliases.
            let mut s = s.to_owned();
            for (m, a) in &names {
                s = s.replace(&format!("{m}."), &format!("{a}."));
            }
            s
        };
        let cond: Vec<String> = cond.iter().map(|c| rewrite(c)).collect();
        format!(
            "SELECT {} FROM {} WHERE {}",
            columns.join(", "),
            from.join(", "),
            if cond.is_empty() {
                "true".to_owned()
            } else {
                cond.join(" AND ")
            }
        )
    }
}

#[test]
fn graphs_against_postgresql() {
    let conn = std::env::var("KONTOR_DIFF_PG").ok();
    let first: u64 = std::env::var("KONTOR_DIFF_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let queries: usize = std::env::var("KONTOR_DIFF_QUERIES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(400);
    let mut rng = Rng(first);
    let mut db = Db::default();
    db.run("CREATE KEYSPACE gr").unwrap();
    let mut statements: Vec<String> = GRAPH_SCHEMA.iter().map(|s| (*s).to_owned()).collect();
    statements.extend(graph_data(&mut rng));
    for s in &statements {
        db.run(s).unwrap();
    }
    let place = Place {
        domain: DomainId::from_bytes([0; 16]),
        partition: PartitionId::from_bytes([0; 16]),
    };
    db.catalog
        .apply(&kontor_sql::parse(GRAPH).unwrap(), Some(place))
        .unwrap();
    let Some(conn) = conn else {
        // Without PostgreSQL, the patterns still have to run.
        for _ in 0..queries {
            let sql = graph_pattern(&mut rng).kontor();
            assert!(matches!(kontor(&mut db, &sql), Answer::Rows(_)), "{sql}");
        }
        eprintln!("KONTOR_DIFF_PG is not set: graphs only ran here");
        return;
    };
    let mut script = String::from(
        "DROP SCHEMA IF EXISTS gr CASCADE; CREATE SCHEMA gr; SET client_min_messages = warning;\n",
    );
    for s in &statements {
        script.push_str(s);
        script.push_str(";\n");
    }
    let out = Command::new("psql")
        .args([
            conn.as_str(),
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            &script,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut run = Run {
        other: "postgresql",
        checked: 0,
        failures: Vec::new(),
        lenient: Vec::new(),
        skipped: Vec::new(),
    };
    let mut rows = 0;
    for i in 0..queries {
        let p = graph_pattern(&mut rng);
        let n = p.columns.len();
        let (mine, theirs) = (wrapped(&p.kontor(), n), wrapped(&p.postgres(), n));
        let (a, b) = (kontor(&mut db, &mine), postgres_long(&conn, &theirs));
        run.checked += 1;
        match &a {
            Answer::Rows(r) => rows += r.len(),
            // Every generated pattern is one that both engines run.
            // Patterns that would be too many joins are refused.
            Answer::Failed(e) if e == "Range" => {
                run.lenient.push(format!("#{i} {mine}\n  kontor: {e}"));
                continue;
            }
            Answer::Failed(e) => run
                .failures
                .push(format!("#{i} {mine}\n  failed: {e}\n  postgresql: {b:?}")),
        }
        if !agree(&a, &b) {
            run.failures.push(format!(
                "#{i} {mine}\n  as joins: {theirs}\n  kontor: {a:?}\n  postgresql: {b:?}"
            ));
        }
    }
    eprintln!("graph patterns matched {rows} rows in all");
    report(&run);
}

/// One gap-filling query, for Kontor and as PostgreSQL's `generate_series`
/// and windows over the rows it did not add.
struct GapQuery {
    width: &'static str,
    start: String,
    finish: String,
    partitioned: bool,
    agg: &'static str,
    filter: String,
}

impl GapQuery {
    fn new(rng: &mut Rng) -> Self {
        let hour = |rng: &mut Rng| {
            format!(
                "TIMESTAMP '2024-01-01 {:02}:{:02}:00'",
                rng.int(0, 11),
                rng.int(0, 59)
            )
        };
        let (a, b) = (hour(rng), hour(rng));
        let (start, finish) = if rng.chance(85) {
            (a.clone().min(b.clone()), a.max(b))
        } else {
            (a, b)
        };
        Self {
            width: *rng.pick(&[
                "INTERVAL '15 minutes'",
                "INTERVAL '1 hour'",
                "INTERVAL '50 minutes'",
                "INTERVAL '3 hours'",
            ]),
            start,
            finish,
            partitioned: rng.chance(60),
            agg: *rng.pick(&[
                "sum(m.v)",
                "max(m.v)",
                "min(m.f)",
                "count(*)",
                "sum(m.f)",
                "count(m.v)",
            ]),
            filter: match rng.below(3) {
                0 => String::new(),
                1 => format!(" WHERE m.v > {}", rng.int(-5, 20)),
                _ => " WHERE m.dev = 'a'".into(),
            },
        }
    }

    fn columns(&self) -> usize {
        if self.partitioned { 5 } else { 4 }
    }

    fn kontor(&self) -> String {
        let dev = if self.partitioned { "m.dev, " } else { "" };
        format!(
            "SELECT {dev}time_bucket_gapfill({w}, m.at, {s}, {f}) AS h, {a}, locf({a}), interpolate({a}) FROM gf.m m{filter} GROUP BY {dev}h",
            w = self.width,
            s = self.start,
            f = self.finish,
            a = self.agg,
            filter = self.filter,
        )
    }

    fn postgres(&self) -> String {
        let origin = "TIMESTAMP '2000-01-03'";
        let (w, s, f, a) = (self.width, &self.start, &self.finish, self.agg);
        let (dev, parts) = if self.partitioned {
            ("m.dev", "SELECT DISTINCT dev FROM agg")
        } else {
            ("NULL::text", "SELECT NULL::text AS dev")
        };
        let micros = |e: &str| format!("CAST(extract(epoch FROM ({e})) * 1000000 AS float8)");
        let out = if self.partitioned { "dev, " } else { "" };
        format!(
            "WITH b AS (SELECT g AS h FROM generate_series(date_bin({w}, {s}, {origin}), {f} - INTERVAL '1 microsecond', {w}) g), \
             agg AS (SELECT {dev} AS dev, date_bin({w}, m.at, {origin}) AS h, {sum} AS a FROM gf.m m{filter} GROUP BY 1, 2), \
             parts AS ({parts}), \
             grid AS (SELECT p.dev, b.h FROM parts p CROSS JOIN b UNION SELECT dev, h FROM agg), \
             j AS (SELECT g.dev, g.h, x.a, x.h IS NULL AS gap FROM grid g LEFT JOIN agg x ON x.dev IS NOT DISTINCT FROM g.dev AND x.h = g.h), \
             k AS (SELECT j.*, \
               (array_agg(a) FILTER (WHERE NOT gap) OVER up)[count(*) FILTER (WHERE NOT gap) OVER up] AS pa, \
               (array_agg(h) FILTER (WHERE NOT gap) OVER up)[count(*) FILTER (WHERE NOT gap) OVER up] AS ph, \
               (array_agg(a) FILTER (WHERE NOT gap) OVER down)[count(*) FILTER (WHERE NOT gap) OVER down] AS na, \
               (array_agg(h) FILTER (WHERE NOT gap) OVER down)[count(*) FILTER (WHERE NOT gap) OVER down] AS nh \
               FROM j WINDOW up AS (PARTITION BY dev ORDER BY h ROWS UNBOUNDED PRECEDING), \
               down AS (PARTITION BY dev ORDER BY h DESC ROWS UNBOUNDED PRECEDING)) \
             SELECT {out}h, a, CASE WHEN gap THEN pa ELSE a END, \
               CASE WHEN NOT gap THEN a WHEN ph IS NULL OR nh IS NULL THEN NULL \
               WHEN pg_typeof(a) = 'bigint'::regtype THEN CAST((CAST(pa AS numeric) * CAST({l} AS numeric) + CAST(na AS numeric) * CAST({g} AS numeric)) / CAST({sp} AS numeric) AS bigint) \
               WHEN pa = na THEN pa ELSE (pa * {l} + na * {g}) / {sp} END \
             FROM k",
            filter = self.filter,
            g = micros("h - ph"),
            l = micros("nh - h"),
            // PostgreSQL sums integers as numeric, Kontor as integers.
            sum = if a == "sum(m.v)" {
                "CAST(sum(m.v) AS bigint)"
            } else {
                a
            },
            sp = micros("nh - ph"),
        )
    }
}

#[test]
fn gap_filling_against_postgresql() {
    let Some(conn) = std::env::var("KONTOR_DIFF_PG").ok() else {
        eprintln!("KONTOR_DIFF_PG is not set: gap filling is not compared");
        return;
    };
    let first: u64 = std::env::var("KONTOR_DIFF_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let queries: usize = std::env::var("KONTOR_DIFF_QUERIES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let mut rng = Rng(first);
    let mut statements = vec![
        "CREATE TABLE gf.m (id BIGINT PRIMARY KEY, dev TEXT, at TIMESTAMP, v BIGINT, f DOUBLE PRECISION)".to_owned(),
    ];
    for id in 0..rng.int(0, 30) {
        let null = |rng: &mut Rng, s: String| if rng.chance(15) { "NULL".to_owned() } else { s };
        let dev = format!("'{}'", rng.pick(&["a", "b", "c"]));
        let dev = null(&mut rng, dev);
        let at = format!(
            "TIMESTAMP '2024-01-01 {:02}:{:02}:{:02}'",
            rng.int(0, 13),
            rng.int(0, 59),
            rng.int(0, 59)
        );
        let v = rng.int(-10, 40).to_string();
        let v = null(&mut rng, v);
        let f = format!("{}.25", rng.int(-20, 20));
        let f = null(&mut rng, f);
        statements.push(format!(
            "INSERT INTO gf.m VALUES ({id}, {dev}, {at}, {v}, {f})"
        ));
    }
    let mut db = Db::default();
    db.run("CREATE KEYSPACE gf").unwrap();
    for s in &statements {
        db.run(s).unwrap();
    }
    let mut script = String::from(
        "DROP SCHEMA IF EXISTS gf CASCADE; CREATE SCHEMA gf; SET client_min_messages = warning;\n",
    );
    for s in &statements {
        script.push_str(s);
        script.push_str(";\n");
    }
    let out = Command::new("psql")
        .args([
            conn.as_str(),
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            &script,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut run = Run {
        other: "postgresql",
        checked: 0,
        failures: Vec::new(),
        lenient: Vec::new(),
        skipped: Vec::new(),
    };
    let mut rows = 0;
    for i in 0..queries {
        let q = GapQuery::new(&mut rng);
        let n = q.columns();
        let (mine, theirs) = (wrapped(&q.kontor(), n), wrapped(&q.postgres(), n));
        let (a, b) = (kontor(&mut db, &mine), postgres_long(&conn, &theirs));
        run.checked += 1;
        if let Answer::Rows(r) = &a {
            rows += r.len();
        }
        if !agree(&a, &b) {
            run.failures.push(format!(
                "#{i} {mine}\n  kontor: {a:?}\n  postgresql: {b:?}\n  as: {theirs}"
            ));
        }
    }
    eprintln!("gap filling made {rows} rows in all");
    report(&run);
}

/// A vector literal of `n` elements: small numbers, often repeated, and
/// sometimes ones that 32-bit floats round.
fn vector_literal(rng: &mut Rng, n: usize) -> String {
    let items: Vec<String> = (0..n)
        .map(|_| match rng.below(6) {
            0 => format!("{}", rng.int(-3, 3)),
            1 => format!("{}.25", rng.int(-3, 3)),
            2 => (*rng.pick(&[
                "0.1",
                "1e-3",
                "1234.5678",
                "-0",
                "3.14159265358979",
                "1e7",
                "2.5e-5",
            ]))
            .to_owned(),
            _ => format!("{}.{}", rng.int(-9, 9), rng.int(0, 99)),
        })
        .collect();
    format!("[{}]", items.join(","))
}

#[test]
fn vectors_against_pgvector() {
    let Ok(conn) = std::env::var("KONTOR_DIFF_PG") else {
        eprintln!("KONTOR_DIFF_PG is not set: skipped");
        return;
    };
    // Only where pgvector is installed.
    if !matches!(
        postgres_long(&conn, "CREATE EXTENSION IF NOT EXISTS vector"),
        Answer::Rows(_)
    ) {
        // The CI's PostgreSQL has it, and says so.
        assert!(
            std::env::var("KONTOR_DIFF_PGVECTOR").is_err(),
            "pgvector is not installed"
        );
        eprintln!("pgvector is not installed: vectors are not compared");
        return;
    }
    let first: u64 = std::env::var("KONTOR_DIFF_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let queries: usize = std::env::var("KONTOR_DIFF_QUERIES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(400);
    let mut rng = Rng(first);
    let mut statements = vec![
        "CREATE TABLE vs.v (id INT PRIMARY KEY, a VECTOR(3), b VECTOR(3), c VECTOR)".to_owned(),
    ];
    for id in 0..rng.int(1, 25) {
        let cell = |rng: &mut Rng, n: usize| {
            if rng.chance(10) {
                "NULL".to_owned()
            } else {
                format!("'{}'", vector_literal(rng, n))
            }
        };
        let (a, b) = (cell(&mut rng, 3), cell(&mut rng, 3));
        let n = *rng.pick(&[2usize, 3, 3]);
        let c = cell(&mut rng, n);
        statements.push(format!("INSERT INTO vs.v VALUES ({id}, {a}, {b}, {c})"));
    }
    let mut db = Db::default();
    db.run("CREATE KEYSPACE vs").unwrap();
    for s in &statements {
        db.run(s).unwrap();
    }
    let mut script = String::from(
        "DROP SCHEMA IF EXISTS vs CASCADE; CREATE SCHEMA vs; SET client_min_messages = warning;\n",
    );
    for s in &statements {
        script.push_str(s);
        script.push_str(";\n");
    }
    let out = Command::new("psql")
        .args([
            conn.as_str(),
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            &script,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut run = Run {
        other: "pgvector",
        checked: 0,
        failures: Vec::new(),
        lenient: Vec::new(),
        skipped: Vec::new(),
    };
    for i in 0..queries {
        let col = |rng: &mut Rng| (*rng.pick(&["x.a", "x.b", "x.c", "x.a", "x.b"])).to_owned();
        let vec = |rng: &mut Rng| {
            if rng.chance(70) {
                col(rng)
            } else {
                let n = *rng.pick(&[3usize, 3, 2]);
                format!("'{}'::vector", vector_literal(rng, n))
            }
        };
        let e = match rng.below(14) {
            0..=4 => {
                let op = *rng.pick(&["<->", "<=>", "<#>", "<+>"]);
                format!("({} {op} {})", vec(&mut rng), vec(&mut rng))
            }
            5 => {
                let f = *rng.pick(&[
                    "l2_distance",
                    "cosine_distance",
                    "inner_product",
                    "l1_distance",
                ]);
                format!("{f}({}, {})", vec(&mut rng), vec(&mut rng))
            }
            6 => format!("vector_dims({})", vec(&mut rng)),
            7 => format!("vector_norm({})", vec(&mut rng)),
            8 => format!("l2_normalize({})", vec(&mut rng)),
            9 => {
                let op = *rng.pick(&["+", "-", "*"]);
                format!("({} {op} {})", vec(&mut rng), vec(&mut rng))
            }
            10 => {
                let op = *rng.pick(&["=", "<>", "<", ">=", "IS DISTINCT FROM"]);
                format!("({} {op} {})", vec(&mut rng), vec(&mut rng))
            }
            11 => format!(
                "CAST(ARRAY[{}, {}, {}] AS VECTOR(3))",
                rng.int(-5, 5),
                rng.int(-5, 5),
                rng.pick(&["0.5", "2", "1e3"])
            ),
            12 => format!("CAST({} AS VECTOR(3))", vec(&mut rng)),
            _ => vec(&mut rng),
        };
        let sql = if rng.chance(25) {
            let k = rng.int(1, 6);
            let op = *rng.pick(&["<->", "<=>", "<#>", "<+>"]);
            let q = vector_literal(&mut rng, 3);
            format!(
                "SELECT x.id, {e} FROM vs.v x WHERE x.a IS NOT NULL ORDER BY x.a {op} '{q}', x.id LIMIT {k}"
            )
        } else {
            format!("SELECT x.id, {e} FROM vs.v x")
        };
        let sql = wrapped(&sql, 2);
        let (a, b) = (kontor(&mut db, &sql), postgres_long(&conn, &sql));
        run.checked += 1;
        match (&a, &b) {
            (Answer::Failed(_), Answer::Failed(_)) => {}
            (Answer::Rows(_), Answer::Failed(e)) if e.contains("division by zero") => {}
            _ if !near_rows(&a, &b) => run
                .failures
                .push(format!("#{i} {sql}\n  kontor: {a:?}\n  pgvector: {b:?}")),
            _ => {}
        }
    }
    report(&run);
}

/// Whether two answers agree but for the rounding of 32-bit floats, which
/// pgvector sums in an order (and with fused operations) its build chooses.
fn near_rows(a: &Answer, b: &Answer) -> bool {
    let num = |s: &str| s.parse::<f64>().ok();
    let close = |x: f64, y: f64| (x - y).abs() <= 1e-5 * x.abs().max(y.abs()).max(1.0);
    let cell = |p: &str, q: &str| {
        if same(p, q) {
            return true;
        }
        if let (Some(x), Some(y)) = (num(p), num(q)) {
            return close(x, y);
        }
        let items = |s: &str| -> Option<Vec<f64>> {
            s.strip_prefix('[')?
                .strip_suffix(']')?
                .split(',')
                .map(num)
                .collect()
        };
        match (items(p), items(q)) {
            (Some(x), Some(y)) => {
                x.len() == y.len() && x.iter().zip(&y).all(|(x, y)| close(*x, *y))
            }
            _ => false,
        }
    };
    match (a, b) {
        (Answer::Rows(a), Answer::Rows(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(x, y)| x.len() == y.len() && x.iter().zip(y).all(|(p, q)| cell(p, q)))
        }
        (Answer::Failed(_), Answer::Failed(_)) => true,
        _ => false,
    }
}
