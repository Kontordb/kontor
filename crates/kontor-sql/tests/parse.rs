//! What SQL means, in the query representation's text form.

use kontor_ir::Statement;

const GOOD: &[(&str, &str)] = &[
    (
        "SELECT extract(YEAR FROM d), substring(s FROM 2 FOR 3), substring(s, 2), position('a' IN s), \
         trim(LEADING 'x' FROM s), trim(s), left(s, 2), right(s, 1) FROM a.b",
        "(select (scan a.b b) (project (column1 (extract \"year\" d)) (column2 (substring s 2 3)) \
         (column3 (substring s 2)) (column4 (position s \"a\")) (column5 (ltrim s \"x\")) (column6 (btrim s)) \
         (column7 (left s 2)) (column8 (right s 1))))",
    ),
    (
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5) SELECT i FROM n",
        "(select (recursive n (i) all (select (values () ()) (project (column1 1))) (select (work n n) (filter (< i 5)) (project (column1 (+ i 1)))) n) (project (i i)))",
    ),
    (
        "WITH t AS (SELECT x FROM a.b) SELECT * FROM t AS u, (WITH t AS (SELECT 2) SELECT * FROM t) AS v",
        "(select (from (select (scan a.b b) (project (x x))) u) (join inner (select (from (select (from (select (values () ()) (project (column1 2))) t)) v)) true))",
    ),
    (
        "SELECT * FROM a.b RIGHT JOIN a.c USING (x, y) FULL OUTER JOIN a.d ON true NATURAL LEFT JOIN a.e CROSS JOIN a.f",
        "(select (scan a.b b) (join-using right (select (scan a.c c)) (x y)) (join full (select (scan a.d d)) true) (join-natural left (select (scan a.e e))) (join inner (select (scan a.f f)) true))",
    ),
    (
        "SELECT x FROM a.b UNION SELECT y FROM a.c INTERSECT ALL SELECT z FROM a.d EXCEPT SELECT 1",
        "(select (scan a.b b) (project (x x)) (union (select (scan a.c c) (project (y y)) (intersect (select (scan a.d d) (project (z z))) all))) (distinct) (except (select (values () ()) (project (column1 1))) distinct))",
    ),
    (
        "SELECT x FROM a.b ORDER BY x DESC NULLS FIRST, y NULLS LAST, z ASC NULLS FIRST OFFSET 2 ROWS FETCH FIRST 3 ROWS ONLY",
        "(select (scan a.b b) (sort (x desc nulls-first) (y asc nulls-last) (z asc)) (project (x x)) (limit 3 2))",
    ),
    (
        "SELECT a IS DISTINCT FROM b, a IS NOT DISTINCT FROM b, a IS TRUE, a IS NOT FALSE, a IS UNKNOWN, a ILIKE 'x%', a NOT LIKE 'x!%' ESCAPE '!'",
        "(select (values () ()) (project (column1 (is-distinct a b)) (column2 (not (is-distinct a b))) (column3 (not (is-distinct a true))) (column4 (is-distinct a false)) (column5 (is-null a)) (column6 (ilike a \"x%\")) (column7 (not (like a \"x!%\" \"!\")))))",
    ),
    (
        "SELECT * FROM a.b AS t (p, q) WHERE p IN (WITH c AS (SELECT 1) SELECT * FROM c)",
        "(select (from (select (scan a.b t) (rename p q)) t) (filter (within p (select (from (select (values () ()) (project (column1 1))) c)))))",
    ),
    (
        "SELECT id, amount * 2 AS twice FROM billing.orders WHERE amount > 100 AND region = 'eu' -- note",
        "(select (scan billing.orders orders) (filter (and (> amount 100) (= region \"eu\"))) (project (id id) (twice (* amount 2))))",
    ),
    ("select * from a.b;", "(select (scan a.b b))"),
    (
        "SELECT o.region, count(*) n, sum(amount) FROM a.orders AS o GROUP BY o.region HAVING count(*) > 1 ORDER BY n DESC, 1 LIMIT 5 OFFSET 2",
        "(select (scan a.orders o) (group ((o.region o.region)) ($0 count) ($1 sum amount)) (filter (> $0 1)) (sort ($0 desc) (o.region asc)) (project (region o.region) (n $0) (column3 $1)) (limit 5 2))",
    ),
    (
        "SELECT x % 2, max(x) FROM a.b GROUP BY x % 2",
        "(select (scan a.b b) (group (($key0 (% x 2))) ($0 max x)) (project (column1 $key0) (column2 $0)))",
    ),
    (
        "SELECT a.id FROM k.a LEFT JOIN k.b ON a.id = b.id, k.c WHERE b.id IS NULL",
        "(select (scan k.a a) (join left (select (scan k.b b)) (= a.id b.id)) (join inner (select (scan k.c c)) true) (filter (is-null b.id)) (project (id a.id)))",
    ),
    (
        "SELECT DISTINCT t.x FROM a.b t ORDER BY t.x",
        "(select (scan a.b t) (sort (t.x asc)) (project (x t.x)) (distinct))",
    ),
    (
        "SELECT x FROM a.b UNION SELECT y FROM a.c ORDER BY x LIMIT 1",
        "(select (scan a.b b) (project (x x)) (union (select (scan a.c c) (project (y y)))) (distinct) (sort (x asc)) (limit 1 0))",
    ),
    (
        "SELECT 1 + 2 * 3 - 4, -5, -x, NOT a OR b AND c = 1",
        "(select (values () ()) (project (column1 (- (+ 1 (* 2 3)) 4)) (column2 -5) (column3 (- x)) (column4 (or (not a) (and b (= c 1))))))",
    ),
    (
        "SELECT * FROM a.b WHERE x NOT IN (1, $2) AND y BETWEEN 1 AND 2 AND EXISTS (SELECT * FROM a.c) AND z IN (SELECT q FROM a.c)",
        "(select (scan a.b b) (filter (and (not (in x 1 (param 2))) (and (>= y 1) (<= y 2)) (exists (select (scan a.c c))) (within z (select (scan a.c c) (project (q q)))))))",
    ),
    (
        "SELECT CASE x WHEN 1 THEN 'one' ELSE lower(\"Name\") END AS w, 'it''s', X'00fF', NULL FROM a.b",
        "(select (scan a.b b) (project (w (case (= x 1) \"one\" (lower Name))) (column2 \"it's\") (column3 #00ff) (column4 null)))",
    ),
    (
        "SELECT (SELECT max(x) FROM a.c), -9223372036854775808",
        "(select (values () ()) (project (column1 (scalar (select (scan a.c c) (group () ($0 max x)) (project (column1 $0))))) (column2 -9223372036854775808)))",
    ),
    (
        "INSERT INTO a.b (id, name) VALUES ($1, 'x'), (uuid '00000000-0000-0000-0000-0000000000ff', NULL)",
        "(insert a.b (id name) (select (values (column1 column2) ((param 1) \"x\") (#000000000000000000000000000000ff null))))",
    ),
    (
        "UPDATE a.b SET n = n + 1, m = NULL WHERE id = 1",
        "(update a.b ((n (+ n 1)) (m null)) (= id 1))",
    ),
    ("DELETE FROM a.b", "(delete a.b true)"),
    (
        "CREATE KEYSPACE billing MODE SERIALIZABLE RETENTION FOREVER",
        "(create-keyspace billing)",
    ),
    (
        "CREATE INDEX by_name ON a.b (name, id)",
        "(create-index by_name a.b (name id))",
    ),
    (
        "CREATE TABLE app.sessions (id UUID PRIMARY KEY) NONCRITICAL RETENTION 30 DAYS",
        "(create-table app.sessions ((id uuid)) (key id) (check) (sealed) (subject) (retention 30))",
    ),
    (
        "CREATE TABLE m.r (at TIMESTAMP, dev TEXT, v FLOAT, PRIMARY KEY (at, dev)) TIME SERIES (at) EVERY INTERVAL '1 day' KEEP INTERVAL '30 days'",
        "(create-table m.r ((at timestamp) (dev text) (v float nullable)) (key at dev) (check) (sealed) (subject) (time-series at (interval 0 1 0) (interval 0 30 0)))",
    ),
    (
        "CREATE TABLE m.n (t INT PRIMARY KEY) TIME SERIES (t) EVERY 1000",
        "(create-table m.n ((t int)) (key t) (check) (sealed) (subject) (time-series t 1000))",
    ),
    (
        "CREATE TABLE b.orders (id UUID PRIMARY KEY, customer UUID NOT NULL, region TEXT, amount INT CHECK (amount > 0)) SEALED BY (region) SEALED BY SUBJECT (customer)",
        "(create-table b.orders ((id uuid) (customer uuid) (region text nullable) (amount int nullable)) (key id) (check (> amount 0)) (sealed region) (subject customer))",
    ),
    (
        "CREATE TABLE b.staff (id INT PRIMARY KEY, who INT NOT NULL) SEALED BY SUBJECT (who) AS person",
        "(create-table b.staff ((id int) (who int)) (key id) (check) (sealed) (subject who person))",
    ),
    (
        "CREATE TABLE a.t (id BIGINT PRIMARY KEY, price NUMERIC(10, 2), ratio DOUBLE PRECISION, small INT2, code CHAR(3), name VARCHAR(20), at TIMESTAMP WITH TIME ZONE, day DATE, span INTERVAL, tags TEXT[], nums INT ARRAY)",
        "(create-table a.t ((id int) (price (decimal 10 2) nullable) (ratio float nullable) (small smallint nullable) (code (char 3) nullable) (name (varchar 20) nullable) (at timestamptz nullable) (day date nullable) (span interval nullable) (tags (array text) nullable) (nums (array int) nullable)) (key id) (check) (sealed) (subject))",
    ),
    (
        "SELECT 1.50, .5, 2.5e-3, -1.5, DATE '2024-01-02', TIMESTAMP '2024-01-02 03:04:05.5', TIMESTAMP WITH TIME ZONE '2024-01-02 03:04+02', INTERVAL '3' DAY, TIME '12:00'",
        "(select (values () ()) (project (column1 (decimal \"1.50\")) (column2 (decimal \"0.5\")) (column3 (float \"0.0025\")) (column4 (decimal \"-1.5\")) (column5 (date \"2024-01-02\")) (column6 (timestamp \"2024-01-02 03:04:05.5\")) (column7 (timestamptz \"2024-01-02 01:04:00\")) (column8 (interval 0 3 0)) (column9 (time \"12:00:00\"))))",
    ),
    (
        "SELECT CAST(x AS DECIMAL(5, 2)), x::text, ARRAY[1, 2][1], +x FROM a.b",
        "(select (scan a.b b) (project (column1 (cast x (decimal 5 2))) (column2 (cast x text)) (column3 (element (make-array 1 2) 1)) (column4 (plus x))))",
    ),
    (
        "CREATE PARTITION OF b.orders FOR ('eu')",
        "(create-partition b.orders (\"eu\"))",
    ),
    (
        "CREATE PARTITION OF b.orders FOR ('eu') IN DOMAIN uuid '000102030405060708090a0b0c0d0e0f'",
        "(create-partition b.orders (\"eu\") #000102030405060708090a0b0c0d0e0f)",
    ),
    (
        "CREATE POLICY own ON b.orders FOR SELECT USING (owner = current_principal()) ADVISORY",
        "(create-policy own b.orders select (= owner (current-principal)) advisory)",
    ),
    (
        "INSERT INTO a.b VALUES (1, 2) ON CONFLICT (x) DO UPDATE SET y = excluded.y WHERE b.y < 3 RETURNING x, y + 1 AS z",
        "(returning (insert a.b () (select (values (column1 column2) (1 2))) (on-conflict (x) (update ((y excluded.y)) (< b.y 3)))) ((x x) (z (+ y 1))))",
    ),
    (
        "INSERT INTO a.b DEFAULT VALUES ON CONFLICT DO NOTHING",
        "(insert a.b () (select (values () ())) (on-conflict () nothing))",
    ),
    (
        "DELETE FROM a.b WHERE x = 1 RETURNING *",
        "(returning (delete a.b (= x 1)) ())",
    ),
    (
        "CREATE TABLE IF NOT EXISTS a.b (x INT PRIMARY KEY, y TEXT NOT NULL DEFAULT 'n' UNIQUE, z INT REFERENCES a.c ON DELETE CASCADE, CONSTRAINT two UNIQUE (y, z), FOREIGN KEY (y) REFERENCES a.d (k) ON UPDATE SET NULL)",
        "(quietly (create-table a.b ((x int) (y text (default \"n\")) (z int nullable)) (key x) (check) (sealed) (subject) (unique y) (unique y z) (references (z) a.c () cascade no-action) (references (y) a.d (k) no-action set-null)))",
    ),
    (
        "CREATE UNIQUE INDEX IF NOT EXISTS i ON a.b (y)",
        "(quietly (create-index i a.b (y) unique))",
    ),
    (
        "CREATE VIEW a.v (p, q) AS SELECT x, y FROM a.b",
        "(create-view a.v (p q) (select (scan a.b b) (project (x x) (y y))))",
    ),
    (
        "DROP POLICY IF EXISTS own ON a.b",
        "(quietly (drop-policy own a.b))",
    ),
    ("DROP INDEX a.i", "(drop-index a.i)"),
    ("DROP KEYSPACE IF EXISTS a", "(quietly (drop-keyspace a))"),
    (
        "ALTER TABLE a.b ADD COLUMN w DATE DEFAULT DATE '2024-01-01'",
        "(alter-table a.b (add-column (w date nullable (default (date \"2024-01-01\")))))",
    ),
    (
        "ALTER TABLE a.b ALTER COLUMN w DROP DEFAULT",
        "(alter-table a.b (set-default w))",
    ),
    (
        "ALTER TABLE a.b RENAME COLUMN w TO ww",
        "(alter-table a.b (rename-column w ww))",
    ),
    (
        "ALTER TABLE a.b ALTER y DROP NOT NULL",
        "(alter-table a.b (drop-not-null y))",
    ),
    ("SEAL a.b BY (x, y)", "(seal a.b (by x y))"),
    ("SEAL a.b BY ()", "(seal a.b (by))"),
    (
        "SEAL a.b BY SUBJECT (who) AS person",
        "(seal a.b (subject who person))",
    ),
    ("SEAL a.b BY SUBJECT ()", "(seal a.b (subject))"),
    (
        "SELECT j -> 'a' ->> 0 FROM a.b",
        "(select (scan a.b b) (project (column1 (json-field-text (json-field j \"a\") 0))))",
    ),
    (
        "SELECT x IS NOT JSON OBJECT WITH UNIQUE KEYS FROM a.b",
        "(select (scan a.b b) (project (column1 (not (is-json x \"object\" true)))))",
    ),
    (
        "SELECT x IS JSON FROM a.b",
        "(select (scan a.b b) (project (column1 (is-json x \"value\" false))))",
    ),
    (
        "SELECT JSON('[1]' WITH UNIQUE), JSON_SCALAR(1), JSON_SERIALIZE(j RETURNING TEXT) FROM a.b",
        "(select (scan a.b b) (project (column1 (json-parse \"[1]\" true)) (column2 (json-scalar 1)) (column3 (json-serialize j))))",
    ),
    (
        "SELECT JSON_OBJECT('a' : 1, 'b' VALUE x ABSENT ON NULL WITH UNIQUE KEYS RETURNING JSONB) FROM a.b",
        "(select (scan a.b b) (project (column1 (json-object true true \"a\" 1 \"b\" x))))",
    ),
    (
        "SELECT JSON_OBJECT(), JSON_ARRAY(), JSON_ARRAY(1, x NULL ON NULL) FROM a.b",
        "(select (scan a.b b) (project (column1 (json-object false false)) (column2 (json-array true)) (column3 (json-array false 1 x))))",
    ),
    (
        "SELECT JSON_ARRAYAGG(x ORDER BY y DESC NULL ON NULL), JSON_OBJECTAGG(k : v WITH UNIQUE) FROM a.b",
        "(select (scan a.b b) (group () ($0 (json-array-agg (sort (y desc))) x false) ($1 json-object-agg k v false true)) (project (column1 $0) (column2 $1)))",
    ),
    (
        "SELECT CAST(x AS JSON), x::jsonb FROM a.b",
        "(select (scan a.b b) (project (column1 (cast x json)) (column2 (cast x json))))",
    ),
    (
        "SELECT JSON_EXISTS(j, 'strict $.a[*] ? (@ > $x)' PASSING 1 AS x UNKNOWN ON ERROR) FROM a.b",
        "(select (scan a.b b) (project (column1 (json-exists j \"strict $.\\\"a\\\"[*]?(@ > $\\\"x\\\")\" (passing (x 1)) bool unknown))))",
    ),
    (
        "SELECT JSON_VALUE(j, '$.a' RETURNING INT DEFAULT 0 ON EMPTY ERROR ON ERROR) FROM a.b",
        "(select (scan a.b b) (project (column1 (json-value j \"$.\\\"a\\\"\" (passing) int (default 0) error))))",
    ),
    (
        "SELECT JSON_QUERY(j, 'lax $.a' WITH CONDITIONAL ARRAY WRAPPER EMPTY OBJECT ON EMPTY) FROM a.b",
        "(select (scan a.b b) (project (column1 (json-query j \"$.\\\"a\\\"\" (passing) json conditional keep empty-object null))))",
    ),
    (
        "SELECT JSON_QUERY(j, '$.a' RETURNING TEXT OMIT QUOTES ON SCALAR STRING NULL ON ERROR), jsonb '[1]' FROM a.b",
        "(select (scan a.b b) (project (column1 (json-query j \"$.\\\"a\\\"\" (passing) text without omit null null)) (column2 (json \"[1]\"))))",
    ),
    (
        "CREATE UNIQUE INDEX i ON a.b (x, JSON_VALUE(j, '$.k' RETURNING INT), (CAST(j ->> 'n' AS TEXT)))",
        r#"(create-index i a.b (x (json-value j "$.\"k\"" (passing) int null null) (cast (json-field-text j "n") text)) unique)"#,
    ),
    (
        "SELECT * FROM a.b t LEFT JOIN JSON_TABLE(t.j, '$[*]' AS p PASSING 1 AS x COLUMNS (n FOR ORDINALITY, v INT PATH '$.v' DEFAULT 0 ON EMPTY, w JSON PATH '$.w' WITH WRAPPER, e BOOL EXISTS, NESTED PATH '$.c[*]' COLUMNS (c TEXT)) ERROR ON ERROR) jt (m) ON TRUE",
        r#"(select (scan a.b t) (json-table jt left t.j "$[*]" (passing (x 1)) error (ordinality m) (column v json-value "$.\"v\"" int (default 0) null) (column w json-query "$.\"w\"" json unconditional keep null null) (column e json-exists "$.\"e\"" bool false) (nested "$.\"c\"[*]" (column c json-value "$.\"c\"" text null null))))"#,
    ),
    (
        "CREATE PROPERTY GRAPH IF NOT EXISTS s.g VERTEX TABLES (s.p KEY (id) LABEL person PROPERTIES (name, age + 1 AS next) LABEL thing NO PROPERTIES, s.c AS city) EDGE TABLES (s.k SOURCE KEY (a) REFERENCES p (id) DESTINATION p LABEL knows PROPERTIES ARE ALL COLUMNS)",
        "(quietly (create-graph s.g ((element s.p p (id) ((label person (properties (name name) (next (+ age 1)))) (label thing (properties))) null) (element s.c city () ((label city all)) null)) ((element s.k k () ((label knows all)) (((a) p (id)) (() p ()))))))",
    ),
    (
        "DROP PROPERTY GRAPH IF EXISTS s.g",
        "(quietly (drop-graph s.g))",
    ),
    (
        "SELECT * FROM GRAPH_TABLE (s.g MATCH TRAIL PATH (a IS person WHERE a.age > 1)-[k IS knows | !likes]->{1,3}(b), (b)<-(c IS %)-(d :(x & y)) WHERE a.id <> b.id COLUMNS (a.name, b.id AS bid, 1)) AS t",
        "(select (graph-table t (s.g ((path trail (vertex a (is person) (> a.age 1)) (edge k (or (is knows) (not (is likes))) true right 1 3) (vertex b null true)) (path walk (vertex b null true) (edge null null true left 1 1) (vertex c null true) (edge null null true any 1 1) (vertex d (and (is x) (is y)) true))) (<> a.id b.id) ((name a.name) (bid b.id) (column3 1)))))",
    ),
    (
        "SELECT * FROM s.x, GRAPH_TABLE (s.g MATCH (a)<-[e]->?(b)-[f]-{2}(c)<-[]-{,3}(d) COLUMNS (a.id)) t",
        "(select (scan s.x x) (join inner (select (graph-table t (s.g ((path walk (vertex a null true) (edge e null true any 0 1) (vertex b null true) (edge f null true any 2 2) (vertex c null true) (edge null null true left 0 3) (vertex d null true))) true ((id a.id))))) true))",
    ),
    (
        "SELECT s.double(n), s.f() FROM s.t WHERE s.same(name) = 'a'",
        "(select (scan s.t t) (filter (= (function s.same (name)) \"a\")) (project (column1 (function s.double (n))) (column2 (function s.f ()))))",
    ),
    (
        "CREATE EXTENSION s.e FROM X'0061736d' AUTHOR X'01' SIGNATURE X'02' READ (o, p) WRITE (s) NET ('api.example.com')",
        "(create-extension s.e #0061736d #01 #02 (may (\"o\" \"p\") (\"s\") (\"api.example.com\")))",
    ),
    (
        "CREATE FUNCTION IF NOT EXISTS s.f(INT, TEXT) RETURNS TEXT LANGUAGE WASM AS s.e 'go'",
        "(quietly (create-function s.f (int text) text s.e \"go\"))",
    ),
    (
        "CREATE TRIGGER audit AFTER INSERT OR DELETE ON s.t FOR EACH ROW EXECUTE EXTENSION s.e",
        "(create-trigger audit s.t (insert delete) s.e \"audit\")",
    ),
    (
        "DROP FUNCTION IF EXISTS s.f",
        "(quietly (drop-function s.f))",
    ),
    ("DROP TRIGGER audit ON s.t", "(drop-trigger audit s.t)"),
    ("DROP EXTENSION s.e", "(drop-extension s.e)"),
];

#[test]
fn means_what_it_should() {
    for (sql, want) in GOOD {
        let got = kontor_sql::parse(sql).map(|s| s.to_string());
        assert_eq!(got.as_deref(), Ok(*want), "{sql}");
        // The text and binary forms read back as the same statement.
        let s = kontor_sql::parse(sql).unwrap();
        assert_eq!(Statement::parse(&s.to_string()).as_ref(), Ok(&s), "{sql}");
        assert_eq!(Statement::decode(&s.encode()).as_ref(), Ok(&s), "{sql}");
    }
}

#[test]
fn refuses_the_rest() {
    for (sql, at) in [
        ("", 0),
        ("SELECT", 6),
        ("SELECT 1 1", 9),
        ("SELECT * FROM orders", 20),
        ("SELECT * FROM a.b NATURAL JOIN a.c ON true", 35),
        ("SELECT * FROM a.b LEFT a.c", 23),
        (
            "SELECT * FROM a.b RIGHT JOIN JSON_TABLE(j, '$' COLUMNS (x INT)) ON true",
            29,
        ),
        (
            "SELECT * FROM a.b LEFT JOIN JSON_TABLE(j, '$' COLUMNS (x INT)) ON x > 1",
            66,
        ),
        (
            "SELECT * FROM JSON_TABLE(j, '$' COLUMNS (x INT, NESTED '$' AS x COLUMNS (y INT)))",
            62,
        ),
        (
            "SELECT * FROM JSON_TABLE(j, '$' COLUMNS (x INT)) t (a, b)",
            51,
        ),
        (
            "SELECT * FROM JSON_TABLE(j, '$' COLUMNS (a FOR ORDINALITY, b FOR ORDINALITY))",
            41,
        ),
        (
            "WITH RECURSIVE n AS (SELECT x FROM n UNION ALL SELECT 2) SELECT 1",
            20,
        ),
        ("WITH RECURSIVE n AS (SELECT x FROM n) SELECT 1", 20),
        (
            "SELECT * FROM GRAPH_TABLE (s.g MATCH (a)-[e]->{0}(b) COLUMNS (a.id))",
            47,
        ),
        (
            "SELECT * FROM GRAPH_TABLE (s.g MATCH (a)-[e]->{1,17}(b) COLUMNS (a.id))",
            47,
        ),
        (
            "SELECT * FROM GRAPH_TABLE (s.g MATCH (a)-[e]->*(b) COLUMNS (a.id))",
            46,
        ),
        (
            "SELECT * FROM GRAPH_TABLE (s.g MATCH (a)-[e]->{1,2}(b)-[e]->(c) COLUMNS (a.id))",
            56,
        ),
        ("SELECT * FROM GRAPH_TABLE (s.g MATCH (a) COLUMNS ())", 50),
        (
            "SELECT * FROM GRAPH_TABLE (s.g MATCH ANY SHORTEST (a)-(b) COLUMNS (a.id))",
            37,
        ),
        (
            "CREATE PROPERTY GRAPH s.g EDGE TABLES (s.k SOURCE a DESTINATION b)",
            26,
        ),
        (
            "CREATE PROPERTY GRAPH s.g VERTEX TABLES (s.p PROPERTIES (a + 1))",
            57,
        ),
        (
            "CREATE PROPERTY GRAPH s.g VERTEX TABLES (s.p) EDGE TABLES (s.k DESTINATION b)",
            75,
        ),
        ("SELECT 1 IS 2", 12),
        ("SELECT 1 FETCH FIRST 2 ONLY", 23),
        ("SELECT * FROM a.b ORDER BY 1", 28),
        ("SELECT count(*) FROM a.b WHERE count(*) > 1", 37),
        ("SELECT sum(count(*)) FROM a.b", 11),
        ("SELECT * FROM a.b GROUP BY x", 28),
        ("SELECT median(x) FROM a.b", 7),
        ("ALTER TABLE a.b DROP NOT NULL", 21),
        ("ALTER TABLE a.b ADD COLUMN c INT UNIQUE", 27),
        ("INSERT INTO a.b (x) DEFAULT VALUES", 34),
        (
            "INSERT INTO a.b VALUES (1) ON CONFLICT DO UPDATE SET x = 1",
            58,
        ),
        ("CREATE UNIQUE TABLE a.b (x INT PRIMARY KEY)", 14),
        ("SEAL a.b BY SUBJECT (x, y)", 26),
        ("SEAL a.b (x)", 9),
        ("SELECT current_date FROM a.b", 7),
        ("SELECT round() FROM a.b", 15),
        ("SELECT extract(1 FROM d) FROM a.b", 15),
        ("SELECT rank() FROM a.b", 14),
        ("SELECT x FROM a.b WHERE rank() OVER () > 1", 36),
        (
            "SELECT sum(x) OVER (ROWS BETWEEN CURRENT ROW AND 1 PRECEDING) FROM a.b",
            25,
        ),
        ("SELECT sum(x) OVER (RANGE 1 PRECEDING) FROM a.b", 37),
        ("SELECT count(DISTINCT x, y) FROM a.b", 28),
        ("SELECT sum(sum(x) OVER ()) FROM a.b", 23),
        ("SELECT 99999999999999999999", 7),
        ("SELECT 'open", 8),
        ("SELECT \"a.b\"", 7),
        ("SELECT 1; SELECT 2", 10),
        ("UPDATE a.b SET x = max(x)", 23),
        ("CREATE TABLE a.b (x INT)", 24),
        ("CREATE TABLE a.b (x MONEY PRIMARY KEY)", 20),
        ("CREATE TABLE a.b (x DECIMAL(39) PRIMARY KEY)", 28),
        ("CREATE TABLE a.b (x DECIMAL(5, 6) PRIMARY KEY)", 31),
        ("CREATE TABLE a.b (x INT[][] PRIMARY KEY)", 25),
        ("CREATE TABLE a.b (x TIME WITH TIME ZONE PRIMARY KEY)", 25),
        ("SELECT DATE '2023-02-29'", 12),
        ("SELECT INTERVAL '1 fortnight'", 16),
        ("SELECT 1e999", 7),
        ("SELECT 1.5x", 7),
        ("SELECT 1e", 7),
        ("SELECT CAST(1 AS money)", 17),
        ("CREATE KEYSPACE a MODE MERGEABLE", 23),
        // Nobody should take it for more than it is (D-79).
        ("CREATE POLICY p ON a.b USING (true)", 35),
    ] {
        assert_eq!(
            kontor_sql::parse(sql).err().map(|e| e.at),
            Some(at),
            "{sql}"
        );
    }
    for long in [
        format!("SELECT {}1{}", "(".repeat(100_000), ")".repeat(100_000)),
        format!("SELECT {}1", "- ".repeat(100_000)),
        format!("SELECT 1{}", "+ 1".repeat(1_000)),
    ] {
        assert!(kontor_sql::parse(&long).is_err());
    }
}

/// The builders make the trees that SQL makes.
#[test]
fn builders_make_what_sql_makes() {
    use kontor_ir::build::{col, fold, param, val};
    use kontor_ir::{Fold, Join, Query, Table};
    let t = || Table::new("s", "t");
    let pairs: [(&str, Statement); 6] = [
        (
            "SELECT id, a + 1 AS b FROM s.t WHERE a > 2 AND NOT c IS NULL ORDER BY id DESC LIMIT 5 OFFSET 2",
            Statement::Select(
                Query::scan(t(), "t")
                    .filter(col("a").greater(val(2)).and(!col("c").is_null()))
                    .order_by(col("id"), true)
                    .project([("id", col("id")), ("b", col("a") + val(1))])
                    .limit(5)
                    .offset(2),
            ),
        ),
        (
            "SELECT k, count(*) AS n FROM s.t GROUP BY k",
            Statement::Select(
                Query::scan(t(), "t")
                    // SQL names the aggregates $0, $1, ...
                    .group([("k", col("k"))], [("$0", fold(Fold::Count, []))])
                    .project([("k", col("k")), ("n", col("$0"))]),
            ),
        ),
        (
            "SELECT t.id FROM s.t JOIN s.u ON t.id = u.id",
            Statement::Select(
                Query::scan(t(), "t")
                    .join(
                        Join::Inner,
                        Query::scan(Table::new("s", "u"), "u"),
                        col("t.id").equals(col("u.id")),
                    )
                    .project([("id", col("t.id"))]),
            ),
        ),
        (
            "INSERT INTO s.t (id, name) VALUES (1, 'a'), ($1, NULL)",
            Statement::insert(
                t(),
                ["id", "name"],
                [vec![val(1), val("a")], vec![param(1), val(None::<i64>)]],
            ),
        ),
        (
            "UPDATE s.t SET n = n * 2 WHERE id IN (1, 2)",
            Statement::update(
                t(),
                [("n", col("n") * val(2))],
                col("id").within([val(1), val(2)]),
            ),
        ),
        (
            "DELETE FROM s.t WHERE name LIKE 'a%'",
            Statement::delete(t(), col("name").like(val("a%"))),
        ),
    ];
    for (sql, built) in pairs {
        let parsed = kontor_sql::parse(sql).unwrap();
        assert_eq!(parsed.to_string(), built.to_string(), "{sql}");
        assert_eq!(parsed, built, "{sql}");
    }
}
