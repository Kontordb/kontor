package kontor

import (
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

const insert = "INSERT INTO shop.orders VALUES ($1, $2, $3, $4)"

// TestWalkthrough runs bindings/WALKTHROUGH.md against the domain in
// KONTOR_DIR, which bindings/with-domain.py sets up.
func TestWalkthrough(t *testing.T) {
	dir := os.Getenv("KONTOR_DIR")
	if dir == "" {
		t.Skip("KONTOR_DIR is not set: run under bindings/with-domain.py")
	}
	k, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	run := func(sql string, params ...any) *Answer {
		t.Helper()
		a, err := k.Run(sql, params...)
		if err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return a
	}
	if on, err := k.Online(); !on || err != nil {
		t.Fatal("offline", err)
	}
	run("CREATE KEYSPACE shop")
	run("CREATE TABLE shop.customers (id INT PRIMARY KEY, email TEXT NOT NULL, " +
		"country TEXT NOT NULL) SEALED BY SUBJECT (id) AS customer")
	run("CREATE TABLE shop.orders (id INT PRIMARY KEY, customer INT NOT NULL, " +
		"total INT NOT NULL CHECK (total > 0), note BYTEA) SEALED BY SUBJECT (customer) AS customer")
	for _, row := range [][]any{{1, "ada@example.com", "UK"}, {2, "grace@example.com", "US"}} {
		if a := run("INSERT INTO shop.customers VALUES ($1, $2, $3)", row...); a.Changed != 1 {
			t.Fatal("changed", a.Changed)
		}
	}
	run("BEGIN")
	run(insert, 100, 1, 4200, []byte{0, 0xff})
	run(insert, 101, 2, 1999, nil)
	run(insert, 102, 1, 500, nil)
	run("COMMIT")
	run("BEGIN")
	run(insert, 103, 2, 1, nil)
	run("ROLLBACK")
	if _, err := k.Run(insert, 104, 2, -1, nil); err == nil || err.Error() == "" {
		t.Fatal("a row that fails its check was written")
	}

	a := run("SELECT c.email, count(*) AS orders, sum(o.total) AS spent "+
		"FROM shop.customers c JOIN shop.orders o ON o.customer = c.id "+
		"WHERE o.total > $1 GROUP BY c.email ORDER BY spent DESC", 0)
	want := &Answer{
		Columns: []string{"email", "orders", "spent"},
		Rows:    [][]any{{"ada@example.com", int64(2), int64(4700)}, {"grace@example.com", int64(1), int64(1999)}},
	}
	if !reflect.DeepEqual(a, want) {
		t.Fatalf("%#v", a)
	}
	a = run("SELECT note, note IS NULL, CAST(total AS DOUBLE PRECISION) / 8, "+
		"CAST(id AS TEXT) FROM shop.orders WHERE id = $1", 100)
	if !reflect.DeepEqual(a.Rows, [][]any{{[]byte{0, 0xff}, false, 525.0, "100"}}) {
		t.Fatalf("%#v", a.Rows)
	}
	a = run("SELECT $1, $2, $3", true, 1.5, nil)
	if !reflect.DeepEqual(a.Rows, [][]any{{true, 1.5, nil}}) {
		t.Fatalf("%#v", a.Rows)
	}

	var wg sync.WaitGroup
	counts := make([]any, 4)
	for i := range counts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a, err := k.Run("SELECT count(*) FROM shop.orders")
			if err == nil {
				counts[i] = a.Rows[0][0]
			}
		}(i)
	}
	wg.Wait()
	if !reflect.DeepEqual(counts, []any{int64(3), int64(3), int64(3), int64(3)}) {
		t.Fatalf("%v", counts)
	}

	k.Close()
	if _, err := k.Run("SELECT 1"); err != ErrClosed {
		t.Fatal("ran after closing:", err)
	}
	if _, err := k.Run("SELECT $1", struct{}{}); err == nil {
		t.Fatal("took a parameter of an unknown type")
	}
	if _, err := Open(filepath.Join(dir, "none")); err == nil {
		t.Fatal("opened a directory with no device")
	}
}
