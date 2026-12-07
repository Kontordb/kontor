"""The walkthrough (bindings/WALKTHROUGH.md), against the domain in KONTOR_DIR."""

import os
import threading
import unittest

import kontor

INSERT = "INSERT INTO shop.orders VALUES ($1, $2, $3, $4)"


class Walkthrough(unittest.TestCase):
    def test_walkthrough(self):
        with kontor.open(os.environ["KONTOR_DIR"]) as k:
            self.assertTrue(k.online())
            k.run("CREATE KEYSPACE shop")
            k.run(
                "CREATE TABLE shop.customers (id INT PRIMARY KEY, email TEXT NOT NULL, "
                "country TEXT NOT NULL) SEALED BY SUBJECT (id) AS customer"
            )
            k.run(
                "CREATE TABLE shop.orders (id INT PRIMARY KEY, customer INT NOT NULL, "
                "total INT NOT NULL CHECK (total > 0), note BYTEA) "
                "SEALED BY SUBJECT (customer) AS customer"
            )
            for row in [(1, "ada@example.com", "UK"), (2, "grace@example.com", "US")]:
                a = k.run("INSERT INTO shop.customers VALUES ($1, $2, $3)", *row)
                self.assertEqual(a.changed, 1)
            k.run("BEGIN")
            k.run(INSERT, 100, 1, 4200, b"\x00\xff")
            k.run(INSERT, 101, 2, 1999, None)
            k.run(INSERT, 102, 1, 500, None)
            k.run("COMMIT")
            k.run("BEGIN")
            k.run(INSERT, 103, 2, 1, None)
            k.run("ROLLBACK")
            with self.assertRaises(kontor.Error) as e:
                k.run(INSERT, 104, 2, -1, None)
            self.assertTrue(str(e.exception))

            a = k.run(
                "SELECT c.email, count(*) AS orders, sum(o.total) AS spent "
                "FROM shop.customers c JOIN shop.orders o ON o.customer = c.id "
                "WHERE o.total > $1 GROUP BY c.email ORDER BY spent DESC",
                0,
            )
            self.assertEqual(a.columns, ["email", "orders", "spent"])
            self.assertEqual(a.rows, [["ada@example.com", 2, 4700], ["grace@example.com", 1, 1999]])
            a = k.run(
                "SELECT note, note IS NULL, CAST(total AS DOUBLE PRECISION) / 8, "
                "CAST(id AS TEXT) FROM shop.orders WHERE id = $1",
                100,
            )
            self.assertEqual(a.rows, [[b"\x00\xff", False, 525.0, "100"]])
            self.assertEqual([type(v) for v in a.rows[0]], [bytes, bool, float, str])

            a = k.run("SELECT $1, $2, $3", True, 1.5, None)
            self.assertEqual(a.rows, [[True, 1.5, None]])
            self.assertIs(a.rows[0][0], True)

            # Several threads at once.
            counts = []
            threads = [
                threading.Thread(target=lambda: counts.append(k.run("SELECT count(*) FROM shop.orders").rows))
                for _ in range(4)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(counts, [[[3]]] * 4)

        with self.assertRaises(kontor.Error):
            kontor.open(os.path.join(os.environ["KONTOR_DIR"], "none"))
        with self.assertRaises(kontor.Error):
            k.run("SELECT 1")
        with self.assertRaises(TypeError):
            k.run("SELECT $1", object())

    def test_commands(self):
        said = kontor.command(os.environ["KONTOR_DIR"], "members")
        self.assertIn(b" Admin", said.out)

        class Memory(kontor.Keystore):
            def __init__(self):
                self.kept = {}

            def load(self, name):
                return self.kept.get(name, b"")

            def replace(self, name, secrets):
                self.kept[name] = secrets

        keys = Memory()
        phone = os.path.join(os.environ["KONTOR_DIR"], "..", "phone")
        said = kontor.command(phone, "key", "--log", "kontor.test/phone", keystore=keys)
        self.assertTrue(said.out.startswith(b"--client "))
        self.assertEqual(list(keys.kept), ["device"])
        self.assertFalse(os.path.exists(os.path.join(phone, "device")))
        with self.assertRaises(kontor.Error):
            kontor.command(phone, "members")

        class Broken(kontor.Keystore):
            def load(self, name):
                raise OSError("locked")

        with self.assertRaises(kontor.Error):
            kontor.command(phone, "members", keystore=Broken())


if __name__ == "__main__":
    unittest.main()
