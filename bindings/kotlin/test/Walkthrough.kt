// The walkthrough (bindings/WALKTHROUGH.md), against the domain in KONTOR_DIR.
import kontor.Answer
import kontor.Kontor
import kontor.KontorError
import kotlin.concurrent.thread

const val INSERT = "INSERT INTO shop.orders VALUES ($1, $2, $3, $4)"

fun fails(f: () -> Unit): Throwable? =
    try {
        f()
        null
    } catch (e: Throwable) {
        e
    }

fun main() {
    val dir = System.getenv("KONTOR_DIR") ?: error("run under bindings/with-domain.py")
    val k = Kontor.open(dir)
    check(k.online())
    k.run("CREATE KEYSPACE shop")
    k.run(
        "CREATE TABLE shop.customers (id INT PRIMARY KEY, email TEXT NOT NULL, " +
            "country TEXT NOT NULL) SEALED BY SUBJECT (id) AS customer",
    )
    k.run(
        "CREATE TABLE shop.orders (id INT PRIMARY KEY, customer INT NOT NULL, " +
            "total INT NOT NULL CHECK (total > 0), note BYTEA) SEALED BY SUBJECT (customer) AS customer",
    )
    for (row in listOf(listOf(1, "ada@example.com", "UK"), listOf(2, "grace@example.com", "US"))) {
        check(k.run("INSERT INTO shop.customers VALUES ($1, $2, $3)", *row.toTypedArray()).changed == 1L)
    }
    k.run("BEGIN")
    k.run(INSERT, 100, 1, 4200, byteArrayOf(0, -1))
    k.run(INSERT, 101, 2, 1999, null)
    k.run(INSERT, 102, 1, 500, null)
    k.run("COMMIT")
    k.run("BEGIN")
    k.run(INSERT, 103, 2, 1, null)
    k.run("ROLLBACK")
    val e = fails { k.run(INSERT, 104, 2, -1, null) }
    check(e is KontorError && !e.message.isNullOrEmpty()) { "$e" }

    var a =
        k.run(
            "SELECT c.email, count(*) AS orders, sum(o.total) AS spent " +
                "FROM shop.customers c JOIN shop.orders o ON o.customer = c.id " +
                "WHERE o.total > $1 GROUP BY c.email ORDER BY spent DESC",
            0,
        )
    val want =
        Answer(
            listOf("email", "orders", "spent"),
            listOf(listOf("ada@example.com", 2L, 4700L), listOf("grace@example.com", 1L, 1999L)),
            0L,
        )
    check(a == want) { "$a" }
    a =
        k.run(
            "SELECT note, note IS NULL, CAST(total AS DOUBLE PRECISION) / 8, " +
                "CAST(id AS TEXT) FROM shop.orders WHERE id = $1",
            100,
        )
    val row = a.rows.single()
    check((row[0] as ByteArray).contentEquals(byteArrayOf(0, -1))) { "$row" }
    check(row.drop(1) == listOf(false, 525.0, "100")) { "$row" }
    a = k.run("SELECT $1, $2, $3", true, 1.5, null)
    check(a.rows == listOf(listOf(true, 1.5, null))) { "$a" }

    val counts = arrayOfNulls<Any>(4)
    (0 until 4).map { i -> thread { counts[i] = k.run("SELECT count(*) FROM shop.orders").rows[0][0] } }.forEach { it.join() }
    check(counts.toList() == listOf(3L, 3L, 3L, 3L)) { counts.toList().toString() }

    k.close()
    check(fails { k.run("SELECT 1") } is KontorError)
    check(fails { k.run("SELECT $1", Any()) } is IllegalArgumentException)
    check(fails { Kontor.open("$dir/none") } is KontorError)

    // Setting a device up, with its secrets in memory.
    check(String(Kontor.command(dir, listOf("members")).out).contains(" Admin"))
    val kept = java.util.concurrent.ConcurrentHashMap<String, ByteArray>()
    val memory =
        object : uniffi.kontor_ffi.Keystore {
            override fun load(name: String) = kept[name] ?: ByteArray(0)

            override fun replace(name: String, secrets: ByteArray) {
                kept[name] = secrets
            }
        }
    val phone = "$dir/../phone"
    val said = Kontor.command(phone, listOf("key", "--log", "kontor.test/phone"), keystore = memory)
    check(String(said.out).startsWith("--client ")) { String(said.out) }
    check(kept.keys == setOf("device")) { kept.keys.toString() }
    check(!java.io.File("$phone/device").exists())

    // A keystore that throws what it likes fails the command, not the
    // process.
    val broken =
        object : uniffi.kontor_ffi.Keystore {
            override fun load(name: String): ByteArray = throw java.io.IOException("disk gone")

            override fun replace(name: String, secrets: ByteArray): Unit = throw java.io.IOException("disk gone")
        }
    check(fails { Kontor.command(phone, listOf("members"), keystore = broken) } is KontorError)
    println("walkthrough: ok")
}
