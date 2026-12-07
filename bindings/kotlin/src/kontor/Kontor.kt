// Kontor for Kotlin: a device's domain, and SQL on it, over the UniFFI
// interface of kontor-ffi (which `bindings/generate.sh` generates into
// src/uniffi). Set the device up with the `kontor` program first.
//
//     Kontor.open("/home/me/.kontor").use { k ->
//         val a = k.run("SELECT email FROM shop.customers WHERE id = $1", 1)
//     }
//
// Values are null, Boolean, Long (and Int, Short, Byte), Double (and Float),
// String and ByteArray; values of other SQL types come back as String, and
// go in as String that the statement casts, as in CAST($1 AS DATE).
package kontor

import uniffi.kontor_ffi.Cell
import uniffi.kontor_ffi.KontorException
import uniffi.kontor_ffi.Keystore
import uniffi.kontor_ffi.Domain as Ffi

/** Why a statement, or opening the domain, failed. */
class KontorError(reason: String) : Exception(reason)

/** What a statement did: its columns, its rows, and how many rows it changed. */
data class Answer(val columns: List<String>, val rows: List<List<Any?>>, val changed: Long)

/** What a command wrote: its output, and its warnings. */
class Said(val out: ByteArray, val warnings: String)

/** A device's domain, open. Any thread may use it. */
class Kontor private constructor(private var inner: Ffi?) : AutoCloseable {
    companion object {
        /** Opens the domain of the device in [dir], which the `kontor` program set up. */
        fun open(dir: String, keystore: Keystore? = null): Kontor =
            try {
                Kontor(if (keystore == null) Ffi.open(dir) else Ffi.openWith(dir, keystore))
            } catch (e: KontorException.Failed) {
                throw KontorError(e.reason)
            }

        /**
         * Runs a command of the `kontor` program on the device in [dir], such as
         * `listOf("key", "--log", "example.com/alice")`, with [input] as what it
         * would read. This is how an app sets a device up, with its secrets in
         * [keystore] (an [AndroidKeystore] on Android).
         */
        fun command(
            dir: String,
            args: List<String>,
            input: ByteArray = ByteArray(0),
            keystore: Keystore? = null,
        ): Said =
            try {
                val s = uniffi.kontor_ffi.command(dir, args, input, keystore)
                Said(s.out, s.warnings)
            } catch (e: KontorException.Failed) {
                throw KontorError(e.reason)
            }

        private fun cell(v: Any?): Cell =
            when (v) {
                null -> Cell.Null
                is Boolean -> Cell.Bool(v)
                is Long -> Cell.Int(v)
                is Int -> Cell.Int(v.toLong())
                is Short -> Cell.Int(v.toLong())
                is Byte -> Cell.Int(v.toLong())
                is Double -> Cell.Float(v)
                is Float -> Cell.Float(v.toDouble())
                is String -> Cell.Text(v)
                is ByteArray -> Cell.Bytes(v)
                else -> throw IllegalArgumentException("Kontor does not take a ${v::class}")
            }

        private fun value(c: Cell): Any? =
            when (c) {
                is Cell.Null -> null
                is Cell.Bool -> c.value
                is Cell.Int -> c.value
                is Cell.Float -> c.value
                is Cell.Text -> c.value
                is Cell.Bytes -> c.value
            }
    }

    private fun live(): Ffi = inner ?: throw KontorError("the domain is closed")

    /** Runs one statement, with values for $1, $2 and so on. */
    fun run(sql: String, vararg params: Any?): Answer {
        val cells = params.map(::cell)
        val a =
            try {
                live().run(sql, cells)
            } catch (e: KontorException.Failed) {
                throw KontorError(e.reason)
            }
        return Answer(a.columns, a.rows.map { r -> r.map(::value) }, a.changed.toLong())
    }

    /** Whether the node could be reached when the domain was opened. */
    fun online(): Boolean = live().online()

    /** Closes the domain. */
    override fun close() {
        inner?.close()
        inner = null
    }
}
