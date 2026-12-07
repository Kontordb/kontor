// The device's secrets in the Android Keystore, and a device set up with
// them, on a real Android (CI's emulator).
package kontor

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.kontor_ffi.KontorException

@RunWith(AndroidJUnit4::class)
class KeystoreTest {
    private val files: File = InstrumentationRegistry.getInstrumentation().targetContext.filesDir

    private fun fresh(what: String): File =
        File(files, "$what-${System.nanoTime()}").also { it.deleteRecursively() }

    @Test
    fun secretsAreSealedAndOpened() {
        val dir = fresh("keys")
        val keys = AndroidKeystore(dir, "kontor-test-${System.nanoTime()}")
        assertEquals(0, keys.load("device").size)
        val secrets = ByteArray(64) { it.toByte() }
        keys.replace("device", secrets)
        assertArrayEquals(secrets, keys.load("device"))

        // What is kept is not the secret.
        val sealed = File(dir, "device").readBytes()
        assertTrue(sealed.size == 12 + 64 + 16)
        assertTrue(sealed.copyOfRange(12, 76).contentEquals(secrets).not())

        // Changed, or moved to another name, it does not open.
        sealed[20] = (sealed[20].toInt() xor 1).toByte()
        File(dir, "device").writeBytes(sealed)
        try {
            keys.load("device")
            fail("a changed secret opened")
        } catch (e: KontorException.Failed) {}
        keys.replace("roots", secrets)
        File(dir, "roots").copyTo(File(dir, "delegation"))
        try {
            keys.load("delegation")
            fail("a secret opened under another name")
        } catch (e: KontorException.Failed) {}
    }

    @Test
    fun aDeviceIsSetUpWithItsKeysInTheKeystore() {
        val dir = fresh("device")
        val keysDir = fresh("device-keys")
        val keys = AndroidKeystore(keysDir, "kontor-test-${System.nanoTime()}")
        val said = Kontor.command(dir.path, listOf("key", "--log", "example.com/alice"), keystore = keys)
        assertTrue(String(said.out).startsWith("--client "))
        // Its keys are in the keystore's files, not the device's directory.
        assertTrue(File(keysDir, "device").exists())
        assertTrue(!File(dir, "device").exists())
        try {
            Kontor.command(dir.path, listOf("key"), keystore = keys)
            fail("a second device was made")
        } catch (e: KontorError) {
            assertEquals("there is a device already", e.message)
        }
    }
}
