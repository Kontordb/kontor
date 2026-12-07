// The device's secrets under a key in the Android Keystore (spec doc 17
// W14). The Keystore holds keys, not data: each secret is sealed with
// AES-GCM under a key that never leaves it, and the sealed bytes are kept
// in the app's private files.
//
//     val keys = AndroidKeystore(context.filesDir.resolve("kontor-keys"), "kontor")
//     Kontor.command(dir, listOf("key", "--log", "example.com/alice"), keystore = keys)
package kontor

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.kontor_ffi.KontorException
import uniffi.kontor_ffi.Keystore

class AndroidKeystore(private val dir: File, private val alias: String) : Keystore {
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        val spec =
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply { init(spec) }
            .generateKey()
    }

    override fun load(name: String): ByteArray {
        val file = File(dir, name)
        if (!file.exists()) return ByteArray(0)
        try {
            val sealed = file.readBytes()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, sealed, 0, 12))
            cipher.updateAAD(name.toByteArray())
            return cipher.doFinal(sealed, 12, sealed.size - 12)
        } catch (e: Exception) {
            throw KontorException.Failed("the Android Keystore refused to open $name: $e")
        }
    }

    override fun replace(name: String, secrets: ByteArray) {
        try {
            dir.mkdirs()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key())
            cipher.updateAAD(name.toByteArray())
            val sealed = cipher.iv + cipher.doFinal(secrets)
            val new = File(dir, "$name.new")
            new.outputStream().use { it.write(sealed); it.fd.sync() }
            if (!new.renameTo(File(dir, name))) throw IllegalStateException("rename failed")
        } catch (e: KontorException) {
            throw e
        } catch (e: Exception) {
            throw KontorException.Failed("the Android Keystore refused to seal $name: $e")
        }
    }
}
