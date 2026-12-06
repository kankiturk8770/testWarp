package cafe.kankipro.warp.core

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Secrets kept on disk (the Zero Trust service token's secret) are sealed with AES-GCM under a key
 * that lives in the Android Keystore and never leaves it: a copy of the app's files (a backup, a
 * rooted phone's dump) does not give the secret. A sealed value is «ks1:» + base64(iv ‖ ciphertext).
 */
object SecretBox {
    private const val PREFIX = "ks1:"
    private const val ALIAS = "kanki_secret_box"
    private const val IV = 12
    private const val TAG_BITS = 128

    /** Where the key comes from: the Android Keystore; tests give a key of their own (Robolectric has no Keystore). */
    @Volatile var key: () -> SecretKey = ::keystoreKey

    fun isSealed(stored: String): Boolean = stored.startsWith(PREFIX)

    /** [plain] sealed, or null when no key can be had (then nothing is written: never the secret in the clear). */
    fun seal(plain: String): String? = runCatching {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        val out = c.iv + c.doFinal(plain.toByteArray(Charsets.UTF_8))
        PREFIX + Base64.encodeToString(out, Base64.NO_WRAP)
    }.onFailure { CrashLog.error("secret box: seal", it) }.getOrNull()

    /** What [seal] made, opened; null when it is not ours or does not open (another key, tampered). */
    fun open(stored: String): String? {
        if (!isSealed(stored)) return null
        return runCatching {
            val raw = Base64.decode(stored.removePrefix(PREFIX), Base64.NO_WRAP)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, raw, 0, IV))
            String(c.doFinal(raw, IV, raw.size - IV), Charsets.UTF_8)
        }.getOrNull()
    }

    private fun keystoreKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }
}
