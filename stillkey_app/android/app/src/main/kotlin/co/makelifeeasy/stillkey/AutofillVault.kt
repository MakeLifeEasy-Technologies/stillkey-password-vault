package co.makelifeeasy.stillkey

import android.content.Context
import android.net.Uri
import org.json.JSONObject
import org.json.JSONArray
import java.io.File
import java.security.spec.KeySpec
import java.util.Base64
import java.nio.charset.StandardCharsets
import javax.crypto.Mac
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class VaultCredential(
    val title: String,
    val username: String,
    val password: String,
    val website: String,
) {
    fun matches(host: String): Boolean {
        if (host.startsWith("android:")) return website == host
        val savedHost = runCatching { Uri.parse(if (website.contains("://")) website else "https://$website").host }
            .getOrNull()
            ?.lowercase()
            ?: return false
        return savedHost == host.lowercase()
    }
}

class AutofillVault(context: Context) {
    private val file = File(context.filesDir, "stillkey-vault.json")

    fun decrypt(password: String): List<VaultCredential> {
        require(file.isFile) { "No encrypted vault was mirrored to this device." }
        val envelope = JSONObject(file.readText(Charsets.UTF_8))
        val salt = Base64.getDecoder().decode(envelope.getString("salt"))
        val nonce = Base64.getDecoder().decode(envelope.getString("nonce"))
        val cipherText = Base64.getDecoder().decode(envelope.getString("ciphertext"))
        val tag = Base64.getDecoder().decode(envelope.getString("mac"))
        val kdf = envelope.optString("kdf", "PBKDF2-HMAC-SHA256-310000")
        val iterations = when (kdf) {
            "PBKDF2-HMAC-SHA256-310000" -> 310_000
            "PBKDF2-HMAC-SHA256-600000" -> 600_000
            else -> error("Unsupported vault derivation.")
        }
        val passwordBytes = password.toByteArray(StandardCharsets.UTF_8)
        val key = try {
            pbkdf2Sha256(passwordBytes, salt, iterations)
        } finally {
            passwordBytes.fill(0)
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        val clear = try {
            cipher.doFinal(cipherText + tag)
        } finally {
            key.fill(0)
        }
        val rows = JSONArray(String(clear, StandardCharsets.UTF_8))
        return (0 until rows.length()).map { index ->
            val row = rows.getJSONObject(index)
            VaultCredential(
                title = row.optString("title"),
                username = row.optString("username"),
                password = row.optString("password"),
                website = row.optString("website"),
            )
        }
    }

    private fun pbkdf2Sha256(password: ByteArray, salt: ByteArray, iterations: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        val block = salt + byteArrayOf(0, 0, 0, 1)
        var u = mac.doFinal(block)
        val result = u.copyOf()
        repeat(iterations - 1) {
            u = mac.doFinal(u)
            for (index in result.indices) result[index] = (result[index].toInt() xor u[index].toInt()).toByte()
        }
        u.fill(0)
        block.fill(0)
        return result
    }
}
