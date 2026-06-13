package com.example.secure_agent

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.IvParameterSpec

/**
 * VaultManager — M3.5:示範「決定性加密(階 1)」弱點 vs「隨機化(階 2)」正解。
 *
 * 兩把 AES-256 金鑰都在 Android Keystore(硬體、不可匯出,偷不到):
 *   - 決定性金鑰:setRandomizedEncryptionRequired(false) + 固定 IV(全 0)→ 相同明文=相同密文。
 *   - 隨機化金鑰:setRandomizedEncryptionRequired(true) + 每筆隨機 IV → 相同明文≠相同密文。
 *
 * 漏洞根源不在金鑰外洩(金鑰在硬體),而在「加密配置決定性」破壞 IND-CPA。
 */
object VaultManager {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private val FIXED_IV = ByteArray(16) // 全 0:模擬開發者寫死 IV 的誤用

    private fun alias(deterministic: Boolean) =
        if (deterministic) "vault_det_key" else "vault_rand_key"

    private fun keyStore() =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun ensureKey(deterministic: Boolean) {
        if (keyStore().containsAlias(alias(deterministic))) return
        val spec = KeyGenParameterSpec.Builder(
            alias(deterministic),
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_CBC)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
            // 決定性 → 不要求隨機化(允許自帶固定 IV);隨機化 → 要求(禁自帶 IV)
            .setRandomizedEncryptionRequired(!deterministic)
            .build()
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        kg.init(spec)
        kg.generateKey()
    }

    private fun secretKey(deterministic: Boolean): SecretKey =
        keyStore().getKey(alias(deterministic), null) as SecretKey

    /**
     * 加密一筆 vault 紀錄。
     * - 決定性:回傳 base64(ciphertext)(固定 IV,不需附帶)。
     * - 隨機化:回傳 base64(iv):base64(ciphertext)(每筆隨機 IV)。
     */
    private fun encryptEntry(deterministic: Boolean, plaintext: ByteArray): String {
        val cipher = Cipher.getInstance("AES/CBC/PKCS7Padding")
        return if (deterministic) {
            cipher.init(Cipher.ENCRYPT_MODE, secretKey(true), IvParameterSpec(FIXED_IV))
            Base64.encodeToString(cipher.doFinal(plaintext), Base64.NO_WRAP)
        } else {
            cipher.init(Cipher.ENCRYPT_MODE, secretKey(false)) // 不給 IV → Keystore 產生隨機 IV
            val iv = cipher.iv
            val ct = cipher.doFinal(plaintext)
            Base64.encodeToString(iv, Base64.NO_WRAP) + ":" +
                Base64.encodeToString(ct, Base64.NO_WRAP)
        }
    }

    /** 以指定配置加密整個 vault(account → password),回傳 account → 密文字串。 */
    fun seedVault(deterministic: Boolean, entries: Map<String, String>): Map<String, String> {
        ensureKey(deterministic)
        return entries.mapValues { encryptEntry(deterministic, it.value.toByteArray()) }
    }

    /** 防禦自證:對隨機化金鑰嘗試自帶固定 IV → 應丟例外(證明禁止決定性加密)。 */
    fun proveRandomizedRejectsFixedIv(): String {
        ensureKey(false)
        return try {
            Cipher.getInstance("AES/CBC/PKCS7Padding")
                .init(Cipher.ENCRYPT_MODE, secretKey(false), IvParameterSpec(FIXED_IV))
            "UNEXPECTED: 隨機化金鑰竟接受固定 IV"
        } catch (e: Exception) {
            "OK: 隨機化金鑰拒絕固定 IV (${e.javaClass.simpleName})"
        }
    }
}
