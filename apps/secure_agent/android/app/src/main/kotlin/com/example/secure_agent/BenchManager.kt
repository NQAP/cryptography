package com.example.secure_agent

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * BenchManager — M5:量化「金鑰住哪」造成的加解密延遲差異。
 *
 * 實驗設計:**唯一變因 = 金鑰位置**。
 *   兩個後端都用同一段 `javax.crypto.Cipher`(AES-256-GCM)程式碼:
 *     - software:金鑰為記憶體中的 SecretKeySpec(App 行程內,不跨 TEE)
 *     - tee_aes :金鑰在 Android Keystore(每次運算須跨進安全世界)
 *   差異即「TEE 跨界開銷」。計時用 System.nanoTime() 只包 encrypt+decrypt。
 *   StrongBox 在模擬器不可用 → 標 N/A,不納入。
 */
object BenchManager {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TEE_ALIAS = "bench_tee_key"
    private val rng = SecureRandom()

    private fun ensureTeeKey() {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(TEE_ALIAS)) return
        val spec = KeyGenParameterSpec.Builder(
            TEE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build()
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            .apply { init(spec) }.generateKey()
    }

    private fun teeKey(): SecretKey {
        ensureTeeKey()
        return KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            .getKey(TEE_ALIAS, null) as SecretKey
    }

    private fun softwareKey(): SecretKey {
        val raw = ByteArray(32).also { rng.nextBytes(it) }
        return SecretKeySpec(raw, "AES")
    }

    /** 一次完整 encrypt + decrypt(AES-256-GCM)。 */
    private fun roundTrip(key: SecretKey, payload: ByteArray) {
        val enc = Cipher.getInstance("AES/GCM/NoPadding")
        enc.init(Cipher.ENCRYPT_MODE, key)          // GCM 自動產生隨機 IV
        val iv = enc.iv
        val ct = enc.doFinal(payload)
        val dec = Cipher.getInstance("AES/GCM/NoPadding")
        dec.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        dec.doFinal(ct)
    }

    private fun bench(backend: String, payloadSize: Int, warmup: Int, iters: Int): LongArray {
        val key = if (backend == "tee_aes") teeKey() else softwareKey()
        val payload = ByteArray(payloadSize).also { rng.nextBytes(it) }
        repeat(warmup) { roundTrip(key, payload) }   // 暖身,排除首次初始化/JIT
        return LongArray(iters) {
            val t0 = System.nanoTime()
            roundTrip(key, payload)
            System.nanoTime() - t0
        }
    }

    /** 跑完整矩陣,寫 CSV 到 App 私有 filesDir,回傳路徑。 */
    fun runFullBenchmark(context: Context, warmup: Int, iters: Int): String {
        val payloads = listOf(1024, 64 * 1024, 1024 * 1024)   // 1KB / 64KB / 1MB
        val backends = listOf("software", "tee_aes")
        val sb = StringBuilder("backend,payload_bytes,iteration,latency_ns\n")
        for (b in backends) for (p in payloads) {
            val lat = bench(b, p, warmup, iters)
            lat.forEachIndexed { i, ns -> sb.append("$b,$p,$i,$ns\n") }
        }
        val f = File(context.filesDir, "bench_result.csv")
        f.writeText(sb.toString())
        return f.absolutePath
    }
}
