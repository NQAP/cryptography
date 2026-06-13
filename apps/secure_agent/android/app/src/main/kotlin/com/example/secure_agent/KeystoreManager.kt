package com.example.secure_agent

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/**
 * KeystoreManager — 把 RSA 傳輸金鑰鎖進 Android Keystore (TEE/StrongBox)。
 *
 * 與 vuln_agent 的差異(防禦核心):
 *   - 私鑰由硬體安全模組保管,setIsStrongBoxBacked 失敗時退回 TEE。
 *   - 私鑰「不可匯出」:App 只拿得到操作 handle,金鑰材料永不離開安全世界。
 *   - 攻擊者即使取得特權本機存取,於 shared_prefs / 檔案系統也讀不到私鑰 PEM。
 *
 * ⚠️ OAEP 必須明確指定 MGF1=SHA-256,否則 AndroidKeyStore 預設 MGF1=SHA-1,
 *    會與 Python(cryptography)端的 MGF1-SHA256 不一致而解密失敗。
 */
object KeystoreManager {
    private const val ALIAS = "agent_transport_key"
    private const val ATTEST_ALIAS = "trust_root_key"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"

    private fun keyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun hasKey(): Boolean = keyStore().containsAlias(ALIAS)

    /**
     * 建立 KeyGenParameterSpec。
     * ⚠️ 關鍵:OAEP 的 MGF1 摘要預設只授權 SHA-1;要與 Python(MGF1-SHA256)一致,
     *    必須在 API 31+ 以 setMgf1Digests(SHA-256) 明確授權,否則解密報
     *    INCOMPATIBLE_MGF_DIGEST。
     */
    private fun buildSpec(strongBox: Boolean): KeyGenParameterSpec {
        val b = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            b.setMgf1Digests(KeyProperties.DIGEST_SHA256)
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            b.setIsStrongBoxBacked(true)
        }
        return b.build()
    }

    /** 生成(或沿用)Keystore 內 RSA 金鑰。回傳是否為本次新建。 */
    fun generateKeyIfNeeded(): Boolean {
        if (hasKey()) return false
        try {
            generate(buildSpec(strongBox = true))   // 先試 StrongBox
        } catch (e: Exception) {
            // 寬鬆 catch 是刻意的:用「生成是否拋例外」探測 StrongBox 可用性
            // (StrongBoxUnavailableException 為 API 28+,narrow catch 在舊機有 class 載入風險)。
            // 退回前先清掉可能殘留的 alias,避免狀態不一致;若 TEE 也失敗則例外往外拋,不靜默。
            runCatching { keyStore().deleteEntry(ALIAS) }
            generate(buildSpec(strongBox = false))  // 無 StrongBox → 退回 TEE
        }
        return true
    }

    private fun generate(spec: KeyGenParameterSpec) {
        val kpg = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEYSTORE)
        kpg.initialize(spec)
        kpg.generateKeyPair()
    }

    /** 回傳 Keystore 公鑰的 SPKI PEM(交給 server 加密;公鑰公開,可安全外流)。 */
    fun publicKeyPem(): String {
        val cert = keyStore().getCertificate(ALIAS)
            ?: throw IllegalStateException("尚未生成金鑰")
        val der = cert.publicKey.encoded // X.509 SubjectPublicKeyInfo
        val b64 = Base64.encodeToString(der, Base64.NO_WRAP)
        val body = b64.chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$body\n-----END PUBLIC KEY-----"
    }

    /** 用 Keystore 私鑰在 TEE 內 RSA-OAEP-SHA256 解封裝 AES 金鑰。私鑰永不出硬體。 */
    fun rsaOaepDecrypt(wrapped: ByteArray): ByteArray {
        val priv = keyStore().getKey(ALIAS, null) as PrivateKey
        val cipher = Cipher.getInstance("RSA/ECB/OAEPPadding")
        val oaep = OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
        cipher.init(Cipher.DECRYPT_MODE, priv, oaep)
        return cipher.doFinal(wrapped)
    }

    /**
     * 自我測試用:以 Keystore 公鑰 RSA-OAEP-SHA256 加密(公鑰公開,不需 TEE)。
     * 搭配 rsaOaepDecrypt 做「當下金鑰」的 round-trip 自測,不依賴預先打包的 asset
     * → 換任何裝置都不會因金鑰不符而誤判;且用 MGF1-SHA256 加密+解密,仍會驗到
     *   金鑰是否正確以 setMgf1Digests(SHA-256) 生成(否則解密會 INCOMPATIBLE_MGF_DIGEST)。
     */
    fun rsaOaepEncrypt(data: ByteArray): ByteArray {
        val pub = keyStore().getCertificate(ALIAS)?.publicKey
            ?: throw IllegalStateException("尚未生成金鑰")
        val cipher = Cipher.getInstance("RSA/ECB/OAEPPadding")
        val oaep = OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
        cipher.init(Cipher.ENCRYPT_MODE, pub, oaep)
        return cipher.doFinal(data)
    }

    /**
     * M4 信任根:生成 EC P-256 簽章金鑰,帶入 server 的 attestation challenge,
     * 回傳憑證鏈(DER 清單,leaf 在前)。leaf 內含 attestation 擴充。
     * ⚠️ attestation 僅支援非對稱金鑰;對稱(AES vault)金鑰無法 attest。
     * ⚠️ 模擬器的鏈為軟體 root(securityLevel = Software);真硬體需實機。
     */
    fun generateAttestedKey(challenge: ByteArray): List<ByteArray> {
        val ks = keyStore()
        if (ks.containsAlias(ATTEST_ALIAS)) ks.deleteEntry(ATTEST_ALIAS) // 每次用新 challenge 重生
        val spec = KeyGenParameterSpec.Builder(ATTEST_ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge) // 綁進憑證防重放
            .build()
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        kpg.initialize(spec)
        kpg.generateKeyPair()
        val chain = ks.getCertificateChain(ATTEST_ALIAS) ?: emptyArray()
        return chain.map { it.encoded }
    }

    /** 金鑰保護等級(供 UI / 報告佐證硬體保護)。 */
    fun keyInfo(): Map<String, Any> {
        val priv = keyStore().getKey(ALIAS, null) as PrivateKey
        val factory = KeyFactory.getInstance(priv.algorithm, ANDROID_KEYSTORE)
        val info = factory.getKeySpec(priv, KeyInfo::class.java) as KeyInfo
        val level: String = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TRUSTED_ENVIRONMENT (TEE)"
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "UNKNOWN_SECURE"
                else -> "UNKNOWN"
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "SECURE_HARDWARE" else "SOFTWARE"
        }
        @Suppress("DEPRECATION")
        return mapOf(
            "securityLevel" to level,
            "insideSecureHardware" to info.isInsideSecureHardware,
            "exportable" to false,
        )
    }
}
