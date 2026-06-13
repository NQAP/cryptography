package com.example.secure_agent

import androidx.annotation.NonNull
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private val channelName = "keystore_bridge"

    override fun configureFlutterEngine(@NonNull flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "generateKey" -> result.success(KeystoreManager.generateKeyIfNeeded())
                        "hasKey" -> result.success(KeystoreManager.hasKey())
                        "getPublicKeyPem" -> result.success(KeystoreManager.publicKeyPem())
                        "getKeyInfo" -> result.success(KeystoreManager.keyInfo())
                        "generateAttestedKey" -> {
                            val challenge = call.arguments as ByteArray
                            result.success(KeystoreManager.generateAttestedKey(challenge))
                        }
                        "rsaOaepDecrypt" -> {
                            val wrapped = call.arguments as ByteArray
                            result.success(KeystoreManager.rsaOaepDecrypt(wrapped))
                        }
                        "rsaOaepEncrypt" -> {   // 自我測試 round-trip 用
                            val data = call.arguments as ByteArray
                            result.success(KeystoreManager.rsaOaepEncrypt(data))
                        }
                        // M3.5 vault(決定性 vs 隨機化)
                        "seedVault" -> {
                            val det = call.argument<Boolean>("det")!!
                            val entries = call.argument<Map<String, String>>("entries")!!
                            result.success(VaultManager.seedVault(det, entries))
                        }
                        "proveRandomizedRejectsFixedIv" ->
                            result.success(VaultManager.proveRandomizedRejectsFixedIv())
                        // M5 benchmark:在背景執行緒跑,避免阻塞主執行緒 ANR
                        "runBenchmark" -> {
                            val warmup = call.argument<Int>("warmup") ?: 30
                            val iters = call.argument<Int>("iters") ?: 200
                            Thread {
                                try {
                                    val path = BenchManager.runFullBenchmark(
                                        applicationContext, warmup, iters)
                                    runOnUiThread { result.success(path) }
                                } catch (e: Exception) {
                                    runOnUiThread {
                                        result.error("BENCH_ERROR", e.message,
                                            e.stackTraceToString())
                                    }
                                }
                            }.start()
                        }
                        else -> result.notImplemented()
                    }
                } catch (e: Exception) {
                    result.error("KEYSTORE_ERROR", e.message, e.stackTraceToString())
                }
            }
    }
}
