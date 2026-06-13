// keystore_service.dart — Dart 端的 Keystore 橋接(MethodChannel → Kotlin)。

import 'package:flutter/services.dart';

class KeystoreKeyInfo {
  final String securityLevel;
  final bool insideSecureHardware;
  final bool exportable;
  KeystoreKeyInfo(this.securityLevel, this.insideSecureHardware, this.exportable);
}

class KeystoreService {
  static const _ch = MethodChannel('keystore_bridge');

  /// 生成(或沿用)Keystore 內 RSA 金鑰。回傳是否為本次新建。
  Future<bool> generateKey() async =>
      await _ch.invokeMethod<bool>('generateKey') ?? false;

  Future<bool> hasKey() async =>
      await _ch.invokeMethod<bool>('hasKey') ?? false;

  Future<String> getPublicKeyPem() async =>
      await _ch.invokeMethod<String>('getPublicKeyPem') ?? '';

  Future<KeystoreKeyInfo> getKeyInfo() async {
    final m = (await _ch.invokeMethod<Map>('getKeyInfo')) ?? {};
    return KeystoreKeyInfo(
      m['securityLevel'] as String? ?? 'UNKNOWN',
      m['insideSecureHardware'] as bool? ?? false,
      m['exportable'] as bool? ?? false,
    );
  }

  /// 在 TEE 內以 Keystore 私鑰 RSA-OAEP-SHA256 解封裝 AES 金鑰。私鑰永不出硬體。
  Future<Uint8List> rsaOaepDecrypt(Uint8List wrapped) async {
    final r = await _ch.invokeMethod<Uint8List>('rsaOaepDecrypt', wrapped);
    if (r == null) throw StateError('Keystore 解封裝回傳空值');
    return r;
  }

  /// 自我測試用:以 Keystore 公鑰 RSA-OAEP-SHA256 加密(供 round-trip 自測)。
  Future<Uint8List> rsaOaepEncrypt(Uint8List data) async {
    final r = await _ch.invokeMethod<Uint8List>('rsaOaepEncrypt', data);
    if (r == null) throw StateError('Keystore 加密回傳空值');
    return r;
  }

  // ---- M3.5 vault ----

  /// 以指定配置加密整個 vault(account → password)。
  /// det=true 為決定性(漏洞);det=false 為隨機化(正解)。
  Future<Map<String, String>> seedVault(
      bool det, Map<String, String> entries) async {
    final r = await _ch.invokeMethod<Map>(
        'seedVault', {'det': det, 'entries': entries});
    return Map<String, String>.from(r ?? {});
  }

  /// 防禦自證:隨機化金鑰拒絕固定 IV。
  Future<String> proveRandomizedRejectsFixedIv() async =>
      await _ch.invokeMethod<String>('proveRandomizedRejectsFixedIv') ?? '';

  /// M5:跑效能矩陣(軟體 vs TEE 金鑰),回傳裝置上 CSV 路徑。
  Future<String> runBenchmark({int warmup = 30, int iters = 200}) async =>
      await _ch.invokeMethod<String>(
          'runBenchmark', {'warmup': warmup, 'iters': iters}) ??
      '';

  /// M4:生成帶 attestation challenge 的 EC 信任根金鑰,回傳憑證鏈(DER 清單)。
  Future<List<Uint8List>> generateAttestedKey(Uint8List challenge) async {
    final r = await _ch.invokeMethod<List>('generateAttestedKey', challenge);
    return (r ?? []).map((e) => e as Uint8List).toList();
  }
}
