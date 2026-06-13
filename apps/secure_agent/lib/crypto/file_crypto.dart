// file_crypto.dart — secure_agent 端的對稱解密與雜湊。
//
// 與 vuln_agent 的差異:這裡「沒有」RSA 私鑰運算 —— RSA-OAEP 解封裝在 TEE(Kotlin)
// 內完成,Dart 端只拿到解出的 AES 金鑰來做檔案 AES-GCM 解密。

import 'dart:typed_data';

import 'package:pointycastle/api.dart';
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/block/modes/gcm.dart';
import 'package:pointycastle/digests/sha256.dart';

/// AES-256-GCM 解密(對齊 server 契約:12-byte nonce、16-byte tag)。
Uint8List aesGcmDecrypt({
  required Uint8List key,
  required Uint8List nonce,
  required Uint8List ct,
  required Uint8List tag,
}) {
  final gcm = GCMBlockCipher(AESEngine())
    ..init(
      false,
      AEADParameters(KeyParameter(key), 128, nonce, Uint8List(0)),
    );
  final input = Uint8List(ct.length + tag.length)
    ..setAll(0, ct)
    ..setAll(ct.length, tag);
  return gcm.process(input);
}

/// SHA-256 十六進位字串(對齊 server 的 sha256_plain)。
String sha256Hex(List<int> data) {
  final digest = SHA256Digest().process(Uint8List.fromList(data));
  return digest.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}
