// keystore_decrypt_test.dart — 在「真實裝置」上驗證 TEE 解密路徑(M3 / AC-5.1,5.3)。
//
// 重點驗證:Android Keystore 的 RSA-OAEP 必須與 Python(MGF1-SHA256)一致,
// 否則解密失敗。本測試用 server 以 secure_agent 的 Keystore 公鑰加密的 asset,
// 在裝置上呼叫 Keystore 私鑰解封裝 + AES-GCM,確認還原正確。
//
// 執行:flutter test integration_test/keystore_decrypt_test.dart -d <device>

import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:secure_agent/crypto/file_crypto.dart';
import 'package:secure_agent/services/keystore_service.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  final keystore = KeystoreService();

  testWidgets('TEE 解密 server 加密的檔案 → 還原與雜湊相符', (tester) async {
    // 確保金鑰存在(沿用 App 已建立的 Keystore 金鑰)
    await keystore.generateKey();
    expect(await keystore.hasKey(), isTrue);

    final info = await keystore.getKeyInfo();
    // 私鑰不可匯出(防禦核心不變量)
    expect(info.exportable, isFalse);
    // ignore: avoid_print
    print('[keyInfo] securityLevel=${info.securityLevel} '
        'insideSecureHardware=${info.insideSecureHardware}');

    // 載入 server 以 Keystore 公鑰加密的測試檔
    final blob = json.decode(
            await rootBundle.loadString('assets/test_intercepted.enc'))
        as Map<String, dynamic>;
    final expectedPlain =
        await rootBundle.loadString('assets/test_plain.txt');

    // 1) 在 TEE 內 RSA-OAEP-SHA256 解封裝 AES 金鑰(關鍵:MGF1 須一致)
    final aesKey =
        await keystore.rsaOaepDecrypt(base64.decode(blob['enc_key']));
    // 2) AES-GCM 解密檔案
    final plain = aesGcmDecrypt(
      key: aesKey,
      nonce: base64.decode(blob['nonce']),
      ct: base64.decode(blob['ct']),
      tag: base64.decode(blob['tag']),
    );

    expect(utf8.decode(plain), equals(expectedPlain));
    expect(sha256Hex(plain), equals(blob['sha256_plain']));
  });
}
