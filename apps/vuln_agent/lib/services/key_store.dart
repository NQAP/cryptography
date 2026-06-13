// key_store.dart — 脆弱金鑰儲存(刻意的反模式)。
//
// 弱點重點:RSA 私鑰以「明文 PKCS#8 PEM」存於 SharedPreferences(軟體層)。
// 任何取得特權本機存取(root / run-as)者皆可直接讀出 → 對應 KeyDroid 論點。

import 'package:pointycastle/asymmetric/api.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../crypto/agent_crypto.dart';

class VulnerableKeyStore {
  // 注意:shared_preferences 在 Android 端會自動加上 "flutter." 前綴,
  // 故實際落於 FlutterSharedPreferences.xml 的鍵名為 flutter.rsa_private_key_pem。
  static const _privPemKey = 'rsa_private_key_pem';
  static const _pubPemKey = 'rsa_public_key_pem';

  late final SharedPreferences _prefs;
  late RSAPrivateKey _privateKey;
  late String _publicKeyPem;
  bool _wasGenerated = false;

  String get publicKeyPem => _publicKeyPem;
  RSAPrivateKey get privateKey => _privateKey;

  /// 金鑰存放位置(供 UI 顯示弱點)。
  String get storageLocation => '軟體層 (SharedPreferences,明文)';

  /// 本次啟動是否「新生成」金鑰(true)或「從軟體層載回」(false)。
  bool get wasGeneratedThisLaunch => _wasGenerated;

  Future<void> init() async {
    _prefs = await SharedPreferences.getInstance();
    final existingPriv = _prefs.getString(_privPemKey);
    if (existingPriv != null) {
      _privateKey = parsePrivateKeyFromPkcs8Pem(existingPriv);
      _publicKeyPem = _prefs.getString(_pubPemKey) ?? '';
      _wasGenerated = false;
    } else {
      final pair = generateRsaKeyPair();
      _privateKey = pair.privateKey;
      _publicKeyPem = encodePublicKeyToSpkiPem(pair.publicKey);
      // ⚠️ 脆弱點:私鑰明文寫入軟體層
      await _prefs.setString(
          _privPemKey, encodePrivateKeyToPkcs8Pem(pair.privateKey));
      await _prefs.setString(_pubPemKey, _publicKeyPem);
      _wasGenerated = true;
    }
  }

  /// 用本地私鑰解密 server 送來的 intercepted.enc(證明私鑰有效)。
  List<int> decryptInterceptedFile(Map<String, dynamic> blob) =>
      hybridDecrypt(blob, _privateKey);
}
