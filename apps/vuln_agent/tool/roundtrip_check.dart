// ignore_for_file: avoid_print
// roundtrip_check.dart — M1 跨端契約驗證(免裝置,純 Dart VM)。
//
// 流程:
//   1. Dart 生成 RSA 金鑰對,匯出 PKCS#8 私鑰 PEM 與 SPKI 公鑰 PEM
//   2. Python encrypt_file.py 用該公鑰把明文做混合加密 → intercepted.enc
//   3a. Dart 用私鑰解密 → 比對明文 / SHA-256(= App 收檔路徑)
//   3b. Python decrypt_file.py 用 Dart 匯出的私鑰 PEM 解密(= 攻擊路徑,
//       驗證 Python cryptography 能讀 Dart 的 PKCS#8 PEM)
//
// 執行:dart run tool/roundtrip_check.dart
import 'dart:convert';
import 'dart:io';

import 'package:vuln_agent/crypto/agent_crypto.dart';

Future<void> main() async {
  final tmp = Directory.systemTemp.createTempSync('m1_roundtrip_');
  final serverDir = _resolveServerDir();
  var failures = 0;

  try {
    // 1) Dart 生成金鑰並匯出
    final pair = generateRsaKeyPair();
    final pubPem = encodePublicKeyToSpkiPem(pair.publicKey);
    final privPem = encodePrivateKeyToPkcs8Pem(pair.privateKey);
    final pubFile = File('${tmp.path}/pub.pem')..writeAsStringSync(pubPem);
    final privFile = File('${tmp.path}/priv.pem')..writeAsStringSync(privPem);

    const message = 'Top secret transfer payload — 機密檔案內容 123';
    final plainFile = File('${tmp.path}/plain.txt')
      ..writeAsStringSync(message);
    final encFile = '${tmp.path}/intercepted.enc';

    // 2) Python 用 Dart 匯出的公鑰加密
    final enc = await Process.run(
      'python',
      ['encrypt_file.py', '--pubkey', pubFile.path, '--infile',
        plainFile.path, '--out', encFile],
      workingDirectory: serverDir,
    );
    if (enc.exitCode != 0) {
      stderr.writeln('[FAIL] python encrypt_file.py:\n${enc.stderr}');
      exit(1);
    }
    print('[1/3] Python 已用 Dart 公鑰加密 → intercepted.enc');

    // 3a) Dart 解密(App 收檔路徑)
    final blob =
        json.decode(File(encFile).readAsStringSync()) as Map<String, dynamic>;
    final recovered = hybridDecrypt(blob, pair.privateKey);
    final recoveredStr = utf8.decode(recovered);
    if (recoveredStr == message &&
        sha256Hex(recovered) == blob['sha256_plain']) {
      print('[2/3] ✅ Dart 解密成功且 SHA-256 相符(App 收檔路徑 OK)');
    } else {
      print('[2/3] ❌ Dart 解密結果不符');
      failures++;
    }

    // 3b) Python 用 Dart 私鑰 PEM 解密(攻擊路徑)
    final recOut = '${tmp.path}/py_recovered.bin';
    final dec = await Process.run(
      'python',
      ['decrypt_file.py', '--priv', privFile.path, '--enc', encFile,
        '--out', recOut],
      workingDirectory: _resolveAttackDir(),
    );
    if (dec.exitCode == 0 &&
        File(recOut).readAsStringSync() == message) {
      print('[3/3] ✅ Python 用 Dart 的 PKCS#8 私鑰解密成功(攻擊路徑 OK)');
    } else {
      print('[3/3] ❌ Python 解密失敗:\n${dec.stdout}${dec.stderr}');
      failures++;
    }

    print(failures == 0
        ? '\n🎉 M1 契約驗證全數通過:Dart ⇄ Python 加解密一致。'
        : '\n⚠️ 有 $failures 項未通過,需檢查參數對齊。');
    exit(failures == 0 ? 0 : 1);
  } finally {
    tmp.deleteSync(recursive: true);
  }
}

String _resolveServerDir() => _resolve('server');
String _resolveAttackDir() => _resolve('attack');

// 從 apps/vuln_agent 往上找到 keystore-poc/<sub>
String _resolve(String sub) {
  var dir = Directory.current;
  for (var i = 0; i < 5; i++) {
    final candidate = Directory('${dir.path}/$sub');
    if (candidate.existsSync() &&
        File('${dir.path}/$sub/crypto_contract.py').existsSync()) {
      return candidate.path;
    }
    final up = Directory('${dir.path}/../$sub');
    if (File('${up.path}/crypto_contract.py').existsSync()) {
      return up.path;
    }
    dir = dir.parent;
  }
  // 後備:相對 apps/vuln_agent 的固定路徑
  return '../../$sub';
}
