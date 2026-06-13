// agent_crypto.dart — 與 server/crypto_contract.py 對齊的混合加密實作。
//
// 契約(必須與 Python 端一致):
//   - 私鑰 PEM:PKCS#8 (-----BEGIN PRIVATE KEY-----)
//   - 公鑰 PEM:SPKI   (-----BEGIN PUBLIC KEY-----)
//   - 封裝:RSA-OAEP,hash=SHA-256,MGF1=SHA-256
//   - 檔案:AES-256-GCM(12-byte nonce、16-byte tag)
//
// ⚠️ 本檔刻意把 RSA 私鑰以軟體方式持有/匯出,是「脆弱 App」的核心反模式。

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:pointycastle/api.dart';
import 'package:pointycastle/asymmetric/api.dart';
import 'package:pointycastle/asymmetric/oaep.dart';
import 'package:pointycastle/asymmetric/rsa.dart';
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/block/modes/gcm.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/key_generators/api.dart';
import 'package:pointycastle/key_generators/rsa_key_generator.dart';
import 'package:pointycastle/random/fortuna_random.dart';

const String _rsaEncryptionOid = '1.2.840.113549.1.1.1';

// ---------------------------------------------------------------------------
// 金鑰生成
// ---------------------------------------------------------------------------

SecureRandom _secureRandom() {
  final fr = FortunaRandom();
  final seedSrc = Random.secure();
  final seed = Uint8List.fromList(
      List<int>.generate(32, (_) => seedSrc.nextInt(256)));
  fr.seed(KeyParameter(seed));
  return fr;
}

AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey> generateRsaKeyPair() {
  final gen = RSAKeyGenerator()
    ..init(ParametersWithRandom(
      RSAKeyGeneratorParameters(BigInt.parse('65537'), 2048, 64),
      _secureRandom(),
    ));
  final pair = gen.generateKeyPair();
  return AsymmetricKeyPair(pair.publicKey, pair.privateKey);
}

// ---------------------------------------------------------------------------
// 編碼:RSAPrivateKey → PKCS#8 PEM / RSAPublicKey → SPKI PEM
// ---------------------------------------------------------------------------

Uint8List _rsaPrivateKeyDer(RSAPrivateKey k) {
  final n = k.modulus!;
  final e = k.publicExponent!;
  final d = k.privateExponent!;
  final p = k.p!;
  final q = k.q!;
  final exp1 = d % (p - BigInt.one);
  final exp2 = d % (q - BigInt.one);
  final coeff = q.modInverse(p);
  final seq = ASN1Sequence()
    ..add(ASN1Integer(BigInt.zero)) // version
    ..add(ASN1Integer(n))
    ..add(ASN1Integer(e))
    ..add(ASN1Integer(d))
    ..add(ASN1Integer(p))
    ..add(ASN1Integer(q))
    ..add(ASN1Integer(exp1))
    ..add(ASN1Integer(exp2))
    ..add(ASN1Integer(coeff));
  return seq.encodedBytes;
}

ASN1Sequence _rsaAlgId() => ASN1Sequence()
  ..add(ASN1ObjectIdentifier.fromComponentString(_rsaEncryptionOid))
  ..add(ASN1Null());

String encodePrivateKeyToPkcs8Pem(RSAPrivateKey k) {
  final pkcs8 = ASN1Sequence()
    ..add(ASN1Integer(BigInt.zero)) // version
    ..add(_rsaAlgId())
    ..add(ASN1OctetString(_rsaPrivateKeyDer(k)));
  return _pem(pkcs8.encodedBytes, 'PRIVATE KEY');
}

String encodePublicKeyToSpkiPem(RSAPublicKey k) {
  final rsaPub = ASN1Sequence()
    ..add(ASN1Integer(k.modulus!))
    ..add(ASN1Integer(k.publicExponent!));
  final spki = ASN1Sequence()
    ..add(_rsaAlgId())
    ..add(ASN1BitString(rsaPub.encodedBytes));
  return _pem(spki.encodedBytes, 'PUBLIC KEY');
}

// ---------------------------------------------------------------------------
// 解碼:PKCS#8 PEM → RSAPrivateKey(App 重啟後從 SharedPreferences 載回)
// ---------------------------------------------------------------------------

RSAPrivateKey parsePrivateKeyFromPkcs8Pem(String pem) {
  final der = _derFromPem(pem);
  final top = ASN1Parser(der).nextObject() as ASN1Sequence;
  final privOctets = (top.elements[2] as ASN1OctetString).octets;
  final pkcs1 = ASN1Parser(privOctets).nextObject() as ASN1Sequence;
  final n = (pkcs1.elements[1] as ASN1Integer).valueAsBigInteger;
  final d = (pkcs1.elements[3] as ASN1Integer).valueAsBigInteger;
  final p = (pkcs1.elements[4] as ASN1Integer).valueAsBigInteger;
  final q = (pkcs1.elements[5] as ASN1Integer).valueAsBigInteger;
  return RSAPrivateKey(n, d, p, q);
}

// ---------------------------------------------------------------------------
// 混合解密:intercepted.enc(JSON dict)+ 私鑰 → 明文
// ---------------------------------------------------------------------------

Uint8List hybridDecrypt(Map<String, dynamic> blob, RSAPrivateKey priv) {
  final encKey = base64.decode(blob['enc_key'] as String);
  final nonce = base64.decode(blob['nonce'] as String);
  final ct = base64.decode(blob['ct'] as String);
  final tag = base64.decode(blob['tag'] as String);

  // 1) RSA-OAEP-SHA256 解出 AES 金鑰
  final oaep = OAEPEncoding.withSHA256(RSAEngine())
    ..init(false, PrivateKeyParameter<RSAPrivateKey>(priv));
  final aesKey = oaep.process(Uint8List.fromList(encKey));

  // 2) AES-256-GCM 解密(pointycastle 期望 ct||tag)
  final gcm = GCMBlockCipher(AESEngine())
    ..init(
      false,
      AEADParameters(
          KeyParameter(aesKey), 128, nonce, Uint8List(0)),
    );
  final input = Uint8List(ct.length + tag.length)
    ..setAll(0, ct)
    ..setAll(ct.length, tag);
  return gcm.process(input);
}

/// SHA-256 十六進位字串(對齊 server 的 sha256_plain,供解密後驗證還原)。
String sha256Hex(List<int> data) {
  final digest = SHA256Digest().process(Uint8List.fromList(data));
  return digest.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}

// ---------------------------------------------------------------------------
// PEM helpers
// ---------------------------------------------------------------------------

String _pem(Uint8List der, String label) {
  final b64 = base64.encode(der);
  final lines = <String>[];
  for (var i = 0; i < b64.length; i += 64) {
    lines.add(b64.substring(i, min(i + 64, b64.length)));
  }
  return '-----BEGIN $label-----\n${lines.join('\n')}\n-----END $label-----';
}

Uint8List _derFromPem(String pem) {
  final b64 = pem
      .split('\n')
      .map((l) => l.trim()) // 去除 CR/空白,避免 CRLF 夾帶 \r 導致 base64 失敗
      .where((l) => l.isNotEmpty && !l.startsWith('-----'))
      .join();
  return base64.decode(b64);
}
