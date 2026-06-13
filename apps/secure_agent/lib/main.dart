// Secure Agent — 防禦版 Agent App(M3)。
// 金鑰鎖進 Android Keystore (TEE/StrongBox),RSA-OAEP 解封裝於硬體內完成,
// 私鑰永不離開安全世界 → 同一支攻擊腳本竊取失敗。

import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'crypto/file_crypto.dart';
import 'services/keystore_service.dart';

void main() {
  runApp(const SecureAgentApp());
}

class SecureAgentApp extends StatelessWidget {
  const SecureAgentApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Secure Agent',
      theme: ThemeData(colorSchemeSeed: Colors.green, useMaterial3: true),
      home: const HomePage(),
    );
  }
}

class HomePage extends StatefulWidget {
  const HomePage({super.key});

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  final _keystore = KeystoreService();
  bool _ready = false;
  String? _error;
  bool _wasGenerated = false;
  String _publicKeyPem = '';
  KeystoreKeyInfo? _keyInfo;
  String _selfTest = '';
  String _decryptResult = '';
  bool? _hashOk;

  @override
  void initState() {
    super.initState();
    _bootstrap();
  }

  Future<void> _bootstrap() async {
    try {
      _wasGenerated = await _keystore.generateKey();
      _publicKeyPem = await _keystore.getPublicKeyPem();
      _keyInfo = await _keystore.getKeyInfo();
      // 公鑰可安全公開,存 shared_prefs 方便 server 取用(非機密)。
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString('rsa_public_key_pem', _publicKeyPem);
      if (kDebugMode) await _runSelfTest(); // 僅 debug 建置執行內建 TEE 解密自我測試
      await _seedVaults(prefs); // M3.5:建立決定性/隨機化兩個 vault 供攻擊對照
      await _enrollAttestation(prefs); // M4:生成帶 challenge 的 attestation 憑證鏈
      setState(() => _ready = true);
      if (kDebugMode) _runBenchmark(); // M5:UI 顯示後在背景跑效能矩陣(不阻塞)
    } catch (e) {
      setState(() => _error = '$e');
    }
  }

  /// 啟動自我測試:用「當下這把 Keystore 金鑰」即時做 RSA-OAEP round-trip
  /// (公鑰加密 → TEE 私鑰解密 → 比對),驗證 TEE 解密路徑與 MGF1-SHA256 設定。
  /// ⭐ 不依賴預先打包的 asset,故換任何裝置(模擬器/實機/RTL)都不會因「金鑰不符」而誤判失敗。
  Future<void> _runSelfTest() async {
    try {
      final probe = Uint8List.fromList(
          List<int>.generate(32, (i) => (i * 7 + 13) & 0xFF)); // 固定探針
      final wrapped = await _keystore.rsaOaepEncrypt(probe); // 公鑰 OAEP 加密
      final recovered = await _keystore.rsaOaepDecrypt(wrapped); // TEE 私鑰解密
      final ok = _bytesEqual(recovered, probe);
      _selfTest = ok
          ? '✅ TEE 解密自我測試通過(OAEP MGF1-SHA256 round-trip)'
          : '❌ 自我測試:round-trip 結果不符';
      // ignore: avoid_print
      print('SELFTEST_RESULT: ${ok ? "PASS" : "FAIL"} (TEE OAEP round-trip)');
    } catch (e) {
      _selfTest = '❌ 自我測試失敗:$e';
      // ignore: avoid_print
      print('SELFTEST_RESULT: ERROR $e');
    }
  }

  bool _bytesEqual(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  /// M3.5:用「決定性」與「隨機化」兩把 Keystore 金鑰各加密同一組 vault,
  /// 寫入 SharedPreferences 供攻擊腳本(run-as 只讀)做相等性洩漏對照。
  /// 樣本刻意含密碼重用(hunter2 / p@ssw0rd 各出現兩次以上)。
  static const Map<String, String> _sampleVault = {
    'gmail.com': 'hunter2',
    'facebook.com': 'p@ssw0rd',
    'ptt.cc': 'hunter2', // 與 gmail 重用
    'github.com': 'S3cure!Rand0m#9', // 唯一強密碼
    'bank.com': 'hunter2', // 與 gmail 重用
    'twitter.com': 'p@ssw0rd', // 與 facebook 重用
  };

  Future<void> _seedVaults(SharedPreferences prefs) async {
    try {
      final vuln = await _keystore.seedVault(true, _sampleVault); // 決定性(漏洞)
      final secure = await _keystore.seedVault(false, _sampleVault); // 隨機化(正解)
      await prefs.setString('vault_vuln', json.encode(vuln));
      await prefs.setString('vault_secure', json.encode(secure));
      // ignore: avoid_print
      print('VAULT_SEEDED: vuln=${vuln.length} secure=${secure.length}');
    } catch (e) {
      // ignore: avoid_print
      print('VAULT_SEED_ERROR: $e');
    }
  }

  /// M4:用固定 challenge(模擬 server nonce)生成 attestation 憑證鏈,
  /// 以 JSON(base64 DER 清單)存入 SharedPreferences 供驗證方(Python)讀取。
  /// 真實流程中 challenge 由 server 即時下發;此處固定以利離線驗證。
  static const String _attestChallenge = 'keystore-poc-m4-challenge';

  Future<void> _enrollAttestation(SharedPreferences prefs) async {
    try {
      final chain = await _keystore.generateAttestedKey(
          Uint8List.fromList(utf8.encode(_attestChallenge)));
      final b64Chain = chain.map(base64.encode).toList();
      await prefs.setString('attest_chain', json.encode(b64Chain));
      // ignore: avoid_print
      print('ATTEST_CHAIN: len=${chain.length}');
    } catch (e) {
      // ignore: avoid_print
      print('ATTEST_ERROR: $e');
    }
  }

  /// M5:背景跑效能矩陣(軟體 vs TEE 金鑰),完成後印出 CSV 路徑供 adb 拉取。
  Future<void> _runBenchmark() async {
    try {
      final path = await _keystore.runBenchmark();
      // ignore: avoid_print
      print('BENCH_DONE: $path');
    } catch (e) {
      // ignore: avoid_print
      print('BENCH_ERROR: $e');
    }
  }

  Future<void> _pickAndDecrypt() async {
    final picked = await FilePicker.pickFiles(withData: true);
    if (picked == null || picked.files.single.bytes == null) return;
    try {
      final blob = json.decode(utf8.decode(picked.files.single.bytes!))
          as Map<String, dynamic>;
      // 1) 在 TEE 內以 Keystore 私鑰解封裝 AES 金鑰(私鑰不出硬體)
      final aesKey =
          await _keystore.rsaOaepDecrypt(base64.decode(blob['enc_key']));
      // 2) Dart 端以解出的 AES 金鑰做 AES-GCM 檔案解密
      final plain = aesGcmDecrypt(
        key: aesKey,
        nonce: base64.decode(blob['nonce']),
        ct: base64.decode(blob['ct']),
        tag: base64.decode(blob['tag']),
      );
      final got = sha256Hex(plain);
      final want = blob['sha256_plain'] as String?;
      setState(() {
        _hashOk = want == null ? null : got == want;
        final verdict = _hashOk == true
            ? '雜湊相符 ✔'
            : _hashOk == false
                ? '雜湊不符 ✘'
                : '(無原檔雜湊可比對)';
        _decryptResult = '✅ 解密成功(${plain.length} bytes,RSA 解封裝於 TEE 內完成)\n'
            '還原 SHA-256: $got\n$verdict\n--- 內容預覽 ---\n${_preview(plain)}';
      });
    } catch (e) {
      setState(() {
        _hashOk = false;
        _decryptResult = '❌ 解密失敗:$e';
      });
    }
  }

  String _preview(Uint8List bytes) {
    try {
      final s = utf8.decode(bytes);
      return s.length > 500 ? '${s.substring(0, 500)}…' : s;
    } catch (_) {
      return '(二進位內容,略)';
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('🟢 Secure Agent'),
        backgroundColor: Colors.green.shade100,
      ),
      body: _error != null
          ? Center(child: Padding(
              padding: const EdgeInsets.all(24),
              child: Text('初始化失敗:$_error')))
          : !_ready
              ? const Center(child: CircularProgressIndicator())
              : _buildBody(),
    );
  }

  Widget _buildBody() {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        _keyStatusCard(),
        if (_selfTest.isNotEmpty) ...[
          const SizedBox(height: 8),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: _selfTest.startsWith('✅')
                  ? Colors.green.shade100
                  : Colors.red.shade100,
              borderRadius: BorderRadius.circular(8),
            ),
            child: Text(_selfTest, style: const TextStyle(fontSize: 12)),
          ),
        ],
        const SizedBox(height: 16),
        _publicKeyCard(),
        const SizedBox(height: 16),
        _decryptCard(),
      ],
    );
  }

  Widget _keyStatusCard() {
    final info = _keyInfo!;
    return Card(
      color: Colors.green.shade50,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: const [
              Icon(Icons.verified_user, color: Colors.green),
              SizedBox(width: 8),
              Text('金鑰儲存狀態',
                  style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
            ]),
            const SizedBox(height: 12),
            _kv('金鑰類型', 'RSA-2048 傳輸金鑰'),
            _kv('儲存位置', 'Android Keystore(硬體保護)'),
            _kv('保護等級', info.securityLevel),
            _kv('硬體內', info.insideSecureHardware ? '✅ 是' : '⚠️ 否(模擬器多為軟體模擬)'),
            _kv('可匯出', '❌ 否(私鑰不離開安全世界)'),
            _kv('本次啟動', _wasGenerated ? '於 Keystore 新建金鑰' : '沿用既有 Keystore 金鑰'),
          ],
        ),
      ),
    );
  }

  Widget _publicKeyCard() {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              const Expanded(
                child: Text('公鑰 (SPKI PEM) — 交給 Server 加密用',
                    style: TextStyle(fontWeight: FontWeight.bold)),
              ),
              IconButton(
                tooltip: '複製公鑰',
                icon: const Icon(Icons.copy),
                onPressed: () async {
                  await Clipboard.setData(ClipboardData(text: _publicKeyPem));
                  if (mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(content: Text('已複製公鑰 PEM')));
                  }
                },
              ),
            ]),
            const SizedBox(height: 8),
            SelectableText(_publicKeyPem,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 11)),
          ],
        ),
      ),
    );
  }

  Widget _decryptCard() {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('接收並解密檔案 (intercepted.enc)',
                style: TextStyle(fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            FilledButton.icon(
              onPressed: _pickAndDecrypt,
              icon: const Icon(Icons.lock_open),
              label: const Text('選擇 .enc 檔(RSA 解封裝於 TEE 內)'),
            ),
            if (_decryptResult.isNotEmpty) ...[
              const SizedBox(height: 12),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                color: _hashOk == false
                    ? Colors.red.shade50
                    : Colors.green.shade50,
                child: SelectableText(_decryptResult,
                    style:
                        const TextStyle(fontFamily: 'monospace', fontSize: 12)),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _kv(String k, String v) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 2),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SizedBox(width: 90, child: Text('$k:')),
            Expanded(
                child: Text(v,
                    style: const TextStyle(fontWeight: FontWeight.w500))),
          ],
        ),
      );
}
