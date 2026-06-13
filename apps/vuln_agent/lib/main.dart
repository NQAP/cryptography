// Vuln Agent — 脆弱版 Agent App(M1)。
// 展示「私鑰存於軟體層 (SharedPreferences)」的反模式,作為攻擊重現標的。

import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'crypto/agent_crypto.dart';
import 'services/key_store.dart';

void main() {
  runApp(const VulnAgentApp());
}

class VulnAgentApp extends StatelessWidget {
  const VulnAgentApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Vuln Agent',
      theme: ThemeData(
        colorSchemeSeed: Colors.red,
        useMaterial3: true,
      ),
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
  final _store = VulnerableKeyStore();
  bool _ready = false;
  String? _error;
  String _decryptResult = '';
  bool? _hashOk;

  @override
  void initState() {
    super.initState();
    _bootstrap();
  }

  Future<void> _bootstrap() async {
    try {
      await _store.init();
      setState(() => _ready = true);
    } catch (e) {
      setState(() => _error = '$e');
    }
  }

  Future<void> _pickAndDecrypt() async {
    final picked = await FilePicker.pickFiles(withData: true);
    if (picked == null || picked.files.single.bytes == null) return;
    try {
      final jsonStr = utf8.decode(picked.files.single.bytes!);
      final blob = json.decode(jsonStr) as Map<String, dynamic>;
      final plain = _store.decryptInterceptedFile(blob);
      final got = sha256Hex(plain);
      final want = blob['sha256_plain'] as String?;
      setState(() {
        _hashOk = want == null ? null : got == want;
        final preview = _previewText(plain);
        final verdict = _hashOk == true
            ? '雜湊相符 ✔'
            : _hashOk == false
                ? '雜湊不符 ✘'
                : '(無原檔雜湊可比對)';
        _decryptResult = '✅ 解密成功(${plain.length} bytes)\n'
            '還原 SHA-256: $got\n'
            '$verdict\n'
            '--- 內容預覽 ---\n$preview';
      });
    } catch (e) {
      setState(() {
        _hashOk = false;
        _decryptResult = '❌ 解密失敗:$e';
      });
    }
  }

  String _previewText(List<int> bytes) {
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
        title: const Text('🔴 Vuln Agent'),
        backgroundColor: Colors.red.shade100,
      ),
      body: _error != null
          ? Center(child: Text('初始化失敗:$_error'))
          : !_ready
              ? const Center(child: CircularProgressIndicator())
              : _buildBody(),
    );
  }

  Widget _buildBody() {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        _vulnerabilityCard(),
        const SizedBox(height: 16),
        _publicKeyCard(),
        const SizedBox(height: 16),
        _decryptCard(),
      ],
    );
  }

  Widget _vulnerabilityCard() {
    return Card(
      color: Colors.red.shade50,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: const [
              Icon(Icons.warning_amber, color: Colors.red),
              SizedBox(width: 8),
              Text('金鑰儲存狀態',
                  style:
                      TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
            ]),
            const SizedBox(height: 12),
            _kv('金鑰類型', 'RSA-2048 傳輸私鑰'),
            _kv('儲存位置', _store.storageLocation),
            _kv('硬體保護', '❌ 無(軟體層,可被特權存取讀出)'),
            _kv('本次啟動',
                _store.wasGeneratedThisLaunch ? '新生成並寫入軟體層' : '從軟體層載回'),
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
            Row(
              children: [
                const Expanded(
                  child: Text('公鑰 (SPKI PEM) — 交給 Server 加密用',
                      style: TextStyle(fontWeight: FontWeight.bold)),
                ),
                IconButton(
                  tooltip: '複製公鑰',
                  icon: const Icon(Icons.copy),
                  onPressed: () async {
                    await Clipboard.setData(
                        ClipboardData(text: _store.publicKeyPem));
                    if (mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                          const SnackBar(content: Text('已複製公鑰 PEM')));
                    }
                  },
                ),
              ],
            ),
            const SizedBox(height: 8),
            SelectableText(
              _store.publicKeyPem,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 11),
            ),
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
              label: const Text('選擇 .enc 檔並用本地私鑰解密'),
            ),
            if (_decryptResult.isNotEmpty) ...[
              const SizedBox(height: 12),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                color: _hashOk == false
                    ? Colors.red.shade50
                    : Colors.green.shade50,
                child: SelectableText(
                  _decryptResult,
                  style:
                      const TextStyle(fontFamily: 'monospace', fontSize: 12),
                ),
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
