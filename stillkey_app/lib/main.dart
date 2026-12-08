import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';

const _ink = Color(0xFF0C1110);
const _panel = Color(0xFF151D19);
const _lime = Color(0xFFC3F46B);
const _muted = Color(0xFFA3AFA8);

void main() => runApp(const StillkeyApp());

class StillkeyApp extends StatelessWidget {
  const StillkeyApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Stillkey',
    debugShowCheckedModeBanner: false,
    theme: ThemeData(
      brightness: Brightness.dark,
      scaffoldBackgroundColor: _ink,
      colorScheme: const ColorScheme.dark(
        primary: _lime,
        surface: _panel,
        onPrimary: _ink,
      ),
      useMaterial3: true,
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: _panel,
        hintStyle: const TextStyle(color: _muted),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: Color(0xFF29352E)),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: Color(0xFF29352E)),
        ),
      ),
    ),
    home: const VaultHome(),
  );
}

class LoginEntry {
  const LoginEntry({
    required this.id,
    required this.title,
    required this.username,
    required this.password,
    required this.website,
    required this.notes,
  });

  final String id;
  final String title;
  final String username;
  final String password;
  final String website;
  final String notes;

  Map<String, String> toJson() => {
    'id': id,
    'title': title,
    'username': username,
    'password': password,
    'website': website,
    'notes': notes,
  };

  factory LoginEntry.fromJson(Map<String, dynamic> json) => LoginEntry(
    id: json['id'] as String,
    title: json['title'] as String? ?? '',
    username: json['username'] as String? ?? '',
    password: json['password'] as String? ?? '',
    website: json['website'] as String? ?? '',
    notes: json['notes'] as String? ?? '',
  );
}

class VaultCrypto {
  static const _storage = FlutterSecureStorage();
  static const _autofillChannel = MethodChannel(
    'in.co.makelifeeasy.stillkey/autofill',
  );
  static const _biometricStorage = FlutterSecureStorage(
    iOptions: IOSOptions(
      accessibility: KeychainAccessibility.unlocked_this_device,
      accessControlFlags: [AccessControlFlag.biometryCurrentSet],
    ),
    mOptions: MacOsOptions(
      accessibility: KeychainAccessibility.unlocked_this_device,
      accessControlFlags: [AccessControlFlag.biometryCurrentSet],
    ),
    aOptions: AndroidOptions.biometric(
      enforceBiometrics: true,
      requireBiometricsPerOperation: true,
      biometricPromptTitle: 'Unlock Stillkey',
    ),
  );
  static const _vaultKey = 'stillkey.encryptedVault.v1';
  static const _cachedKey = 'stillkey.biometricKey.v1';
  static const _biometricFlag = 'stillkey.biometricEnabled.v1';
  static const _legacyIterations = 310000;
  static const _iterations = 600000;
  static final _cipher = AesGcm.with256bits();
  SecretKey? _key;
  List<int>? _salt;

  Future<bool> get exists async => await _storage.read(key: _vaultKey) != null;
  Future<bool> get hasBiometricKey async =>
      await _storage.read(key: _biometricFlag) == 'true';
  bool get isUnlocked => _key != null;

  Uint8List _randomBytes(int length) {
    final random = Random.secure();
    return Uint8List.fromList(
      List<int>.generate(length, (_) => random.nextInt(256)),
    );
  }

  Future<SecretKey> _derive(
    String password,
    List<int> salt, {
    int iterations = _iterations,
  }) => Pbkdf2(
    macAlgorithm: Hmac.sha256(),
    iterations: iterations,
    bits: 256,
  ).deriveKey(secretKey: SecretKey(utf8.encode(password)), nonce: salt);

  Future<void> create(String password) async {
    final salt = _randomBytes(16);
    _salt = salt;
    _key = await _derive(password, salt);
    await _save(const []);
  }

  Future<List<LoginEntry>> unlock(String password) async {
    final raw = await _storage.read(key: _vaultKey);
    if (raw == null) throw StateError('No vault has been created yet.');
    final data = jsonDecode(raw) as Map<String, dynamic>;
    final salt = base64Decode(data['salt'] as String);
    final kdf =
        data['kdf'] as String? ?? 'PBKDF2-HMAC-SHA256-$_legacyIterations';
    final iterations = switch (kdf) {
      'PBKDF2-HMAC-SHA256-$_legacyIterations' => _legacyIterations,
      'PBKDF2-HMAC-SHA256-$_iterations' => _iterations,
      _ => throw StateError(
        'This vault uses an unsupported key derivation format.',
      ),
    };
    _salt = salt;
    final key = await _derive(password, salt, iterations: iterations);
    final box = SecretBox(
      base64Decode(data['ciphertext'] as String),
      nonce: base64Decode(data['nonce'] as String),
      mac: Mac(base64Decode(data['mac'] as String)),
    );
    try {
      final clear = await _cipher.decrypt(box, secretKey: key);
      final rows = jsonDecode(utf8.decode(clear)) as List<dynamic>;
      final entries = rows
          .map((row) => LoginEntry.fromJson(row as Map<String, dynamic>))
          .toList();
      if (iterations < _iterations) {
        // Upgrade legacy v1 vaults after a successful unlock. Remove the old
        // biometric key so it cannot be mistaken for the newly derived key.
        await disableBiometrics();
        _salt = _randomBytes(16);
        _key = await _derive(password, _salt!);
        await _save(entries, rekey: true);
      } else {
        _key = key;
      }
      return entries;
    } on SecretBoxAuthenticationError {
      throw StateError('That master password did not unlock this vault.');
    }
  }

  Future<List<LoginEntry>> unlockWithBiometrics() async {
    final rawKey = await _biometricStorage.read(key: _cachedKey);
    final raw = await _storage.read(key: _vaultKey);
    if (rawKey == null || raw == null) {
      throw StateError('Biometric unlock is not set up.');
    }
    final data = jsonDecode(raw) as Map<String, dynamic>;
    final key = SecretKey(base64Decode(rawKey));
    final box = SecretBox(
      base64Decode(data['ciphertext'] as String),
      nonce: base64Decode(data['nonce'] as String),
      mac: Mac(base64Decode(data['mac'] as String)),
    );
    final clear = await _cipher.decrypt(box, secretKey: key);
    _key = key;
    final rows = jsonDecode(utf8.decode(clear)) as List<dynamic>;
    return rows
        .map((row) => LoginEntry.fromJson(row as Map<String, dynamic>))
        .toList();
  }

  Future<void> enableBiometrics() async {
    final key = _key;
    if (key == null) return;
    final bytes = await key.extractBytes();
    await _biometricStorage.write(key: _cachedKey, value: base64Encode(bytes));
    await _storage.write(key: _biometricFlag, value: 'true');
  }

  Future<void> disableBiometrics() async {
    await _biometricStorage.delete(key: _cachedKey);
    await _storage.delete(key: _biometricFlag);
  }

  Future<void> prepareAutofill() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    final envelope = await _storage.read(key: _vaultKey);
    if (envelope != null) {
      await _autofillChannel.invokeMethod<void>('writeEncryptedVault', {
        'envelope': envelope,
      });
    }
  }

  Future<void> save(List<LoginEntry> entries) async {
    if (_key == null) throw StateError('Unlock the vault to save changes.');
    await _save(entries);
  }

  Future<void> _save(List<LoginEntry> entries, {bool rekey = false}) async {
    final key = _key;
    if (key == null) throw StateError('The vault is locked.');
    final old = await _storage.read(key: _vaultKey);
    final salt = old == null || rekey
        ? (_salt ?? (throw StateError('Missing vault salt.')))
        : base64Decode(
            (jsonDecode(old) as Map<String, dynamic>)['salt'] as String,
          );
    final box = await _cipher.encrypt(
      utf8.encode(jsonEncode(entries.map((entry) => entry.toJson()).toList())),
      secretKey: key,
    );
    final envelope = jsonEncode({
      'version': 2,
      'kdf': 'PBKDF2-HMAC-SHA256-$_iterations',
      'cipher': 'AES-256-GCM',
      'salt': base64Encode(salt),
      'nonce': base64Encode(box.nonce),
      'ciphertext': base64Encode(box.cipherText),
      'mac': base64Encode(box.mac.bytes),
    });
    await _storage.write(key: _vaultKey, value: envelope);
    if (!kIsWeb && defaultTargetPlatform == TargetPlatform.android) {
      await _autofillChannel.invokeMethod<void>('writeEncryptedVault', {
        'envelope': envelope,
      });
    }
  }

  void lock() => _key = null;
}

class VaultHome extends StatefulWidget {
  const VaultHome({super.key});

  @override
  State<VaultHome> createState() => _VaultHomeState();
}

class _VaultHomeState extends State<VaultHome> with WidgetsBindingObserver {
  final _vault = VaultCrypto();
  final _auth = LocalAuthentication();
  final _search = TextEditingController();
  List<LoginEntry> _entries = [];
  bool _ready = false;
  bool _hasVault = false;
  bool _biometricEnabled = false;
  bool _busy = false;
  bool _hidePasswords = true;
  String _filter = '';
  bool get _biometricsSupported =>
      !kIsWeb &&
      const {
        TargetPlatform.android,
        TargetPlatform.iOS,
        TargetPlatform.macOS,
        TargetPlatform.windows,
      }.contains(defaultTargetPlatform);

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _initialize();
  }

  Future<void> _initialize() async {
    final exists = await _vault.exists;
    final biometric = _biometricsSupported
        ? await _vault.hasBiometricKey
        : false;
    if (!mounted) return;
    setState(() {
      _hasVault = exists;
      _biometricEnabled = biometric;
      _ready = true;
    });
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused && _vault.isUnlocked) {
      _vault.lock();
      if (mounted) setState(() => _entries = []);
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _search.dispose();
    super.dispose();
  }

  Future<void> _run(Future<void> Function() action) async {
    setState(() => _busy = true);
    try {
      await action();
    } catch (error) {
      if (mounted) _message(error.toString().replaceFirst('Bad state: ', ''));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _message(String text) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  Future<void> _unlock(String password) async {
    await _run(() async {
      final entries = _hasVault
          ? await _vault.unlock(password)
          : <LoginEntry>[];
      if (!_hasVault) await _vault.create(password);
      await _vault.prepareAutofill();
      final biometricEnabled = _biometricsSupported
          ? await _vault.hasBiometricKey
          : false;
      if (!mounted) return;
      setState(() {
        _entries = entries;
        _hasVault = true;
        _biometricEnabled = biometricEnabled;
      });
    });
  }

  Future<void> _biometricUnlock() async {
    await _run(() async {
      // Keychain/Android Keystore applies biometric access control on mobile
      // and macOS. Windows uses local_auth as the UI gate before DPAPI storage.
      if (defaultTargetPlatform == TargetPlatform.windows) {
        final ok = await _auth.authenticate(
          localizedReason: 'Unlock your Stillkey vault',
        );
        if (!ok) return;
      }
      final entries = await _vault.unlockWithBiometrics();
      if (mounted) setState(() => _entries = entries);
    });
  }

  Future<void> _toggleBiometrics() async {
    if (!_biometricsSupported) {
      _message('Biometric unlock is not supported by this build.');
      return;
    }
    try {
      if (_biometricEnabled) {
        await _vault.disableBiometrics();
        if (mounted) setState(() => _biometricEnabled = false);
        _message('Biometric shortcut disabled.');
        return;
      }
      final supported = defaultTargetPlatform == TargetPlatform.windows
          ? await _auth.isDeviceSupported()
          : (await _auth.getAvailableBiometrics()).isNotEmpty;
      if (!supported) {
        _message('This device does not report local authentication support.');
        return;
      }
      // The OS secure store protects the cached key when it is written and
      // prompts for biometrics when the key is read. No second prompt here.
      await _vault.enableBiometrics();
      if (mounted) setState(() => _biometricEnabled = true);
    } catch (error) {
      _message('Could not change biometric unlock: ${error.toString()}');
    }
  }

  Future<void> _editEntry([LoginEntry? entry]) async {
    final result = await showDialog<LoginEntry>(
      context: context,
      builder: (_) => EntryDialog(entry: entry),
    );
    if (result == null) return;
    setState(() {
      final index = _entries.indexWhere((item) => item.id == result.id);
      if (index < 0) {
        _entries = [..._entries, result]
          ..sort(
            (a, b) => a.title.toLowerCase().compareTo(b.title.toLowerCase()),
          );
      } else {
        _entries = [..._entries]..[index] = result;
      }
    });
    await _vault.save(_entries);
  }

  Future<void> _deleteEntry(LoginEntry entry) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Delete login?'),
        content: Text('Remove ${entry.title} from this device’s vault?'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    setState(() => _entries.removeWhere((item) => item.id == entry.id));
    await _vault.save(_entries);
  }

  Future<void> _copy(String value, String what) async {
    await Clipboard.setData(ClipboardData(text: value));
    _message('$what copied. Clipboard contents may be visible to other apps.');
  }

  void _lock() {
    _vault.lock();
    setState(() {
      _entries = [];
      _hidePasswords = true;
    });
  }

  @override
  Widget build(BuildContext context) {
    if (!_ready) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (!_vault.isUnlocked) {
      return _UnlockView(
        exists: _hasVault,
        busy: _busy,
        onUnlock: _unlock,
        onBiometric: _biometricsSupported && _biometricEnabled
            ? _biometricUnlock
            : null,
      );
    }
    final rows = _entries.where((entry) {
      final query = _filter.toLowerCase();
      return entry.title.toLowerCase().contains(query) ||
          entry.username.toLowerCase().contains(query) ||
          entry.website.toLowerCase().contains(query);
    }).toList();
    return Scaffold(
      appBar: AppBar(
        title: const Row(
          children: [
            Icon(Icons.shield_outlined, color: _lime),
            SizedBox(width: 9),
            Text('Stillkey'),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Lock vault',
            onPressed: _lock,
            icon: const Icon(Icons.lock_outline),
          ),
          const SizedBox(width: 8),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => _editEntry(),
        backgroundColor: _lime,
        foregroundColor: _ink,
        icon: const Icon(Icons.add),
        label: const Text('Add login'),
      ),
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 780),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(20, 18, 20, 14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '${_entries.length} ${_entries.length == 1 ? 'login' : 'logins'} in your vault',
                        style: Theme.of(context).textTheme.headlineSmall
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 6),
                      const Text(
                        'Encrypted on this device',
                        style: TextStyle(color: _muted),
                      ),
                      const SizedBox(height: 18),
                      TextField(
                        onChanged: (value) => setState(() => _filter = value),
                        decoration: const InputDecoration(
                          prefixIcon: Icon(Icons.search),
                          hintText: 'Search logins',
                        ),
                      ),
                    ],
                  ),
                ),
                Expanded(
                  child: rows.isEmpty
                      ? _EmptyState(
                          isNew: _entries.isEmpty,
                          onAdd: () => _editEntry(),
                        )
                      : ListView.separated(
                          padding: const EdgeInsets.fromLTRB(20, 0, 20, 90),
                          itemCount: rows.length,
                          separatorBuilder: (context, index) =>
                              const SizedBox(height: 9),
                          itemBuilder: (context, index) => _EntryTile(
                            entry: rows[index],
                            hidePassword: _hidePasswords,
                            onTogglePassword: () => setState(
                              () => _hidePasswords = !_hidePasswords,
                            ),
                            onCopyUser: () =>
                                _copy(rows[index].username, 'Username'),
                            onCopyPassword: () =>
                                _copy(rows[index].password, 'Password'),
                            onEdit: () => _editEntry(rows[index]),
                            onDelete: () => _deleteEntry(rows[index]),
                          ),
                        ),
                ),
                if (kIsWeb)
                  const Padding(
                    padding: EdgeInsets.fromLTRB(20, 0, 20, 14),
                    child: Text(
                      'Biometrics are not available in the browser vault. Use a native app build for device biometric unlock.',
                      style: TextStyle(color: _muted, fontSize: 12),
                    ),
                  )
                else if (!_biometricsSupported)
                  const Padding(
                    padding: EdgeInsets.fromLTRB(20, 0, 20, 14),
                    child: Text(
                      'Biometric unlock is not supported by this build.',
                      style: TextStyle(color: _muted, fontSize: 12),
                    ),
                  )
                else
                  Padding(
                    padding: const EdgeInsets.fromLTRB(20, 0, 20, 14),
                    child: Row(
                      children: [
                        const Expanded(
                          child: Text(
                            'Biometric unlock',
                            style: TextStyle(color: _muted),
                          ),
                        ),
                        Switch(
                          value: _biometricEnabled,
                          onChanged: (_) => _toggleBiometrics(),
                        ),
                      ],
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _UnlockView extends StatefulWidget {
  const _UnlockView({
    required this.exists,
    required this.busy,
    required this.onUnlock,
    required this.onBiometric,
  });
  final bool exists;
  final bool busy;
  final Future<void> Function(String) onUnlock;
  final Future<void> Function()? onBiometric;

  @override
  State<_UnlockView> createState() => _UnlockViewState();
}

class _UnlockViewState extends State<_UnlockView> {
  final _password = TextEditingController();
  final _confirm = TextEditingController();
  bool _obscure = true;

  @override
  void dispose() {
    _password.dispose();
    _confirm.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_password.text.trim().length < 12) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Use a master password with at least 12 characters.'),
        ),
      );
      return;
    }
    if (!widget.exists && _password.text != _confirm.text) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('The master passwords do not match.')),
      );
      return;
    }
    await widget.onUnlock(_password.text);
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    body: SafeArea(
      child: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(26),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 430),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Icon(Icons.shield_outlined, size: 45, color: _lime),
                const SizedBox(height: 20),
                Text(
                  widget.exists ? 'Welcome back.' : 'Create your vault.',
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.headlineMedium
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 9),
                Text(
                  widget.exists
                      ? 'Enter your master password to decrypt your logins on this device.'
                      : 'Choose a strong master password. It is never saved as readable text, and cannot be reset by Stillkey.',
                  textAlign: TextAlign.center,
                  style: const TextStyle(color: _muted, height: 1.55),
                ),
                const SizedBox(height: 28),
                TextField(
                  controller: _password,
                  obscureText: _obscure,
                  onSubmitted: (_) => _submit(),
                  decoration: InputDecoration(
                    labelText: 'Master password',
                    suffixIcon: IconButton(
                      icon: Icon(
                        _obscure
                            ? Icons.visibility_outlined
                            : Icons.visibility_off_outlined,
                      ),
                      onPressed: () => setState(() => _obscure = !_obscure),
                    ),
                  ),
                ),
                if (!widget.exists) ...[
                  const SizedBox(height: 12),
                  TextField(
                    controller: _confirm,
                    obscureText: true,
                    onSubmitted: (_) => _submit(),
                    decoration: const InputDecoration(
                      labelText: 'Confirm master password',
                    ),
                  ),
                ],
                const SizedBox(height: 17),
                FilledButton(
                  onPressed: widget.busy ? null : _submit,
                  style: FilledButton.styleFrom(
                    backgroundColor: _lime,
                    foregroundColor: _ink,
                    padding: const EdgeInsets.all(16),
                  ),
                  child: widget.busy
                      ? const SizedBox(
                          height: 20,
                          width: 20,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : Text(widget.exists ? 'Unlock vault' : 'Create vault'),
                ),
                if (widget.onBiometric != null) ...[
                  const SizedBox(height: 12),
                  OutlinedButton.icon(
                    onPressed: widget.busy ? null : widget.onBiometric,
                    icon: const Icon(Icons.fingerprint),
                    label: const Text('Unlock with biometrics'),
                  ),
                ],
                const SizedBox(height: 24),
                const Text(
                  'Stillkey stores only an encrypted vault on this device. If you forget your master password, there is no recovery service.',
                  textAlign: TextAlign.center,
                  style: TextStyle(color: _muted, fontSize: 12, height: 1.5),
                ),
                if (kIsWeb) ...[
                  const SizedBox(height: 14),
                  const Text(
                    'Browser storage is experimental and tied to this browser profile. Biometric unlock and encrypted vault export are not available in the web app.',
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      color: Color(0xFFF2C477),
                      fontSize: 12,
                      height: 1.5,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    ),
  );
}

class _EmptyState extends StatelessWidget {
  const _EmptyState({required this.isNew, required this.onAdd});
  final bool isNew;
  final VoidCallback onAdd;
  @override
  Widget build(BuildContext context) => Center(
    child: Padding(
      padding: const EdgeInsets.all(30),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.key_outlined, size: 38, color: _lime),
          const SizedBox(height: 14),
          Text(
            isNew ? 'Your vault is ready.' : 'No matching logins.',
            style: Theme.of(context).textTheme.titleLarge,
          ),
          const SizedBox(height: 8),
          const Text(
            'Add a login to keep it encrypted here.',
            textAlign: TextAlign.center,
            style: TextStyle(color: _muted),
          ),
          if (isNew) ...[
            const SizedBox(height: 14),
            TextButton(
              onPressed: onAdd,
              child: const Text('Add your first login'),
            ),
          ],
        ],
      ),
    ),
  );
}

class _EntryTile extends StatelessWidget {
  const _EntryTile({
    required this.entry,
    required this.hidePassword,
    required this.onTogglePassword,
    required this.onCopyUser,
    required this.onCopyPassword,
    required this.onEdit,
    required this.onDelete,
  });
  final LoginEntry entry;
  final bool hidePassword;
  final VoidCallback onTogglePassword,
      onCopyUser,
      onCopyPassword,
      onEdit,
      onDelete;

  @override
  Widget build(BuildContext context) => Card(
    color: _panel,
    margin: EdgeInsets.zero,
    shape: RoundedRectangleBorder(
      borderRadius: BorderRadius.circular(13),
      side: const BorderSide(color: Color(0xFF29352E)),
    ),
    child: ExpansionTile(
      leading: CircleAvatar(
        backgroundColor: const Color(0xFF27352B),
        foregroundColor: _lime,
        child: Text(entry.title.isEmpty ? '?' : entry.title[0].toUpperCase()),
      ),
      title: Text(
        entry.title,
        style: const TextStyle(fontWeight: FontWeight.w600),
      ),
      subtitle: Text(
        entry.username.isEmpty ? entry.website : entry.username,
        style: const TextStyle(color: _muted),
      ),
      childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 14),
      children: [
        if (entry.website.isNotEmpty)
          _DetailRow(label: 'Website', value: entry.website),
        _DetailRow(
          label: 'Username',
          value: entry.username,
          action: IconButton(
            tooltip: 'Copy username',
            onPressed: onCopyUser,
            icon: const Icon(Icons.copy, size: 18),
          ),
        ),
        _DetailRow(
          label: 'Password',
          value: hidePassword ? '••••••••••••' : entry.password,
          action: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              IconButton(
                tooltip: 'Show or hide password',
                onPressed: onTogglePassword,
                icon: Icon(
                  hidePassword
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                  size: 18,
                ),
              ),
              IconButton(
                tooltip: 'Copy password',
                onPressed: onCopyPassword,
                icon: const Icon(Icons.copy, size: 18),
              ),
            ],
          ),
        ),
        if (entry.notes.isNotEmpty)
          _DetailRow(label: 'Notes', value: entry.notes),
        const Divider(),
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            TextButton.icon(
              onPressed: onEdit,
              icon: const Icon(Icons.edit_outlined, size: 18),
              label: const Text('Edit'),
            ),
            TextButton.icon(
              onPressed: onDelete,
              icon: const Icon(Icons.delete_outline, size: 18),
              label: const Text('Delete'),
            ),
          ],
        ),
      ],
    ),
  );
}

class _DetailRow extends StatelessWidget {
  const _DetailRow({required this.label, required this.value, this.action});
  final String label, value;
  final Widget? action;
  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(top: 13),
    child: Row(
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(label, style: const TextStyle(color: _muted, fontSize: 11)),
              const SizedBox(height: 3),
              SelectableText(value, style: const TextStyle(fontSize: 14)),
            ],
          ),
        ),
        ?action,
      ],
    ),
  );
}

class EntryDialog extends StatefulWidget {
  const EntryDialog({super.key, this.entry});
  final LoginEntry? entry;
  @override
  State<EntryDialog> createState() => _EntryDialogState();
}

class _EntryDialogState extends State<EntryDialog> {
  late final _title = TextEditingController(text: widget.entry?.title ?? '');
  late final _username = TextEditingController(
    text: widget.entry?.username ?? '',
  );
  late final _password = TextEditingController(
    text: widget.entry?.password ?? '',
  );
  late final _website = TextEditingController(
    text: widget.entry?.website ?? '',
  );
  late final _notes = TextEditingController(text: widget.entry?.notes ?? '');
  bool _obscure = true;
  @override
  void dispose() {
    _title.dispose();
    _username.dispose();
    _password.dispose();
    _website.dispose();
    _notes.dispose();
    super.dispose();
  }

  void _save() {
    if (_title.text.trim().isEmpty || _password.text.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('A name and password are required.')),
      );
      return;
    }
    final id =
        widget.entry?.id ?? DateTime.now().microsecondsSinceEpoch.toString();
    Navigator.pop(
      context,
      LoginEntry(
        id: id,
        title: _title.text.trim(),
        username: _username.text.trim(),
        password: _password.text,
        website: _website.text.trim(),
        notes: _notes.text.trim(),
      ),
    );
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(widget.entry == null ? 'Add login' : 'Edit login'),
    content: SingleChildScrollView(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          TextField(
            controller: _title,
            autofocus: true,
            textCapitalization: TextCapitalization.words,
            decoration: const InputDecoration(labelText: 'Name *'),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _website,
            keyboardType: TextInputType.url,
            decoration: const InputDecoration(
              labelText: 'Website or Android app',
              helperText:
                  'Use an exact domain, or android:package.name for an app.',
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _username,
            decoration: const InputDecoration(labelText: 'Username or email'),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _password,
            obscureText: _obscure,
            decoration: InputDecoration(
              labelText: 'Password *',
              suffixIcon: IconButton(
                icon: Icon(
                  _obscure
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                ),
                onPressed: () => setState(() => _obscure = !_obscure),
              ),
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _notes,
            maxLines: 3,
            decoration: const InputDecoration(labelText: 'Notes'),
          ),
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
      FilledButton(
        onPressed: _save,
        style: FilledButton.styleFrom(
          backgroundColor: _lime,
          foregroundColor: _ink,
        ),
        child: const Text('Save'),
      ),
    ],
  );
}
