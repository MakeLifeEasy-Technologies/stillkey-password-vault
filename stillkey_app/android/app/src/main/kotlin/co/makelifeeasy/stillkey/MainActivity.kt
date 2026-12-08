package co.makelifeeasy.stillkey

import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.File

class MainActivity : FlutterFragmentActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, AUTOFILL_CHANNEL)
            .setMethodCallHandler { call, result ->
                if (call.method != "writeEncryptedVault") {
                    result.notImplemented()
                    return@setMethodCallHandler
                }
                val envelope = call.argument<String>("envelope")
                if (envelope.isNullOrEmpty()) {
                    result.error("invalid_vault", "Encrypted vault envelope is empty", null)
                    return@setMethodCallHandler
                }
                try {
                    File(filesDir, ENCRYPTED_VAULT_FILE).writeText(envelope, Charsets.UTF_8)
                    result.success(null)
                } catch (error: Exception) {
                    result.error("vault_write_failed", "Could not update the autofill vault", null)
                }
            }
    }

    private companion object {
        const val AUTOFILL_CHANNEL = "in.co.makelifeeasy.stillkey/autofill"
        const val ENCRYPTED_VAULT_FILE = "stillkey-vault.json"
    }
}
