package co.makelifeeasy.stillkey

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Bundle
import android.view.Gravity
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import java.util.concurrent.Executors

class AutofillUnlockActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var passwordInput: EditText
    private lateinit var status: TextView
    private lateinit var submit: Button
    private lateinit var content: LinearLayout
    private var credentials: List<VaultCredential> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN)
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 36, 32, 28)
            gravity = Gravity.CENTER_VERTICAL
        }
        content.addView(TextView(this).apply {
            text = "Unlock Stillkey"
            textSize = 23f
        })
        content.addView(TextView(this).apply {
            text = "Credentials are only offered when the saved website or app identifier exactly matches this sign-in."
            textSize = 14f
            setPadding(0, 12, 0, 18)
        })
        passwordInput = EditText(this).apply {
            hint = "Master password"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        content.addView(passwordInput)
        status = TextView(this)
        content.addView(status)
        submit = Button(this).apply {
            text = "Unlock vault"
            setOnClickListener { unlock() }
        }
        content.addView(submit)
        setContentView(content)
    }

    private fun unlock() {
        val password = passwordInput.text.toString()
        if (password.isEmpty()) {
            status.text = "Enter your master password."
            return
        }
        val host = intent.getStringExtra(EXTRA_HOST).orEmpty()
        submit.isEnabled = false
        status.text = "Unlocking encrypted vault…"
        worker.execute {
            try {
                val found = AutofillVault(this).decrypt(password).filter { it.matches(host) }
                runOnUiThread {
                    passwordInput.setText("")
                    if (found.isEmpty()) {
                        status.text = "No login is saved for this exact website or app."
                        submit.isEnabled = true
                    } else {
                        credentials = found
                        showCredentials(found)
                    }
                }
            } catch (_: Exception) {
                runOnUiThread {
                    passwordInput.setText("")
                    status.text = "Could not unlock the vault. Check the master password and try again."
                    submit.isEnabled = true
                }
            }
        }
    }

    private fun showCredentials(items: List<VaultCredential>) {
        content.removeAllViews()
        content.addView(TextView(this).apply {
            text = "Choose a login"
            textSize = 22f
        })
        content.addView(TextView(this).apply {
            text = "Matching entries: ${items.size}"
            textSize = 14f
            setPadding(0, 8, 0, 18)
        })
        for (entry in items) {
            content.addView(Button(this).apply {
                text = if (entry.username.isBlank()) entry.title else "${entry.title}\n${entry.username}"
                isAllCaps = false
                setOnClickListener { fill(entry) }
            })
        }
    }

    private fun fill(entry: VaultCredential) {
        val usernames = intent.getParcelableArrayListExtra<AutofillId>(EXTRA_USERNAME_IDS).orEmpty()
        val passwords = intent.getParcelableArrayListExtra<AutofillId>(EXTRA_PASSWORD_IDS).orEmpty()
        val presentation = android.widget.RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, entry.title)
        }
        val dataset = android.service.autofill.Dataset.Builder(presentation).apply {
            usernames.forEach { setValue(it, android.view.autofill.AutofillValue.forText(entry.username), presentation) }
            passwords.forEach { setValue(it, android.view.autofill.AutofillValue.forText(entry.password), presentation) }
        }.build()
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
        finish()
    }

    override fun onDestroy() {
        passwordInput.setText("")
        credentials = emptyList()
        worker.shutdownNow()
        super.onDestroy()
    }

    companion object {
        const val EXTRA_HOST = "stillkey.autofill.host"
        const val EXTRA_USERNAME_IDS = "stillkey.autofill.usernameIds"
        const val EXTRA_PASSWORD_IDS = "stillkey.autofill.passwordIds"
    }
}
