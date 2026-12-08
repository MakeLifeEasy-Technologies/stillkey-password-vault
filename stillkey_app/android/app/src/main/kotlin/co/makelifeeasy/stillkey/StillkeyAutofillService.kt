package co.makelifeeasy.stillkey

import android.app.PendingIntent
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillContext
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.view.autofill.AutofillId
import android.widget.RemoteViews

class StillkeyAutofillService : AutofillService() {
    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: android.os.CancellationSignal,
        callback: FillCallback,
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null || structure.windowNodeCount == 0) {
            callback.onSuccess(null)
            return
        }
        val windowNode = structure.getWindowNodeAt(structure.windowNodeCount - 1)
        val root = windowNode.rootViewNode

        val fields = findCredentialFields(root)
        if (fields.usernames.isEmpty() && fields.passwords.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val host = root.webDomain
            ?.trim()
            ?.lowercase()
            ?.takeIf { it.isNotEmpty() }
            ?: "android:$packageName"
        val requestCode = (System.nanoTime() and 0x7fffffff).toInt()
        val intent = android.content.Intent(this, AutofillUnlockActivity::class.java)
            .putExtra(AutofillUnlockActivity.EXTRA_HOST, host)
            .putParcelableArrayListExtra(AutofillUnlockActivity.EXTRA_USERNAME_IDS, ArrayList(fields.usernames))
            .putParcelableArrayListExtra(AutofillUnlockActivity.EXTRA_PASSWORD_IDS, ArrayList(fields.passwords))
        val authentication = PendingIntent.getActivity(
            this,
            requestCode,
            intent,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "Unlock Stillkey")
        }
        val dataset = Dataset.Builder(presentation)
            .setAuthentication(authentication.intentSender)
            .build()
        callback.onSuccess(FillResponse.Builder().addDataset(dataset).build())
    }

    override fun onSaveRequest(request: android.service.autofill.SaveRequest, callback: android.service.autofill.SaveCallback) {
        callback.onFailure("Stillkey does not save passwords from other apps yet.")
    }

    private data class CredentialFields(
        val usernames: List<AutofillId>,
        val passwords: List<AutofillId>,
    )

    private fun findCredentialFields(root: android.app.assist.AssistStructure.ViewNode): CredentialFields {
        val usernames = mutableListOf<AutofillId>()
        val passwords = mutableListOf<AutofillId>()
        fun visit(node: android.app.assist.AssistStructure.ViewNode) {
            val id = node.autofillId
            val hints = node.autofillHints.orEmpty().map(String::lowercase).toSet()
            val inputType = node.inputType
            if (id != null && hints.any { it in USERNAME_HINTS }) usernames.add(id)
            if (id != null && (hints.any { it in PASSWORD_HINTS } ||
                    inputType and android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD != 0 ||
                    inputType and android.text.InputType.TYPE_NUMBER_VARIATION_PASSWORD != 0)) {
                passwords.add(id)
            }
            for (index in 0 until node.childCount) visit(node.getChildAt(index))
        }
        visit(root)
        return CredentialFields(usernames, passwords)
    }

    private companion object {
        val USERNAME_HINTS = setOf("username", "emailaddress", "email_address")
        val PASSWORD_HINTS = setOf("password", "newpassword", "new_password")
    }
}
