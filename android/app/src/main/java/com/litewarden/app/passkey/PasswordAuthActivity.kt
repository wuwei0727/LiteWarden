package com.litewarden.app.passkey

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.RequiresApi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPasswordOption
import androidx.credentials.PasswordCredential
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import com.litewarden.app.LiteWardenApp
import com.litewarden.app.core.VaultUiState
import com.litewarden.app.ui.components.FillPickerSheet
import com.litewarden.app.ui.theme.LiteWardenTheme
import uniffi.litewarden_ffi.FfiVaultCipher

internal fun FfiVaultCipher.boundTo(pkg: String) =
    PasswordPolicy.matchesApp(
        if (uriEntries.isEmpty()) uris else uriEntries.filter { it.matchType?.toInt() in listOf(null, 0, 1, 3) }.map { it.uri },
        pkg,
    )

internal fun FfiVaultCipher.acceptsPassword(allowed: Set<String>) =
    !deleted && cipherType.toInt() == 1 && PasswordPolicy.accepts(username, password, allowed)

@RequiresApi(34)
class PasswordAuthActivity : FragmentActivity() {
    companion object {
        const val EXTRA_PACKAGE = "litewarden.password.package"
        const val EXTRA_ID = "litewarden.password.id"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(Activity.RESULT_CANCELED)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()

        // 系统对具体账号和“选择密码”操作传递不同类型的请求。
        val id = intent.getStringExtra(EXTRA_ID)
        val direct = if (id != null) PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) else null
        val begin = if (id == null) PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) else null
        val caller = direct?.callingAppInfo ?: begin?.callingAppInfo ?: return finish()
        val pkg = caller.packageName
        if (caller.isOriginPopulated() || pkg != intent.getStringExtra(EXTRA_PACKAGE)) return finish()
        val allowed = direct?.credentialOptions?.filterIsInstance<GetPasswordOption>()?.map { it.allowedUserIds }
            ?: begin?.beginGetCredentialOptions?.filterIsInstance<BeginGetPasswordOption>()?.map { it.allowedUserIds }
            ?: return finish()
        if (allowed.isEmpty()) return finish()
        val repo = (application as LiteWardenApp).repository
        val eligible: (FfiVaultCipher) -> Boolean = { cipher ->
            (id == null || (id == cipher.id && cipher.boundTo(pkg))) && allowed.any { cipher.acceptsPassword(it) }
        }

        setContent {
            LiteWardenTheme {
                val state by repo.state.collectAsState()
                var pending by remember(state) { mutableStateOf(id) }
                val selected = (state as? VaultUiState.Unlocked)?.snapshot?.ciphers
                    ?.firstOrNull { it.id == pending && eligible(it) }
                FillPickerSheet(
                    targetSubtitle = "登录应用 · $pkg",
                    packageName = pkg,
                    webDomain = null,
                    repository = repo,
                    loginFilter = eligible,
                    onFillCipher = { pending = it.id },
                    onDismiss = { finish() },
                )
                if (selected != null) {
                    val cancel = { if (id != null) finish() else pending = null }
                    AlertDialog(
                        onDismissRequest = cancel,
                        title = { Text("确认登录应用") },
                        text = { Text("将账号 ${selected.username} 和密码交给以下应用：\n$pkg") },
                        dismissButton = {
                            TextButton(onClick = cancel) { Text("取消") }
                        },
                        confirmButton = {
                            TextButton(onClick = {
                                if (repo.state.value === state && repo.isUnlockedNow()) {
                                    val result = Intent()
                                    val password = PasswordCredential(selected.username!!, selected.password!!)
                                    PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(password))
                                    setResult(Activity.RESULT_OK, result)
                                }
                                finish()
                            }) { Text("确认填入") }
                        },
                    )
                }
            }
        }
    }
}
