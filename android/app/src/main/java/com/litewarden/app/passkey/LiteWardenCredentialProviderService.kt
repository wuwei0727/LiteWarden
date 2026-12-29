package com.litewarden.app.passkey

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.Action
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.litewarden.app.LiteWardenApp
import com.litewarden.app.autofill.AutofillParser
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONObject

@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class LiteWardenCredentialProviderService : CredentialProviderService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val pkReq = request as? BeginCreatePublicKeyCredentialRequest
        if (pkReq == null) {
            callback.onResult(BeginCreateCredentialResponse())
            return
        }

        val json = runCatching { JSONObject(pkReq.requestJson) }.getOrNull()
        val rpId = json?.optJSONObject("rp")?.optString("id").orEmpty()
        val userName = json?.optJSONObject("user")?.optString("name").orEmpty()

        val intent = Intent(this, PasskeyAuthActivity::class.java).apply {
            action = PasskeyAuthActivity.ACTION_CREATE_PASSKEY
        }
        val pi = PendingIntent.getActivity(
            this,
            ("create:$rpId:$userName").hashCode(),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
        )

        val accountLabel = (application as LiteWardenApp).repository.let {
            if (it.isUnlockedNow()) "LiteWarden（已解锁）" else "LiteWarden（需解锁）"
        }
        val entry = CreateEntry.Builder(
            accountName = userName.ifEmpty { rpId.ifEmpty { "Passkey" } },
            pendingIntent = pi,
        )
            .setDescription("保存到 $accountLabel")
            .build()

        callback.onResult(BeginCreateCredentialResponse(createEntries = listOf(entry)))
    }

    private fun passwordIntent(pkg: String, id: String? = null): PendingIntent {
        val intent = Intent(this, PasswordAuthActivity::class.java).apply {
            identifier = java.util.UUID.randomUUID().toString()
            putExtra(PasswordAuthActivity.EXTRA_PACKAGE, pkg)
            putExtra(PasswordAuthActivity.EXTRA_ID, id)
        }
        return PendingIntent.getActivity(this, intent.identifier.hashCode(), intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val repo = (application as LiteWardenApp).repository
        val pkOptions = request.beginGetCredentialOptions
            .filterIsInstance<BeginGetPublicKeyCredentialOption>()

        val caller = request.callingAppInfo
        // 网页继续使用系统 Autofill，不能将浏览器包名当作网站身份。
        val passwords = if (caller != null && !caller.isOriginPopulated() &&
            !AutofillParser.isBrowserPackage(caller.packageName)
        ) {
            request.beginGetCredentialOptions.filterIsInstance<BeginGetPasswordOption>()
        } else emptyList()

        if (pkOptions.isEmpty() && passwords.isEmpty()) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }

        scope.launch {
            val entries = mutableListOf<CredentialEntry>()
            val authActions = mutableListOf<AuthenticationAction>()

            if (cancellationSignal.isCanceled) return@launch
            val unlocked = repo.isUnlockedNow()
            val actions = mutableListOf<Action>()
            if (passwords.isNotEmpty() && caller != null) {
                val pkg = caller.packageName
                actions.add(Action(if (unlocked) "选择 LiteWarden 密码" else "解锁并选择密码", passwordIntent(pkg), pkg))
                if (unlocked) {
                    val matches = runCatching { repo.matchCiphersForAndroid(pkg, null) }.getOrDefault(emptyList())
                    for (match in matches) {
                        val cipher = match.cipher
                        val user = cipher.username ?: continue
                        val option = passwords.firstOrNull { cipher.acceptsPassword(it.allowedUserIds) } ?: continue
                        if (!cipher.boundTo(pkg)) continue
                        entries.add(PasswordCredentialEntry.Builder(
                            this@LiteWardenCredentialProviderService, user, passwordIntent(pkg, cipher.id), option,
                        ).setDisplayName(cipher.name.ifBlank { user }).build())
                    }
                }
            }

            if (!unlocked && pkOptions.isNotEmpty()) {
                val intent = Intent(
                    this@LiteWardenCredentialProviderService,
                    PasskeyAuthActivity::class.java,
                ).apply {
                    action = PasskeyAuthActivity.ACTION_GET_PASSKEY
                }
                val pi = PendingIntent.getActivity(
                    this@LiteWardenCredentialProviderService,
                    2001,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                )
                authActions.add(AuthenticationAction("解锁 LiteWarden 选择通行密钥", pi))
            } else if (unlocked) {
                for (opt in pkOptions) {
                    val json = runCatching { JSONObject(opt.requestJson) }.getOrNull() ?: continue
                    val rpId = json.optString("rpId")
                    if (rpId.isBlank()) continue
                    val allowIds = mutableListOf<String>()
                    val allowArr = json.optJSONArray("allowCredentials")
                    if (allowArr != null) {
                        for (i in 0 until allowArr.length()) {
                            allowArr.optJSONObject(i)?.optString("id")?.takeIf { it.isNotBlank() }?.let {
                                allowIds.add(it)
                            }
                        }
                    }

                    val candidates = runCatching {
                        repo.listPasskeysForRp(rpId, allowIds)
                    }.getOrDefault(emptyList())

                    candidates.forEach { cand ->
                        val intent = Intent(
                            this@LiteWardenCredentialProviderService,
                            PasskeyAuthActivity::class.java,
                        ).apply {
                            action = PasskeyAuthActivity.ACTION_GET_PASSKEY
                            putExtra(PasskeyAuthActivity.EXTRA_CIPHER_ID, cand.cipherId)
                            putExtra(PasskeyAuthActivity.EXTRA_CREDENTIAL_ID, cand.credentialId)
                        }
                        val pi = PendingIntent.getActivity(
                            this@LiteWardenCredentialProviderService,
                            (cand.cipherId + cand.credentialId).hashCode(),
                            intent,
                            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                        )
                        val entry = PublicKeyCredentialEntry.Builder(
                            context = this@LiteWardenCredentialProviderService,
                            username = cand.userName ?: cand.cipherName,
                            pendingIntent = pi,
                            beginGetPublicKeyCredentialOption = opt,
                        )
                            .setDisplayName(cand.userDisplayName ?: cand.cipherName)
                            .build()
                        entries.add(entry)
                    }
                }
            }

            if (cancellationSignal.isCanceled) return@launch
            callback.onResult(
                BeginGetCredentialResponse(
                    actions = actions,
                    credentialEntries = entries,
                    authenticationActions = authActions,
                )
            )
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }
}
