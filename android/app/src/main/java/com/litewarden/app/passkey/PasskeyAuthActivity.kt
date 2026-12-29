package com.litewarden.app.passkey

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.util.Base64
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.RequiresApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Key
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import com.litewarden.app.LiteWardenApp
import com.litewarden.app.core.VaultUiState
import com.litewarden.app.ui.components.QuickUnlockCard
import com.litewarden.app.ui.theme.LiteWardenTheme
import kotlinx.coroutines.launch
import org.json.JSONObject
import uniffi.litewarden_ffi.FfiCreatePasskeyRequest
import uniffi.litewarden_ffi.FfiPasskeyCandidate
import uniffi.litewarden_ffi.FfiSignAssertionRequest
import uniffi.litewarden_ffi.FfiVaultCipher
import java.security.MessageDigest

@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PasskeyAuthActivity : FragmentActivity() {
    companion object {
        const val ACTION_CREATE_PASSKEY = "com.litewarden.app.ACTION_CREATE_PASSKEY"
        const val ACTION_GET_PASSKEY = "com.litewarden.app.ACTION_GET_PASSKEY"
        const val EXTRA_CIPHER_ID = "cipher_id"
        const val EXTRA_CREDENTIAL_ID = "cred_id"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val repo = (application as LiteWardenApp).repository

        val createReq = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        val getReq = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val presetCipherId = intent.getStringExtra(EXTRA_CIPHER_ID)
        val presetCredId = intent.getStringExtra(EXTRA_CREDENTIAL_ID)

        setContent {
            LiteWardenTheme {
                val uiState by repo.state.collectAsState()
                val scope = rememberCoroutineScope()
                var busy by remember { mutableStateOf(false) }
                var errorMsg by remember { mutableStateOf<String?>(null) }

                LaunchedEffect(Unit) {
                    repo.refreshState()
                }

                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .clickable(
                            indication = null,
                            interactionSource = remember { MutableInteractionSource() },
                        ) { finishCancelled() },
                    contentAlignment = Alignment.BottomCenter,
                ) {
                    Surface(
                        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
                        tonalElevation = 6.dp,
                        shadowElevation = 12.dp,
                        color = MaterialTheme.colorScheme.surface,
                        modifier = Modifier
                            .fillMaxWidth()
                            .navigationBarsPadding()
                            .clickable(
                                indication = null,
                                interactionSource = remember { MutableInteractionSource() },
                            ) {},
                    ) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 10.dp, bottom = 4.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Box(
                                    modifier = Modifier
                                        .width(38.dp)
                                        .height(4.dp)
                                        .clip(CircleShape)
                                        .background(MaterialTheme.colorScheme.outlineVariant)
                                )
                            }

                            when (val s = uiState) {
                                is VaultUiState.Locked -> QuickUnlockCard(
                                    account = s.account,
                                    repository = repo,
                                    subtitle = "Passkey 通行密钥验证",
                                    onUnlocked = { scope.launch { repo.refreshState() } },
                                    onCancel = { finishCancelled() },
                                )
                                is VaultUiState.Unlocked -> {
                                    if (createReq != null) {
                                        val pkReq = createReq.callingRequest as? CreatePublicKeyCredentialRequest
                                        val reqJson = pkReq?.requestJson.orEmpty()
                                        val json = remember(reqJson) { runCatching { JSONObject(reqJson) }.getOrNull() }
                                        val rpId = json?.optJSONObject("rp")?.optString("id").orEmpty()
                                        val rpName = json?.optJSONObject("rp")?.optString("name")?.takeIf { it.isNotBlank() }
                                        val userObj = json?.optJSONObject("user")
                                        val userName = userObj?.optString("name").orEmpty()
                                        val userDisplayName = userObj?.optString("displayName")?.takeIf { it.isNotBlank() }
                                        val userHandle = userObj?.optString("id").orEmpty()
                                        val challenge = json?.optString("challenge").orEmpty()

                                        var matchingCiphers by remember { mutableStateOf<List<FfiVaultCipher>>(emptyList()) }
                                        var selectedCipherId by remember { mutableStateOf<String?>(null) }

                                        LaunchedEffect(rpId) {
                                            if (rpId.isNotBlank()) {
                                                val matched = runCatching {
                                                    repo.matchCiphersForAndroid(null, rpId)
                                                }.getOrDefault(emptyList())
                                                matchingCiphers = matched.map { it.cipher }.filter { it.organizationId == null }.take(5)
                                                if (matchingCiphers.size == 1) {
                                                    selectedCipherId = matchingCiphers.first().id
                                                }
                                            }
                                        }

                                        Column(
                                            modifier = Modifier.padding(20.dp),
                                            verticalArrangement = Arrangement.spacedBy(12.dp),
                                        ) {
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Box(
                                                    modifier = Modifier
                                                        .size(36.dp)
                                                        .clip(CircleShape)
                                                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                                                    contentAlignment = Alignment.Center,
                                                ) {
                                                    Icon(Icons.Default.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                                }
                                                Spacer(Modifier.width(12.dp))
                                                Column {
                                                    Text(
                                                        "创建通行密钥 (Passkey)",
                                                        style = MaterialTheme.typography.titleMedium,
                                                        fontWeight = FontWeight.Bold,
                                                    )
                                                    Text(
                                                        "$rpId · $userName",
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    )
                                                }
                                            }

                                            Text("保存位置", style = MaterialTheme.typography.labelLarge)
                                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                                Row(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .clickable { selectedCipherId = null }
                                                        .padding(vertical = 4.dp),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                ) {
                                                    RadioButton(selected = selectedCipherId == null, onClick = { selectedCipherId = null })
                                                    Text("新建登录条目保存", style = MaterialTheme.typography.bodyMedium)
                                                }
                                                matchingCiphers.forEach { cipher ->
                                                    Row(
                                                        modifier = Modifier
                                                            .fillMaxWidth()
                                                            .clickable { selectedCipherId = cipher.id }
                                                            .padding(vertical = 4.dp),
                                                        verticalAlignment = Alignment.CenterVertically,
                                                    ) {
                                                        RadioButton(
                                                            selected = selectedCipherId == cipher.id,
                                                            onClick = { selectedCipherId = cipher.id },
                                                        )
                                                        Column(modifier = Modifier.weight(1f)) {
                                                            Text(
                                                                "绑定到：${cipher.name}",
                                                                style = MaterialTheme.typography.bodyMedium,
                                                                maxLines = 1,
                                                                overflow = TextOverflow.Ellipsis,
                                                            )
                                                            if (!cipher.username.isNullOrBlank()) {
                                                                Text(
                                                                    cipher.username!!,
                                                                    style = MaterialTheme.typography.bodySmall,
                                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                                )
                                                            }
                                                        }
                                                    }
                                                }
                                            }

                                            if (errorMsg != null) {
                                                Text(errorMsg!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                                            }

                                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                                OutlinedButton(
                                                    onClick = { finishCancelled() },
                                                    modifier = Modifier.weight(1f),
                                                ) { Text("取消") }
                                                Button(
                                                    onClick = {
                                                        scope.launch {
                                                            busy = true
                                                            errorMsg = null
                                                            val origin = resolveOrigin(createReq.callingAppInfo, rpId)
                                                            runCatching {
                                                                repo.createPasskeyAndSave(
                                                                    cipherId = selectedCipherId,
                                                                    request = FfiCreatePasskeyRequest(
                                                                        rpId = rpId,
                                                                        rpName = rpName,
                                                                        userHandleB64url = userHandle,
                                                                        userName = userName,
                                                                        userDisplayName = userDisplayName,
                                                                        challengeB64url = challenge,
                                                                        origin = origin,
                                                                        clientDataHash = pkReq?.clientDataHash,
                                                                        discoverable = true,
                                                                        userVerified = true,
                                                                    ),
                                                                )
                                                            }.onSuccess { resp ->
                                                                val regJson = JSONObject().apply {
                                                                    put("id", resp.credentialIdB64url)
                                                                    put("rawId", resp.credentialIdB64url)
                                                                    put("type", "public-key")
                                                                    put("authenticatorAttachment", "platform")
                                                                    put("response", JSONObject().apply {
                                                                        put("clientDataJSON", b64url(resp.clientDataJson.toByteArray()))
                                                                        put("attestationObject", b64url(resp.attestationObject))
                                                                        put("authenticatorData", b64url(resp.authenticatorData))
                                                                        put("publicKey", b64url(resp.publicKeySpkiDer))
                                                                        put("publicKeyAlgorithm", -7)
                                                                    })
                                                                }.toString()
                                                                val resultIntent = Intent()
                                                                PendingIntentHandler.setCreateCredentialResponse(
                                                                    resultIntent,
                                                                    CreatePublicKeyCredentialResponse(regJson),
                                                                )
                                                                setResult(Activity.RESULT_OK, resultIntent)
                                                                finish()
                                                            }.onFailure {
                                                                errorMsg = it.message ?: "创建通行密钥失败"
                                                            }
                                                            busy = false
                                                        }
                                                    },
                                                    enabled = !busy,
                                                    modifier = Modifier.weight(1f),
                                                ) {
                                                    if (busy) CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                                                    else Text("创建并保存")
                                                }
                                            }
                                        }
                                    } else if (getReq != null) {
                                        val pkOpt = getReq.credentialOptions
                                            .filterIsInstance<GetPublicKeyCredentialOption>()
                                            .firstOrNull()
                                        val reqJson = pkOpt?.requestJson.orEmpty()
                                        val json = remember(reqJson) { runCatching { JSONObject(reqJson) }.getOrNull() }
                                        val rpId = json?.optString("rpId").orEmpty()
                                        val challenge = json?.optString("challenge").orEmpty()
                                        var candidates by remember { mutableStateOf<List<FfiPasskeyCandidate>>(emptyList()) }

                                        LaunchedEffect(rpId) {
                                            if (rpId.isNotBlank()) {
                                                candidates = runCatching {
                                                    repo.listPasskeysForRp(rpId, emptyList())
                                                }.getOrDefault(emptyList())
                                            }
                                        }

                                        fun signAndReturn(cipherId: String, credId: String) {
                                            scope.launch {
                                                busy = true
                                                errorMsg = null
                                                val origin = resolveOrigin(getReq.callingAppInfo, rpId)
                                                runCatching {
                                                    repo.signPasskeyAssertion(
                                                        cipherId = cipherId,
                                                        credentialIdB64Url = credId,
                                                        request = FfiSignAssertionRequest(
                                                            rpId = rpId,
                                                            challengeB64url = challenge,
                                                            origin = origin,
                                                            clientDataHash = pkOpt?.clientDataHash,
                                                            userVerified = true,
                                                        ),
                                                    )
                                                }.onSuccess { resp ->
                                                    val authJson = JSONObject().apply {
                                                        put("id", resp.credentialIdB64url)
                                                        put("rawId", resp.credentialIdB64url)
                                                        put("type", "public-key")
                                                        put("authenticatorAttachment", "platform")
                                                        put("response", JSONObject().apply {
                                                            put("clientDataJSON", b64url(resp.clientDataJson.toByteArray()))
                                                            put("authenticatorData", b64url(resp.authenticatorData))
                                                            put("signature", b64url(resp.signatureDer))
                                                            resp.userHandleB64url?.let { put("userHandle", it) }
                                                        })
                                                    }.toString()
                                                    val resultIntent = Intent()
                                                    PendingIntentHandler.setGetCredentialResponse(
                                                        resultIntent,
                                                        GetCredentialResponse(PublicKeyCredential(authJson)),
                                                    )
                                                    setResult(Activity.RESULT_OK, resultIntent)
                                                    finish()
                                                }.onFailure {
                                                    errorMsg = it.message ?: "Passkey 签名失败"
                                                }
                                                busy = false
                                            }
                                        }

                                        LaunchedEffect(presetCipherId, presetCredId, s) {
                                            if (!presetCipherId.isNullOrBlank() && !presetCredId.isNullOrBlank()) {
                                                signAndReturn(presetCipherId, presetCredId)
                                            }
                                        }

                                        Column(
                                            modifier = Modifier.padding(20.dp),
                                            verticalArrangement = Arrangement.spacedBy(12.dp),
                                        ) {
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Box(
                                                    modifier = Modifier
                                                        .size(36.dp)
                                                        .clip(CircleShape)
                                                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                                                    contentAlignment = Alignment.Center,
                                                ) {
                                                    Icon(Icons.Default.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                                }
                                                Spacer(Modifier.width(12.dp))
                                                Column {
                                                    Text(
                                                        "使用通行密钥登录",
                                                        style = MaterialTheme.typography.titleMedium,
                                                        fontWeight = FontWeight.Bold,
                                                    )
                                                    Text(
                                                        rpId,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    )
                                                }
                                            }

                                            if (errorMsg != null) {
                                                Text(errorMsg!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                                            }

                                            if (candidates.isEmpty()) {
                                                Text("未找到匹配的 Passkey", color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            } else {
                                                LazyColumn(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .heightIn(max = 280.dp),
                                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                                ) {
                                                    items(candidates, key = { it.credentialId }) { cand ->
                                                        Surface(
                                                            shape = RoundedCornerShape(14.dp),
                                                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                                            modifier = Modifier
                                                                .fillMaxWidth()
                                                                .clickable(enabled = !busy) {
                                                                    signAndReturn(cand.cipherId, cand.credentialId)
                                                                },
                                                        ) {
                                                            Column(Modifier.padding(14.dp)) {
                                                                Text(cand.cipherName, fontWeight = FontWeight.SemiBold)
                                                                Text(
                                                                    cand.userName ?: cand.rpId,
                                                                    style = MaterialTheme.typography.bodySmall,
                                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                                )
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            OutlinedButton(
                                                onClick = { finishCancelled() },
                                                modifier = Modifier.fillMaxWidth(),
                                            ) { Text("取消") }
                                        }
                                    } else {
                                        Box(Modifier.padding(24.dp)) {
                                            Text("无效的凭据请求")
                                        }
                                    }
                                }
                                else -> {
                                    Box(Modifier.padding(24.dp)) {
                                        Text("请先打开 LiteWarden 并登录账号")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun resolveOrigin(callingAppInfo: CallingAppInfo?, rpId: String): String {
        val webOrigin = callingAppInfo?.getOrigin("{}")
        if (!webOrigin.isNullOrBlank()) return webOrigin

        val certBytes = callingAppInfo?.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
        if (certBytes != null) {
            val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
            val hash = Base64.encodeToString(digest, Base64.NO_WRAP or Base64.URL_SAFE or Base64.NO_PADDING)
            return "android:apk-key-hash:$hash"
        }
        return "https://$rpId"
    }

    private fun b64url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.NO_WRAP or Base64.URL_SAFE or Base64.NO_PADDING)

    private fun finishCancelled() {
        val resultIntent = Intent()
        if (intent.action == ACTION_CREATE_PASSKEY) {
            PendingIntentHandler.setCreateCredentialException(
                resultIntent,
                CreateCredentialUnknownException("用户取消"),
            )
        } else {
            PendingIntentHandler.setGetCredentialException(
                resultIntent,
                GetCredentialUnknownException("用户取消"),
            )
        }
        setResult(Activity.RESULT_CANCELED, resultIntent)
        finish()
    }
}
