package com.litewarden.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.foundation.Image
import androidx.compose.ui.res.painterResource
import com.litewarden.app.R
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.litewarden.app.core.BiometricKeyStore
import com.litewarden.app.core.VaultRepository
import com.litewarden.app.core.vaultMessage
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.litewarden_ffi.FfiLoginResult
import uniffi.litewarden_ffi.FfiSavedAccountInfo
import uniffi.litewarden_ffi.FfiTwoFactorChallenge

@Composable
fun LoginScreen(
    repository: VaultRepository,
) {
    val scope = rememberCoroutineScope()
    var serverPreset by remember { mutableStateOf("us") } // us | eu | custom
    var customUrl by remember { mutableStateOf("") }
    var acceptInvalidCerts by remember { mutableStateOf(false) }
    var useApiKey by remember { mutableStateOf(false) }

    var email by remember { mutableStateOf("") }
    var masterPassword by remember { mutableStateOf("") }
    var clientId by remember { mutableStateOf("") }
    var clientSecret by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    var loading by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    var twoFactorChallenge by remember { mutableStateOf<FfiTwoFactorChallenge?>(null) }
    var selectedProvider by remember { mutableStateOf<Byte?>(null) }
    var twoFactorToken by remember { mutableStateOf("") }

    var syncBytes by remember { mutableStateOf(0L) }
    LaunchedEffect(loading) {
        syncBytes = 0L
        while (loading) {
            delay(500)
            syncBytes = repository.loginSyncBytes()
        }
    }

    val resolvedServerUrl = when (serverPreset) {
        "us" -> "https://vault.bitwarden.com"
        "eu" -> "https://vault.bitwarden.eu"
        else -> customUrl.trim()
    }

    fun resetChallenge() {
        twoFactorChallenge = null
        selectedProvider = null
        twoFactorToken = ""
        errorMsg = null
    }

    Scaffold { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding)
                .imePadding()
                .wrapContentWidth()
                .widthIn(max = 520.dp)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 32.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Image(
                    painter = painterResource(R.drawable.litewarden_logo),
                    contentDescription = null,
                    modifier = Modifier.size(32.dp),
                )
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(
                        text = "LiteWarden",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = "连接 Bitwarden 或自建 Vaultwarden",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surface
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text("服务器区域", style = MaterialTheme.typography.labelLarge)
                    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = serverPreset == "us",
                            enabled = !loading,
                            onClick = { if (serverPreset != "us") resetChallenge(); serverPreset = "us" },
                            label = { Text("官方美区") },
                        )
                        FilterChip(
                            selected = serverPreset == "eu",
                            enabled = !loading,
                            onClick = { if (serverPreset != "eu") resetChallenge(); serverPreset = "eu" },
                            label = { Text("官方欧区") },
                        )
                        FilterChip(
                            selected = serverPreset == "custom",
                            enabled = !loading,
                            onClick = { if (serverPreset != "custom") resetChallenge(); serverPreset = "custom" },
                            label = { Text("自建") },
                        )
                    }

                    if (serverPreset == "custom") {
                        OutlinedTextField(
                            enabled = !loading,
                            value = customUrl,
                            onValueChange = { customUrl = it; resetChallenge() },
                            label = { Text("服务器地址") },
                            placeholder = { Text("https://vault.example.com") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                "允许自签名 HTTPS 证书",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Switch(
                                checked = acceptInvalidCerts,
                                enabled = !loading,
                                onCheckedChange = { acceptInvalidCerts = it; resetChallenge() },
                            )
                        }
                    }
                }
            }

            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = !useApiKey,
                    enabled = !loading,
                    onClick = { if (useApiKey) resetChallenge(); useApiKey = false },
                    label = { Text("主密码登录") },
                )
                FilterChip(
                    selected = useApiKey,
                    enabled = !loading,
                    onClick = { if (!useApiKey) resetChallenge(); useApiKey = true },
                    label = { Text("API Key 登录") },
                )
            }

            if (!useApiKey) {
                OutlinedTextField(
                    enabled = !loading,
                    value = email,
                    onValueChange = { email = it; resetChallenge() },
                    label = { Text("邮箱地址") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            } else {
                OutlinedTextField(
                    enabled = !loading,
                    value = clientId,
                    onValueChange = { clientId = it },
                    label = { Text("Client ID") },
                    placeholder = { Text("user.xxxxxxxx-xxxx-...") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    enabled = !loading,
                    value = clientSecret,
                    onValueChange = { clientSecret = it },
                    label = { Text("Client Secret") },
                    singleLine = true,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            OutlinedTextField(
                enabled = !loading,
                value = masterPassword,
                onValueChange = { masterPassword = it; resetChallenge() },
                label = { Text("主密码") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                singleLine = true,
                visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showPassword = !showPassword }) {
                        Icon(
                            imageVector = if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                            contentDescription = null,
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )

            if (twoFactorChallenge != null) {
                val challenge = twoFactorChallenge!!
                val providers = challenge.providers
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            "需要两步验证 (2FA)",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                        if (selectedProvider?.toInt() == 1 && !challenge.emailHint.isNullOrBlank()) {
                            Text(
                                "验证邮箱：${challenge.emailHint}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        if (providers.size > 1) {
                            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                providers.forEach { p ->
                                    FilterChip(
                                        selected = selectedProvider == p,
                                        enabled = !loading,
                                        onClick = {
                                            if (selectedProvider != p) {
                                                selectedProvider = p
                                                twoFactorToken = ""
                                                errorMsg = null
                                            }
                                        },
                                        label = { Text(twoFactorProviderName(p)) },
                                    )
                                }
                            }
                        }
                        OutlinedTextField(
                            enabled = !loading,
                            value = twoFactorToken,
                            onValueChange = { twoFactorToken = it },
                            label = { Text(twoFactorProviderName(selectedProvider ?: 0)) },
                            keyboardOptions = KeyboardOptions(keyboardType = if (selectedProvider?.toInt() == 3) KeyboardType.Ascii else KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }

            if (errorMsg != null) {
                Text(
                    text = errorMsg!!,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            Button(
                onClick = {
                    scope.launch {
                        loading = true
                        errorMsg = null
                        runCatching {
                            if (useApiKey) {
                                repository.loginApiKey(
                                    serverUrl = resolvedServerUrl,
                                    clientId = clientId.trim(),
                                    clientSecret = clientSecret.trim(),
                                    masterPassword = masterPassword,
                                    acceptInvalidCerts = serverPreset == "custom" && acceptInvalidCerts,
                                )
                            } else {
                                when (val res = repository.loginPassword(
                                    serverUrl = resolvedServerUrl,
                                    email = email.trim(),
                                    masterPassword = masterPassword,
                                    acceptInvalidCerts = serverPreset == "custom" && acceptInvalidCerts,
                                    twoFactorProvider = selectedProvider?.toUByte(),
                                    twoFactorToken = twoFactorToken.trim().takeIf { it.isNotEmpty() },
                                )) {
                                    is FfiLoginResult.Success -> Unit
                                    is FfiLoginResult.TwoFactorRequired -> {
                                        twoFactorChallenge = res.challenge
                                        val providers = res.challenge.providers
                                        selectedProvider = selectedProvider?.takeIf { it in providers }
                                            ?: providers.firstOrNull { it.toInt() == 0 }
                                            ?: providers.firstOrNull()
                                        twoFactorToken = ""
                                    }
                                }
                            }
                        }.onFailure {
                            errorMsg = it.vaultMessage("登录失败")
                        }
                        loading = false
                    }
                },
                enabled = !loading && (twoFactorChallenge == null ||
                    (selectedProvider != null && twoFactorToken.isNotBlank())) && resolvedServerUrl.isNotBlank() && masterPassword.isNotEmpty() &&
                    (if (useApiKey) clientId.isNotBlank() && clientSecret.isNotBlank() else email.isNotBlank()),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
            ) {
                if (loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary,
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(if (syncBytes > 0) "正在同步密码库 · 已接收 ${(syncBytes + 1023) / 1024} KB" else "正在连接并验证…")

                } else {
                    Text(if (twoFactorChallenge != null) "验证并登录" else "登录并同步密码库")
                }
            }
        }
    }
}

@Composable
fun UnlockScreen(
    account: FfiSavedAccountInfo,
    repository: VaultRepository,
) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val scope = rememberCoroutineScope()

    val bioAvailable = remember { BiometricKeyStore.isBiometricEnabled(context) }
    var usePin by remember(account.hasPin) { mutableStateOf(account.hasPin) }
    var secretInput by remember { mutableStateOf("") }
    var showSecret by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var showLogoutConfirm by remember { mutableStateOf(false) }

    fun triggerBiometric() {
        if (activity == null) return
        BiometricKeyStore.authenticateAndDecrypt(
            activity = activity,
            onSuccess = { keyB64 ->
                scope.launch {
                    loading = true
                    errorMsg = null
                    runCatching {
                        repository.unlockWithRawUserKey(keyB64)
                    }.onFailure {
                        errorMsg = it.vaultMessage("生物识别解锁失败")
                    }
                    loading = false
                }
            },
            onError = { msg ->
                if (!msg.contains("取消")) {
                    errorMsg = msg
                }
            },
        )
    }

    LaunchedEffect(bioAvailable) {
        if (bioAvailable) {
            triggerBiometric()
        }
    }

    Scaffold { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding)
                .imePadding()
                .wrapContentWidth()
                .widthIn(max = 520.dp)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Spacer(Modifier.height(16.dp))
            Image(
                painter = painterResource(R.drawable.litewarden_logo),
                contentDescription = null,
                modifier = Modifier.size(48.dp),
            )
            Text(
                text = "密码库已锁定",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = account.email,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = account.serverUrl,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (account.hasPin) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = usePin,
                        onClick = { usePin = true; secretInput = ""; errorMsg = null },
                        label = { Text("PIN 解锁") },
                    )
                    FilterChip(
                        selected = !usePin,
                        onClick = { usePin = false; secretInput = ""; errorMsg = null },
                        label = { Text("主密码解锁") },
                    )
                }
            }

            OutlinedTextField(
                value = secretInput,
                onValueChange = { secretInput = it },
                label = { Text(if (usePin && account.hasPin) "输入 PIN 码" else "输入主密码") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    keyboardType = if (usePin && account.hasPin) KeyboardType.NumberPassword else KeyboardType.Password
                ),
                visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showSecret = !showSecret }) {
                        Icon(
                            imageVector = if (showSecret) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                            contentDescription = null,
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )

            if (errorMsg != null) {
                Text(
                    text = errorMsg!!,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            Button(
                onClick = {
                    scope.launch {
                        loading = true
                        errorMsg = null
                        runCatching {
                            if (usePin && account.hasPin) {
                                repository.unlockWithPin(secretInput)
                            } else {
                                repository.unlockWithMasterPassword(secretInput)
                            }
                        }.onFailure {
                            errorMsg = it.vaultMessage("解锁失败")
                            repository.refreshState()
                        }
                        loading = false
                    }
                },
                enabled = !loading && secretInput.isNotEmpty(),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
            ) {
                if (loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary,
                    )
                } else {
                    Text("解锁（支持离线）")
                }
            }

            if (bioAvailable) {
                OutlinedButton(
                    onClick = { triggerBiometric() },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                ) {
                    Icon(Icons.Default.Fingerprint, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("生物识别解锁")
                }
            }

            Spacer(Modifier.weight(1f))

            TextButton(onClick = { showLogoutConfirm = true }) {
                Text("退出当前账号", color = MaterialTheme.colorScheme.error)
            }
        }
    }

    if (showLogoutConfirm) {
        AlertDialog(
            onDismissRequest = { showLogoutConfirm = false },
            title = { Text("退出登录？") },
            text = { Text("将清除本地加密缓存与生物识别密钥，下次需要重新联网登录。") },
            confirmButton = {
                TextButton(onClick = {
                    showLogoutConfirm = false
                    scope.launch { repository.logout() }
                }) {
                    Text("确认退出", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { showLogoutConfirm = false }) {
                    Text("取消")
                }
            },
        )
    }
}

private fun twoFactorProviderName(provider: Byte): String = when (provider.toInt()) {
    0 -> "验证器 TOTP"
    1 -> "邮箱验证码"
    3 -> "YubiKey"
    else -> "方式 $provider"
}
