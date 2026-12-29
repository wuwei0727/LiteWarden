package com.litewarden.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.litewarden.app.core.BiometricKeyStore
import com.litewarden.app.core.VaultRepository
import com.litewarden.app.core.vaultMessage
import kotlinx.coroutines.launch
import uniffi.litewarden_ffi.FfiSavedAccountInfo

@Composable
fun QuickUnlockCard(
    account: FfiSavedAccountInfo,
    repository: VaultRepository,
    subtitle: String,
    onUnlocked: () -> Unit,
    onCancel: () -> Unit,
) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val scope = rememberCoroutineScope()

    val bioEnabled = remember { BiometricKeyStore.isBiometricEnabled(context) }
    var usePin by remember(account.hasPin) { mutableStateOf(account.hasPin) }
    var secret by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    fun triggerBio() {
        if (activity == null) return
        BiometricKeyStore.authenticateAndDecrypt(
            activity = activity,
            subtitle = subtitle,
            onSuccess = { keyB64 ->
                scope.launch {
                    loading = true
                    runCatching { repository.unlockWithRawUserKey(keyB64) }
                        .onSuccess { onUnlocked() }
                        .onFailure { errorMsg = it.vaultMessage("解锁失败") }
                    loading = false
                }
            },
            onError = { msg ->
                if (!msg.contains("取消")) errorMsg = msg
            },
        )
    }

    LaunchedEffect(bioEnabled) {
        if (bioEnabled) triggerBio()
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = "解锁 LiteWarden",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = "$subtitle · ${account.email}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        if (account.hasPin) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = usePin,
                    onClick = { usePin = true; secret = ""; errorMsg = null },
                    label = { Text("PIN") },
                )
                FilterChip(
                    selected = !usePin,
                    onClick = { usePin = false; secret = ""; errorMsg = null },
                    label = { Text("主密码") },
                )
            }
        }

        OutlinedTextField(
            value = secret,
            onValueChange = { secret = it },
            label = { Text(if (usePin && account.hasPin) "PIN 码" else "主密码") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(
                keyboardType = if (usePin && account.hasPin) KeyboardType.NumberPassword else KeyboardType.Password
            ),
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth(),
        )

        if (errorMsg != null) {
            Text(
                text = errorMsg!!,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
            )
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onCancel, modifier = Modifier.weight(1f)) {
                Text("取消")
            }
            Button(
                onClick = {
                    scope.launch {
                        loading = true
                        errorMsg = null
                        runCatching {
                            if (usePin && account.hasPin) {
                                repository.unlockWithPin(secret)
                            } else {
                                repository.unlockWithMasterPassword(secret)
                            }
                        }.onSuccess {
                            onUnlocked()
                        }.onFailure {
                            errorMsg = it.vaultMessage("解锁失败")
                        }
                        loading = false
                    }
                },
                enabled = !loading && secret.isNotEmpty(),
                modifier = Modifier.weight(1f),
            ) {
                if (loading) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                } else {
                    Text("解锁")
                }
            }
        }

        if (bioEnabled) {
            OutlinedButton(
                onClick = { triggerBio() },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp),
            ) {
                Icon(Icons.Default.Fingerprint, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("使用生物识别")
            }
        }
    }
}
