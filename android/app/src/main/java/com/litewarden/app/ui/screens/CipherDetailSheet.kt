package com.litewarden.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.RestoreFromTrash
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.litewarden.app.core.ClipboardHelper
import com.litewarden.app.core.VaultRepository
import com.litewarden.app.core.vaultMessage
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.litewarden_ffi.FfiTotpCode
import uniffi.litewarden_ffi.FfiVaultCipher

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CipherDetailSheet(
    cipher: FfiVaultCipher,
    folderName: String?,
    repository: VaultRepository,
    clipboardClearSecs: Int,
    onDismiss: () -> Unit,
    onEdit: (() -> Unit)? = null,
    onFill: (() -> Unit)? = null,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var showPassword by remember(cipher.id) { mutableStateOf(false) }
    var totpCode by remember(cipher.id) { mutableStateOf<FfiTotpCode?>(null) }
    var confirmPermanentDelete by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }

    LaunchedEffect(cipher.totpSecret) {
        val secret = cipher.totpSecret?.takeIf { it.isNotBlank() }
        if (secret == null) {
            totpCode = null
            return@LaunchedEffect
        }
        while (true) {
            totpCode = runCatching { repository.generateTotp(secret) }.getOrNull()
            delay(1000L)
        }
    }

    fun copy(label: String, value: String, sensitive: Boolean = true) {
        ClipboardHelper.copySensitive(
            context = context,
            label = label,
            value = value,
            isSensitive = sensitive,
            clearAfterSecs = clipboardClearSecs,
        )
        Toast.makeText(context, "已复制 $label", Toast.LENGTH_SHORT).show()
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = cipher.name,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                    )
                    val subtitle = listOfNotNull(
                        cipherTypeLabel(cipher.entryType()),
                        folderName,
                        cipher.organizationName,
                    ).joinToString(" · ")
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (onEdit != null && !cipher.deleted && cipher.organizationId == null) {
                    IconButton(onClick = onEdit) {
                        Icon(Icons.Default.Edit, contentDescription = "编辑")
                    }
                }
            }

            if (onFill != null) {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedButton(onClick = onDismiss) { Text("返回列表") }
                    Button(onClick = onFill, modifier = Modifier.weight(1f)) { Text("填入") }
                }
            }

            if (!cipher.username.isNullOrBlank()) {
                DetailCopyRow(
                    label = "用户名 / 账号",
                    value = cipher.username!!,
                    onCopy = { copy("用户名", cipher.username!!, sensitive = false) },
                )
            }

            if (!cipher.password.isNullOrBlank()) {
                val pwd = cipher.password!!
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "密码",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = if (showPassword) pwd else "••••••••••••",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                        IconButton(onClick = { showPassword = !showPassword }) {
                            Icon(
                                if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                contentDescription = null,
                            )
                        }
                        IconButton(onClick = { copy("密码", pwd, sensitive = true) }) {
                            Icon(Icons.Default.ContentCopy, contentDescription = "复制密码")
                        }
                    }
                }
            }

            if (totpCode != null) {
                val totp = totpCode!!
                val progress = (totp.remainingSecs.toFloat() / totp.period.coerceAtLeast(1u).toFloat())
                    .coerceIn(0f, 1f)
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.38f)
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column {
                                Text(
                                    "动态验证码 (TOTP)",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = totp.code,
                                    style = MaterialTheme.typography.headlineSmall,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    "${totp.remainingSecs}s",
                                    style = MaterialTheme.typography.labelMedium,
                                )
                                IconButton(onClick = { copy("验证码", totp.code, sensitive = true) }) {
                                    Icon(Icons.Default.ContentCopy, contentDescription = "复制验证码")
                                }
                            }
                        }
                        LinearProgressIndicator(
                            progress = { progress },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }

            if (cipher.passkeys.isNotEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Default.Key,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                "Passkey 通行密钥 (${cipher.passkeys.size})",
                                style = MaterialTheme.typography.labelLarge,
                            )
                        }
                        cipher.passkeys.forEach { pk ->
                            Text(
                                text = "${pk.rpId} · ${pk.userName ?: pk.userDisplayName ?: "默认用户"}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }

            cipher.card?.let { card ->
                val pairs = listOfNotNull(
                    card.cardholderName?.takeIf { it.isNotBlank() }?.let { "持卡人" to it },
                    card.brand?.takeIf { it.isNotBlank() }?.let { "品牌" to cardBrandLabel(it) },
                    card.number?.takeIf { it.isNotBlank() }?.let { "卡号" to it },
                    listOfNotNull(card.expMonth?.takeIf { it.isNotBlank() }?.padStart(2, '0'), card.expYear)
                        .filter { it.isNotBlank() }
                        .takeIf { it.isNotEmpty() }
                        ?.joinToString("/")
                        ?.let { "有效期" to it },
                    card.code?.takeIf { it.isNotBlank() }?.let { "安全码" to it },
                )
                pairs.forEach { (k, v) ->
                    DetailCopyRow(label = k, value = v, onCopy = { copy(k, v) })
                }
            }

            val profile = if (cipher.cipherType.toInt() == 4) readProfile(cipher.identity, cipher.fields) else null
            profile?.first?.sections()?.forEach { section ->
                Text(section.title, style = MaterialTheme.typography.titleSmall)
                section.rows.forEach { (k, v) ->
                    androidx.compose.runtime.key(cipher.id, section.title, k) {
                        DetailCopyRow(label = k, value = v, secret = k == "证件号码",
                            onCopy = { copy(k, v, sensitive = true) })
                    }
                }
            }

            val addresses = addressEntries(cipher.uriEntries, cipher.uris).filterNot { it.uri.isDesktopRule() }
            if (addresses.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        "网站与应用",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    addresses.forEach { entry ->
                        val uri = entry.uri
                        val kind = if (uri.isMobileAddress()) "应用" else "网站"
                        DetailCopyRow(
                            label = listOfNotNull(kind, entry.ruleLabel()).joinToString(" · "),
                            value = uri,
                            onCopy = { copy("URI", uri, sensitive = false) },
                        )
                    }
                }
            }

            val rows = if (cipher.entryType() == databaseType) {
                val (data, custom) = readDatabase(cipher.fields)
                databaseFields(data, display = true) + custom
            } else profile?.second ?: cipher.fields
            rows.forEach { field ->
                DetailCopyRow(
                    label = field.name.ifBlank { "自定义字段" },
                    value = if (field.fieldType.toInt() == 1) "••••••" else field.value,
                    onCopy = { copy(field.name, field.value, sensitive = field.fieldType.toInt() == 1) },
                )
            }

            if (!cipher.notes.isNullOrBlank()) {
                DetailCopyRow(
                    label = "备注",
                    value = cipher.notes!!,
                    onCopy = { copy("备注", cipher.notes!!, sensitive = false) },
                )
            }

            if (onEdit != null && cipher.organizationId == null) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (cipher.deleted) {
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    busy = true
                                    runCatching { repository.restoreCipher(cipher.id) }
                                        .onSuccess { onDismiss() }
                                        .onFailure {
                                            Toast.makeText(context, it.vaultMessage("恢复失败"), Toast.LENGTH_SHORT).show()
                                        }
                                    busy = false
                                }
                            },
                            enabled = !busy,
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Default.RestoreFromTrash, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("恢复条目")
                        }
                        OutlinedButton(
                            onClick = { confirmPermanentDelete = true },
                            enabled = !busy,
                            colors = ButtonDefaults.outlinedButtonColors(
                                contentColor = MaterialTheme.colorScheme.error
                            ),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Default.Delete, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("永久删除")
                        }
                    } else {
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    busy = true
                                    runCatching { repository.softDeleteCipher(cipher.id) }
                                        .onSuccess { onDismiss() }
                                        .onFailure {
                                            Toast.makeText(context, it.vaultMessage("删除失败"), Toast.LENGTH_SHORT).show()
                                        }
                                    busy = false
                                }
                            },
                            enabled = !busy,
                            colors = ButtonDefaults.outlinedButtonColors(
                                contentColor = MaterialTheme.colorScheme.error
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Icon(Icons.Default.Delete, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("移入回收站")
                        }
                    }
                }
            }
        }
    }

    if (confirmPermanentDelete) {
        AlertDialog(
            onDismissRequest = { confirmPermanentDelete = false },
            title = { Text("永久删除条目？") },
            text = { Text("此操作无法撤销，将从云端与本地同时删除「${cipher.name}」。") },
            confirmButton = {
                TextButton(onClick = {
                    confirmPermanentDelete = false
                    scope.launch {
                        busy = true
                        runCatching { repository.permanentDeleteCipher(cipher.id) }
                            .onSuccess { onDismiss() }
                            .onFailure {
                                Toast.makeText(context, it.vaultMessage("删除失败"), Toast.LENGTH_SHORT).show()
                            }
                        busy = false
                    }
                }) {
                    Text("永久删除", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmPermanentDelete = false }) {
                    Text("取消")
                }
            },
        )
    }
}

@Composable
private fun DetailCopyRow(
    label: String,
    value: String,
    secret: Boolean = false,
    onCopy: () -> Unit,
) {
    var visible by remember(value) { mutableStateOf(false) }
    val focused = androidx.compose.ui.platform.LocalWindowInfo.current.isWindowFocused
    LaunchedEffect(focused) { if (!focused) visible = false }
    Card(
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    label,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(2.dp))
                Text(if (secret && !(focused && visible)) "••••••••" else value, style = MaterialTheme.typography.bodyMedium)
            }
            if (secret) IconButton(onClick = { visible = !visible }) {
                Icon(if (visible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                    contentDescription = if (visible) "隐藏证件号码" else "显示证件号码")
            }
            IconButton(onClick = onCopy) {
                Icon(Icons.Default.ContentCopy, contentDescription = "复制")
            }
        }
    }
}

fun cipherTypeLabel(type: Int): String = when (type) {
    databaseType -> "数据库"
    1 -> "登录"
    2 -> "安全笔记"
    3 -> "银行卡"
    4 -> "身份"
    else -> "其他"
}
