package com.litewarden.app.ui.components

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.LinkOff
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Pin
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.litewarden.app.core.ClipboardHelper
import com.litewarden.app.core.FillRanking
import com.litewarden.app.core.VaultRepository
import com.litewarden.app.core.VaultUiState
import kotlinx.coroutines.launch
import uniffi.litewarden_ffi.FfiVaultCipher
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import com.litewarden.app.ui.screens.CipherDetailSheet

@Composable
fun FillPickerSheet(
    targetSubtitle: String?,
    packageName: String?,
    webDomain: String?,
    repository: VaultRepository,
    onFillCipher: ((FfiVaultCipher) -> Unit)?,
    startWithAll: Boolean = false,
    onReady: (suspend () -> Unit)? = null,
    loginFilter: ((FfiVaultCipher) -> Boolean)? = null,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val title = if (onFillCipher == null) "LiteWarden 快捷复制" else "LiteWarden 填充"
    var clearSecs by remember { mutableStateOf(30) }
    val uiState by repository.state.collectAsState()
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        repository.refreshState()
        clearSecs = runCatching { repository.getSetting("mobile_clipboard_clear_secs")?.toIntOrNull() }
            .getOrNull() ?: 30
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .clickable(
                indication = null,
                interactionSource = remember { MutableInteractionSource() },
            ) { onDismiss() },
        contentAlignment = Alignment.BottomCenter,
    ) {
        Surface(
            shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
            tonalElevation = 6.dp,
            shadowElevation = 12.dp,
            color = MaterialTheme.colorScheme.surface,
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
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
                        repository = repository,
                        subtitle = targetSubtitle ?: title,
                        onUnlocked = { scope.launch { repository.refreshState() } },
                        onCancel = onDismiss,
                    )
                    is VaultUiState.Unlocked -> if (onReady != null) {
                        LaunchedEffect(Unit) { onReady() }
                    } else {
                        var query by remember { mutableStateOf("") }
                        val allLogin = remember(s.snapshot.ciphers, loginFilter) {
                            s.snapshot.ciphers.filter {
                                !it.deleted && it.cipherType.toInt() == 1 && loginFilter?.invoke(it) != false
                            }
                        }
                        var detailId by remember { mutableStateOf<String?>(null) }
                        val detail = detailId?.let { id -> allLogin.find { it.id == id } }
                        if (detail != null) {
                            CipherDetailSheet(
                                cipher = detail,
                                folderName = s.snapshot.folders.find { it.id == detail.folderId }?.name,
                                repository = repository,
                                clipboardClearSecs = clearSecs,
                                onDismiss = { detailId = null },
                                onFill = onFillCipher?.let { fill -> { fill(detail) } },
                            )
                        }

                        var ranking by remember(packageName, webDomain) { mutableStateOf(FillRanking()) }
                        var ranked by remember(packageName, webDomain) { mutableStateOf(false) }
                        LaunchedEffect(packageName, webDomain, s.snapshot) {
                            ranking = runCatching { repository.fillRanking(packageName, webDomain) }
                                .getOrDefault(FillRanking())
                            ranked = true
                        }
                        fun updateRule(id: String, pin: Boolean) {
                            scope.launch {
                                runCatching {
                                    repository.updateFillRule(packageName, webDomain, ranking, id, pin)
                                    ranking = repository.fillRanking(packageName, webDomain)
                                }.onFailure { Toast.makeText(context, "无法保存推荐设置", Toast.LENGTH_SHORT).show() }
                            }
                        }
                        val scoped = onFillCipher != null && (!packageName.isNullOrBlank() || !webDomain.isNullOrBlank())
                        var showAll by remember(packageName, webDomain) { mutableStateOf(startWithAll) }
                        val onlyMatches = scoped && !showAll && query.isBlank()
                        val resultsState = rememberLazyListState()
                        LaunchedEffect(ranking, query, onlyMatches) { resultsState.scrollToItem(0) }
                        val recommendedIds = ranking.ids
                        val list = remember(allLogin, ranking, query, onlyMatches, loginFilter) {
                            val order = recommendedIds.withIndex().associate { it.value to it.index }
                            val q = query.trim().lowercase()
                            allLogin
                                .filter {
                                    if (onlyMatches) return@filter it.id in order ||
                                        (loginFilter != null && it.id == ranking.last && it.id !in ranking.excluded)
                                    q.isEmpty() || it.name.lowercase().contains(q) ||
                                        (it.username?.lowercase()?.contains(q) == true) ||
                                        it.uris.any { u -> u.lowercase().contains(q) }
                                }
                                .sortedBy {
                                    when {
                                        it.id in ranking.excluded -> Int.MAX_VALUE
                                        it.id == ranking.last && loginFilter != null -> -1
                                        else -> order[it.id] ?: if (it.id == ranking.last) order.size else order.size + 1
                                    }
                                }
                        }

                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp)
                                .padding(bottom = 16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(34.dp)
                                        .clip(CircleShape)
                                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Icon(
                                        Icons.Default.Lock,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                                Spacer(Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = title,
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    if (!targetSubtitle.isNullOrBlank()) {
                                        Text(
                                            text = targetSubtitle,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 2,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                                if (scoped && query.isBlank()) {
                                    TextButton(onClick = { showAll = !showAll }) {
                                        Text(if (showAll) "只看匹配" else "查看全部账号")
                                    }
                                }
                                IconButton(onClick = onDismiss) {
                                    Icon(Icons.Default.Close, contentDescription = "关闭")
                                }
                            }

                            OutlinedTextField(
                                value = query,
                                onValueChange = { query = it },
                                placeholder = { Text("搜索名称、账号或网址...") },
                                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                                trailingIcon = {
                                    if (query.isNotEmpty()) {
                                        IconButton(onClick = { query = "" }) {
                                            Icon(Icons.Default.Clear, contentDescription = "清空")
                                        }
                                    }
                                },
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )

                            if (list.isEmpty()) {
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(140.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        when {
                                            onlyMatches && !ranked -> "正在匹配账号…"
                                            onlyMatches -> "暂无匹配账号，可搜索或查看全部账号"
                                            else -> "未找到匹配的登录凭据"
                                        },
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            } else {
                                LazyColumn(
                                    state = resultsState,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(max = 380.dp),
                                    contentPadding = PaddingValues(vertical = 4.dp),
                                    verticalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    items(list, key = { it.id }) { cipher ->
                                        val isMatch = cipher.id in recommendedIds || cipher.id == ranking.last
                                        val avatarColor = avatarColorFor(cipher.name)
                                        Surface(
                                            shape = RoundedCornerShape(16.dp),
                                            color = if (isMatch) {
                                                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.28f)
                                            } else {
                                                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
                                            },
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clickable(onClickLabel = "查看详情") { detailId = cipher.id },
                                        ) {
                                            Column(
                                                modifier = Modifier.padding(start = 12.dp, end = 4.dp, top = 10.dp, bottom = 10.dp),
                                                verticalArrangement = Arrangement.spacedBy(10.dp),
                                            ) {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    Box(
                                                        modifier = Modifier
                                                            .size(38.dp)
                                                            .clip(CircleShape)
                                                            .background(avatarColor.copy(alpha = 0.16f)),
                                                        contentAlignment = Alignment.Center,
                                                    ) {
                                                        Text(
                                                            text = cipher.name.take(1).uppercase().ifEmpty { "?" },
                                                            color = avatarColor,
                                                            fontWeight = FontWeight.Bold,
                                                        )
                                                    }
                                                    Spacer(Modifier.width(12.dp))
                                                    Column(modifier = Modifier.weight(1f)) {
                                                        Row(
                                                            verticalAlignment = Alignment.CenterVertically,
                                                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                                                        ) {
                                                            Text(
                                                                text = cipher.name,
                                                                style = MaterialTheme.typography.titleSmall,
                                                                fontWeight = FontWeight.SemiBold,
                                                                maxLines = 1,
                                                                overflow = TextOverflow.Ellipsis,
                                                                modifier = Modifier.weight(1f, fill = false),
                                                            )
                                                            if (isMatch) {
                                                                Surface(
                                                                    shape = RoundedCornerShape(6.dp),
                                                                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.15f),
                                                                ) {
                                                                    Text(
                                                                        when (cipher.id) {
                                                                            ranking.pinned -> "已关联"
                                                                            ranking.last -> "上次使用"
                                                                            else -> "匹配"
                                                                        },
                                                                        style = MaterialTheme.typography.labelSmall,
                                                                        color = MaterialTheme.colorScheme.primary,
                                                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                                                    )
                                                                }
                                                            }
                                                        }
                                                        Text(
                                                            text = cipher.username?.takeIf { it.isNotBlank() } ?: "无用户名",
                                                            style = MaterialTheme.typography.bodySmall,
                                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                            maxLines = 1,
                                                            overflow = TextOverflow.Ellipsis,
                                                        )
                                                    }
                                                    if (onFillCipher != null) {
                                                        Spacer(Modifier.width(6.dp))
                                                        FilledTonalButton(
                                                            onClick = { onFillCipher(cipher) },
                                                            contentPadding = PaddingValues(horizontal = 14.dp),
                                                        ) { Text("填入") }
                                                        FillMenu(cipher, ranking, repository, clearSecs, onDismiss) { pin ->
                                                            updateRule(cipher.id, pin)
                                                        }
                                                    } else {
                                                        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, "查看详情")
                                                    }
                                                }
                                                if (onFillCipher == null) {
                                                    Row(
                                                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                                    ) {
                                                        CopyActions(cipher, repository, clearSecs, onDismiss) { label, icon, copy ->
                                                            OutlinedButton(onClick = copy, contentPadding = PaddingValues(horizontal = 8.dp)) {
                                                                Icon(icon, null, modifier = Modifier.size(16.dp))
                                                                Spacer(Modifier.width(4.dp))
                                                                Text(label, style = MaterialTheme.typography.labelMedium)
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    else -> {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(24.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text("请先打开 LiteWarden 并登录账号")
                        }
                    }
                }
            }
        }
    }
}

private fun avatarColorFor(name: String): Color {
    val palette = listOf(
        Color(0xFF2563EB),
        Color(0xFF0D9488),
        Color(0xFF7C3AED),
        Color(0xFFD97706),
        Color(0xFFDB2777),
        Color(0xFF059669),
    )
    return palette[Math.floorMod(name.hashCode(), palette.size)]
}

@Composable
private fun FillMenu(
    cipher: FfiVaultCipher,
    ranking: FillRanking,
    repository: VaultRepository,
    clearSecs: Int,
    onDismiss: () -> Unit,
    updateRule: (Boolean) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    val canCopy = !cipher.username.isNullOrBlank() || !cipher.password.isNullOrBlank() || !cipher.totpSecret.isNullOrBlank()
    if (!canCopy && ranking.key.isEmpty()) return
    Box {
        IconButton(onClick = { expanded = true }) {
            Icon(Icons.Default.MoreVert, contentDescription = "更多操作")
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            CopyActions(cipher, repository, clearSecs, onDismiss) { label, icon, copy ->
                DropdownMenuItem(
                    text = { Text("复制$label") },
                    leadingIcon = { Icon(icon, null) },
                    onClick = { expanded = false; copy() },
                )
            }
            if (ranking.key.isNotEmpty()) {
                val pinned = ranking.pinned == cipher.id
                val hidden = cipher.id in ranking.excluded
                if (canCopy) HorizontalDivider()
                DropdownMenuItem(
                    text = { Text(if (pinned) "取消关联" else "关联到此处") },
                    leadingIcon = { Icon(if (pinned) Icons.Default.LinkOff else Icons.Default.Link, null) },
                    onClick = { expanded = false; updateRule(true) },
                )
                DropdownMenuItem(
                    text = { Text(if (hidden) "恢复推荐" else "不再推荐") },
                    leadingIcon = { Icon(if (hidden) Icons.Default.Visibility else Icons.Default.VisibilityOff, null) },
                    onClick = { expanded = false; updateRule(false) },
                )
            }
        }
    }
}

@Composable
private fun CopyActions(
    cipher: FfiVaultCipher,
    repository: VaultRepository,
    clearSecs: Int,
    onDismiss: () -> Unit,
    action: @Composable (String, ImageVector, () -> Unit) -> Unit,
) {
    val context = LocalContext.current
    fun copy(label: String, value: String, sensitive: Boolean) {
        ClipboardHelper.copySensitive(context, label, value, isSensitive = sensitive, clearAfterSecs = clearSecs)
        Toast.makeText(context, "已复制$label", Toast.LENGTH_SHORT).show()
        if (sensitive) onDismiss()
    }
    cipher.username?.takeIf { it.isNotBlank() }?.let { username ->
        action("账号", Icons.Default.Person) { copy("账号", username, false) }
    }
    cipher.password?.takeIf { it.isNotBlank() }?.let { password ->
        action("密码", Icons.Default.Password) { copy("密码", password, true) }
    }
    cipher.totpSecret?.takeIf { it.isNotBlank() }?.let { secret ->
        action("验证码", Icons.Default.Pin) {
            runCatching { repository.generateTotp(secret) }
                .onSuccess { copy("验证码", it.code, true) }
                .onFailure { Toast.makeText(context, "无法生成验证码", Toast.LENGTH_SHORT).show() }
        }
    }
}
