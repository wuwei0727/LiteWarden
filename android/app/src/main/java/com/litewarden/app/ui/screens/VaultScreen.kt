package com.litewarden.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.material.icons.filled.Star
import androidx.compose.runtime.LaunchedEffect
import kotlinx.coroutines.CancellationException
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
import com.litewarden.app.core.VaultRepository
import com.litewarden.app.core.vaultMessage
import kotlinx.coroutines.launch
import uniffi.litewarden_ffi.FfiVaultCipher
import uniffi.litewarden_ffi.FfiVaultSnapshot


@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainVaultShell(
    snapshot: FfiVaultSnapshot,
    repository: VaultRepository,
    clipboardClearSecs: Int,
    onClipboardClearSecsChange: (Int) -> Unit,
    autoLockMinutes: Int,
    onAutoLockMinutesChange: (Int) -> Unit,
    preventScreenshots: Boolean,
    onPreventScreenshotsChange: (Boolean) -> Unit,
    autoCopyTotpOnFill: Boolean,
    onAutoCopyTotpOnFillChange: (Boolean) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var currentTab by remember { mutableIntStateOf(0) } // 0: 密码库, 1: 生成器, 2: 设置
    var selectedId by remember { mutableStateOf<String?>(null) }
    var query by remember { mutableStateOf("") }
    var filterKey by remember { mutableStateOf("all") }
    val listState = rememberLazyListState()
    val chipState = rememberLazyListState()
    LaunchedEffect(query, filterKey) { listState.scrollToItem(0) }
    LaunchedEffect(snapshot.folders, filterKey) {
        if (filterKey.startsWith("folder:") && snapshot.folders.none { "folder:${it.id}" == filterKey }) {
            filterKey = "all"
            chipState.scrollToItem(0)
        }
    }
    var editingCipher by remember { mutableStateOf<FfiVaultCipher?>(null) }
    var creatingNew by remember { mutableStateOf(false) }
    val syncing by repository.syncing.collectAsState()
    var showFolderManager by remember { mutableStateOf(false) }

    fun triggerSync() {
        if (syncing) return
        scope.launch {
            try {
                if (repository.syncVault()) {
                    Toast.makeText(context, "同步成功", Toast.LENGTH_SHORT).show()
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                Toast.makeText(context, error.vaultMessage("同步失败"), Toast.LENGTH_LONG).show()
            }
        }
    }

    if (creatingNew || editingCipher != null) {
        CipherEditorScreen(
            existing = editingCipher,
            folders = snapshot.folders,
            repository = repository,
            onClose = {
                creatingNew = false
                editingCipher = null
            },
        )
        return
    }

    Scaffold(
        topBar = {
            if (currentTab == 0) {
                TopAppBar(
                    title = {
                        Column {
                            Text("密码库", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                            Text(
                                text = if (syncing) "正在同步，可继续使用本地密码库" else snapshot.profile.email,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    },
                    actions = {
                        IconButton(onClick = { showFolderManager = true }) {
                            Icon(Icons.Default.CreateNewFolder, contentDescription = "文件夹管理")
                        }
                        IconButton(
                            onClick = { triggerSync() },
                            enabled = !syncing,
                        ) {
                            Icon(Icons.Default.Sync, contentDescription = "同步")
                        }
                        IconButton(onClick = { scope.launch { repository.lock() } }) {
                            Icon(Icons.Default.Lock, contentDescription = "立即锁定")
                        }
                    },
                )
            }
        },
        floatingActionButton = {
            if (currentTab == 0) {
                FloatingActionButton(onClick = { creatingNew = true }) {
                    Icon(Icons.Default.Add, contentDescription = "新建条目")
                }
            }
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                NavigationBarItem(
                    selected = currentTab == 0,
                    onClick = { currentTab = 0 },
                    icon = { Icon(Icons.Default.VpnKey, contentDescription = null) },
                    label = { Text("密码库") },
                )
                NavigationBarItem(
                    selected = currentTab == 1,
                    onClick = { currentTab = 1 },
                    icon = { Icon(Icons.Default.Casino, contentDescription = null) },
                    label = { Text("生成器") },
                )
                NavigationBarItem(
                    selected = currentTab == 2,
                    onClick = { currentTab = 2 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                    label = { Text("设置") },
                )
            }
        },
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding)
                .imePadding(),
            contentAlignment = Alignment.TopCenter,
        ) {
            when (currentTab) {
                0 -> PullToRefreshBox(
                    isRefreshing = syncing,
                    onRefresh = { triggerSync() },
                    modifier = Modifier.widthIn(max = 760.dp).fillMaxSize(),
                ) {
                    VaultListTab(
                        snapshot = snapshot,
                        clipboardClearSecs = clipboardClearSecs,
                        query = query,
                        onQueryChange = { query = it },
                        filterKey = filterKey,
                        onFilterChange = { filterKey = it },
                        listState = listState,
                        chipState = chipState,
                        onSelectCipher = { selectedId = it.id },
                    )
                }
                1 -> GeneratorScreen(
                    repository = repository,
                    clipboardClearSecs = clipboardClearSecs,
                )
                2 -> SettingsScreen(
                    snapshot = snapshot,
                    repository = repository,
                    clipboardClearSecs = clipboardClearSecs,
                    onClipboardClearSecsChange = onClipboardClearSecsChange,
                    autoLockMinutes = autoLockMinutes,
                    onAutoLockMinutesChange = onAutoLockMinutesChange,
                    preventScreenshots = preventScreenshots,
                    onPreventScreenshotsChange = onPreventScreenshotsChange,
                    autoCopyTotpOnFill = autoCopyTotpOnFill,
                    onAutoCopyTotpOnFillChange = onAutoCopyTotpOnFillChange,
                )
            }
        }
    }

    selectedId?.let { id ->
        val freshCipher = snapshot.ciphers.find { it.id == id }
        if (freshCipher == null) {
            LaunchedEffect(id) { selectedId = null }
            return@let
        }
        val folderName = freshCipher.folderId?.let { fid ->
            snapshot.folders.find { it.id == fid }?.name
        }
        CipherDetailSheet(
            cipher = freshCipher,
            folderName = folderName,
            repository = repository,
            clipboardClearSecs = clipboardClearSecs,
            onDismiss = { selectedId = null },
            onEdit = {
                selectedId = null
                editingCipher = freshCipher
            },
        )
    }

    if (showFolderManager) {
        FolderManagerDialog(
            snapshot = snapshot,
            repository = repository,
            onDismiss = { showFolderManager = false },
        )
    }
}

@Composable
private fun FolderManagerDialog(
    snapshot: FfiVaultSnapshot,
    repository: VaultRepository,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var newName by remember { mutableStateOf("") }
    var renamingId by remember { mutableStateOf<String?>(null) }
    var renameText by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("文件夹管理") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    OutlinedTextField(
                        value = newName,
                        onValueChange = { newName = it },
                        placeholder = { Text("新文件夹名称") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        enabled = !busy && newName.isNotBlank(),
                        onClick = {
                            val name = newName.trim()
                            scope.launch {
                                busy = true
                                runCatching { repository.createFolder(name) }
                                    .onSuccess {
                                        newName = ""
                                        Toast.makeText(context, "已创建文件夹", Toast.LENGTH_SHORT).show()
                                    }
                                    .onFailure {
                                        Toast.makeText(context, it.vaultMessage("创建失败"), Toast.LENGTH_SHORT).show()
                                    }
                                busy = false
                            }
                        },
                    ) { Text("新建") }
                }

                if (snapshot.folders.isEmpty()) {
                    Text(
                        "暂无自定义文件夹",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    snapshot.folders.forEach { folder ->
                        if (renamingId == folder.id) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                OutlinedTextField(
                                    value = renameText,
                                    onValueChange = { renameText = it },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(
                                    enabled = !busy && renameText.isNotBlank(),
                                    onClick = {
                                        val next = renameText.trim()
                                        scope.launch {
                                            busy = true
                                            runCatching { repository.renameFolder(folder.id, next) }
                                                .onSuccess { renamingId = null }
                                                .onFailure {
                                                    Toast.makeText(context, it.vaultMessage("重命名失败"), Toast.LENGTH_SHORT).show()
                                                }
                                            busy = false
                                        }
                                    },
                                ) { Text("保存") }
                            }
                        } else {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = folder.name,
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.weight(1f),
                                )
                                IconButton(
                                    enabled = !busy,
                                    onClick = {
                                        renamingId = folder.id
                                        renameText = folder.name
                                    },
                                ) {
                                    Icon(Icons.Default.Edit, contentDescription = "重命名", modifier = Modifier.size(18.dp))
                                }
                                IconButton(
                                    enabled = !busy,
                                    onClick = {
                                        scope.launch {
                                            busy = true
                                            runCatching { repository.deleteFolder(folder.id) }
                                                .onFailure {
                                                    Toast.makeText(context, it.vaultMessage("删除失败"), Toast.LENGTH_SHORT).show()
                                                }
                                            busy = false
                                        }
                                    },
                                ) {
                                    Icon(
                                        Icons.Default.Delete,
                                        contentDescription = "删除",
                                        tint = MaterialTheme.colorScheme.error,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("完成") }
        },
    )
}

@Composable
private fun VaultListTab(
    snapshot: FfiVaultSnapshot,
    clipboardClearSecs: Int,
    query: String,
    onQueryChange: (String) -> Unit,
    filterKey: String,
    onFilterChange: (String) -> Unit,
    listState: LazyListState,
    chipState: LazyListState,
    onSelectCipher: (FfiVaultCipher) -> Unit,
) {
    val context = LocalContext.current
    val categories = remember(snapshot.folders) {
        listOf(
            "all" to "全部", "fav" to "收藏", "type:1" to "登录",
            "passkeys" to "通行密钥", "type:2" to "笔记", "type:3" to "卡片",
            "type:4" to "身份", "type:$databaseType" to "数据库", "trash" to "回收站",
        ) + snapshot.folders.map { "folder:${it.id}" to it.name }
    }
    val filtered = remember(snapshot.ciphers, query, filterKey) {
        val q = query.trim()
        snapshot.ciphers.filter { c ->
            val matchCat = when {
                filterKey == "trash" -> c.deleted
                c.deleted -> false
                filterKey == "all" -> true
                filterKey == "fav" -> c.favorite
                filterKey == "passkeys" -> c.passkeys.isNotEmpty()
                filterKey.startsWith("type:") -> {
                    val t = filterKey.removePrefix("type:").toIntOrNull()
                    c.entryType() == t
                }
                filterKey.startsWith("folder:") -> {
                    c.folderId == filterKey.removePrefix("folder:")
                }
                else -> true
            }
            if (!matchCat) return@filter false
            if (q.isEmpty()) return@filter true
            c.name.contains(q, ignoreCase = true) ||
                (c.username?.contains(q, ignoreCase = true) == true) ||
                c.uris.any { it.contains(q, ignoreCase = true) } ||
                (c.entryType() == databaseType && readDatabase(c.fields).first.any { (key, value) ->
                    !databaseSecret(key) && value.contains(q, ignoreCase = true)
                })
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        OutlinedTextField(
            value = query,
            onValueChange = onQueryChange,
            placeholder = { Text("搜索名称、账号或网址") },
            leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
            trailingIcon = {
                if (query.isNotEmpty()) {
                    IconButton(onClick = { onQueryChange("") }) {
                        Icon(Icons.Default.Clear, contentDescription = "清空")
                    }
                }
            },
            singleLine = true,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
        )

        LazyRow(
            state = chipState,
            contentPadding = PaddingValues(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(categories, key = { it.first }) { (id, label) ->
                FilterChip(
                    selected = filterKey == id,
                    onClick = { onFilterChange(id) },
                    label = {
                        Text(label, Modifier.widthIn(max = 180.dp), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    },
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                if (query.isBlank()) categories.firstOrNull { it.first == filterKey }?.second ?: "全部" else "搜索结果",
                modifier = Modifier.weight(1f),
                style = MaterialTheme.typography.titleSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text("共 ${filtered.size} 条", style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        if (filtered.isEmpty()) {
            Column(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    text = if (query.isBlank()) "当前分类暂无条目" else "未找到匹配条目",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (query.isNotBlank()) {
                    TextButton(onClick = { onQueryChange("") }) { Text("清空搜索") }
                }
            }
        } else {
            LazyColumn(
                state = listState,
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 96.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(filtered, key = { it.id }) { cipher ->
                    CipherListItemCard(
                        cipher = cipher,
                        onClick = { onSelectCipher(cipher) },
                        onCopyUser = {
                            cipher.username?.let { u ->
                                ClipboardHelper.copySensitive(context, "账号", u, isSensitive = false, clearAfterSecs = clipboardClearSecs)
                                Toast.makeText(context, "已复制账号", Toast.LENGTH_SHORT).show()
                            }
                        },
                        onCopyPassword = {
                            cipher.password?.let { p ->
                                ClipboardHelper.copySensitive(context, "密码", p, isSensitive = true, clearAfterSecs = clipboardClearSecs)
                                Toast.makeText(context, "已复制密码", Toast.LENGTH_SHORT).show()
                            }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun CipherListItemCard(
    cipher: FfiVaultCipher,
    onClick: () -> Unit,
    onCopyUser: () -> Unit,
    onCopyPassword: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier.padding(start = 12.dp, end = 4.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            val avatarColor = avatarColorFor(cipher.name)
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp))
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
                    if (cipher.favorite) {
                        Icon(Icons.Default.Star, "已收藏", Modifier.size(16.dp), tint = Color(0xFFE59A18))
                    }
                    if (cipher.hasTotp) {
                        Badge(containerColor = MaterialTheme.colorScheme.primaryContainer) { Text("2FA") }
                    }
                    if (cipher.passkeys.isNotEmpty()) {
                        Badge(containerColor = MaterialTheme.colorScheme.secondaryContainer) { Text("PK") }
                    }
                }
                val sub = cipher.username?.takeIf { it.isNotBlank() }
                    ?: cipher.uris.firstOrNull()
                    ?: cipherTypeLabel(cipher.entryType())
                Text(
                    text = sub,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            if (!cipher.username.isNullOrBlank()) {
                IconButton(onClick = onCopyUser) {
                    Icon(
                        Icons.Default.Person,
                        contentDescription = "复制账号",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (!cipher.password.isNullOrBlank()) {
                IconButton(onClick = onCopyPassword) {
                    Icon(
                        Icons.Default.Password,
                        contentDescription = "复制密码",
                        tint = MaterialTheme.colorScheme.primary,
                    )
                }
            } else if (cipher.notes != null && cipher.cipherType.toInt() == 2) {
                IconButton(onClick = onClick) {
                    Icon(
                        Icons.Default.ContentCopy,
                        contentDescription = "查看",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

private val AvatarPalette = listOf(
    Color(0xFF2563EB),
    Color(0xFF0D9488),
    Color(0xFF7C3AED),
    Color(0xFFD97706),
    Color(0xFFDB2777),
    Color(0xFF059669),
)

private fun avatarColorFor(name: String): Color {
    val idx = Math.floorMod(name.hashCode(), AvatarPalette.size)
    return AvatarPalette[idx]
}
