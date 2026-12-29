package com.litewarden.app.ui.screens

import android.Manifest
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.autofill.AutofillManager
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.ContentPasteGo
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockClock
import androidx.compose.material.icons.filled.NotificationsActive
import androidx.compose.material.icons.filled.Pin
import androidx.compose.material.icons.filled.ScreenshotMonitor
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.Widgets
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.litewarden.app.R
import com.litewarden.app.autofill.AutofillDiagLog
import com.litewarden.app.core.BiometricKeyStore
import com.litewarden.app.core.ClipboardHelper
import com.litewarden.app.core.VaultRepository
import com.litewarden.app.core.vaultMessage
import com.litewarden.app.accessibility.LiteWardenAccessibilityService
import com.litewarden.app.tile.QuickFillNotification
import com.litewarden.app.tile.QuickFillTileService
import kotlinx.coroutines.launch
import uniffi.litewarden_ffi.FfiVaultSnapshot

@Composable
fun SettingsScreen(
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
    val activity = context as? FragmentActivity
    val scope = rememberCoroutineScope()

    val bioSupported = remember { BiometricKeyStore.isHardwareAvailable(context) }
    var bioEnabled by remember { mutableStateOf(BiometricKeyStore.isBiometricEnabled(context)) }
    var hasPin by remember { mutableStateOf(false) }

    var helperEnabled by remember { mutableStateOf(false) }
    var autofillEnabled by remember { mutableStateOf(false) }
    var quickNotifyEnabled by remember { mutableStateOf(QuickFillNotification.isEnabled(context)) }

    val notifyPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            QuickFillNotification.setEnabled(context, true)
            quickNotifyEnabled = true
            Toast.makeText(context, "已开启通知栏常驻快捷填充", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(context, "未授予通知权限，请到系统设置开启", Toast.LENGTH_LONG).show()
        }
    }

    var showPinDialog by remember { mutableStateOf(false) }
    var pinInput by remember { mutableStateOf("") }
    var showAutoLockDialog by remember { mutableStateOf(false) }
    var showClipboardDialog by remember { mutableStateOf(false) }
    var showLogoutConfirm by remember { mutableStateOf(false) }
    var showDiagLogDialog by remember { mutableStateOf(false) }
    var diagLogText by remember { mutableStateOf("") }

    fun refreshSystemStatus() {
        helperEnabled = LiteWardenAccessibilityService.current != null
        val afm = context.getSystemService(AutofillManager::class.java)
        autofillEnabled = afm?.hasEnabledAutofillServices() == true
    }

    LaunchedEffect(Unit) {
        hasPin = repository.getSetting("mobile_pin_payload") != null
        refreshSystemStatus()
    }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        refreshSystemStatus()
    }

    Column(
        modifier = Modifier
            .widthIn(max = 720.dp)
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            text = "设置与安全",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
        )

        // 1. 账号信息卡片
        Surface(
            shape = RoundedCornerShape(16.dp),
            tonalElevation = 1.dp,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier.padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = snapshot.profile.email.take(1).uppercase().ifEmpty { "U" },
                        color = MaterialTheme.colorScheme.primary,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                }
                Spacer(Modifier.width(14.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = snapshot.profile.email,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = snapshot.profile.serverUrl,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "上次同步：${formatSyncTime(snapshot.syncedAt)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        // 2. 解锁与安全策略
        SettingsSectionHeader("安全与解锁")
        Surface(
            shape = RoundedCornerShape(16.dp),
            tonalElevation = 1.dp,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column {
                SettingsSwitchRow(
                    icon = Icons.Default.Fingerprint,
                    title = "生物识别解锁",
                    subtitle = if (bioSupported) "指纹或面容解密会话密钥" else "设备未配置强生物识别",
                    checked = bioEnabled,
                    enabled = bioSupported,
                    onCheckedChange = { enable ->
                        if (enable) {
                            if (activity == null) return@SettingsSwitchRow
                            scope.launch {
                                runCatching { repository.exportUserKeyB64() }
                                    .onSuccess { keyB64 ->
                                        BiometricKeyStore.authenticateAndEncrypt(
                                            activity = activity,
                                            userKeyB64 = keyB64,
                                            onSuccess = {
                                                bioEnabled = true
                                                Toast.makeText(context, "生物识别已启用", Toast.LENGTH_SHORT).show()
                                            },
                                            onError = { msg ->
                                                Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                                            },
                                        )
                                    }
                                    .onFailure {
                                        Toast.makeText(context, it.vaultMessage("无法启用"), Toast.LENGTH_SHORT).show()
                                    }
                            }
                        } else {
                            BiometricKeyStore.clearBiometricKey(context)
                            bioEnabled = false
                        }
                    },
                )
                HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                SettingsActionRow(
                    icon = Icons.Default.Pin,
                    title = "PIN 码解锁",
                    subtitle = if (hasPin) "已启用（输错 5 次自动清除）" else "未设置",
                    trailingText = if (hasPin) "清除" else "设置",
                    onClick = {
                        if (hasPin) {
                            scope.launch {
                                repository.clearPin()
                                hasPin = false
                                Toast.makeText(context, "PIN 已清除", Toast.LENGTH_SHORT).show()
                            }
                        } else {
                            showPinDialog = true
                        }
                    },
                )
                HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                SettingsActionRow(
                    icon = Icons.Default.LockClock,
                    title = "切后台自动锁定",
                    subtitle = "离开应用超过设定时间后锁定",
                    trailingText = if (autoLockMinutes == 0) "从不" else "$autoLockMinutes 分钟",
                    onClick = { showAutoLockDialog = true },
                )
                HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                SettingsActionRow(
                    icon = Icons.Default.ContentPasteGo,
                    title = "剪贴板自动清空",
                    subtitle = "复制敏感信息后定时清空",
                    trailingText = if (clipboardClearSecs == 0) "不清空" else "$clipboardClearSecs 秒",
                    onClick = { showClipboardDialog = true },
                )
                HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                SettingsSwitchRow(
                    icon = Icons.Default.ScreenshotMonitor,
                    title = "禁止截屏与录屏",
                    subtitle = "防止密码库内容被截屏或出现在多任务预览",
                    checked = preventScreenshots,
                    enabled = true,
                    onCheckedChange = onPreventScreenshotsChange,
                )
            }
        }

        // 3. 系统级自动填充与 Passkey
        SettingsSectionHeader("系统自动填充与 Passkey")
        Surface(
            shape = RoundedCornerShape(16.dp),
            tonalElevation = 1.dp,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column {
                SettingsStatusRow(
                    icon = Icons.Default.AutoFixHigh,
                    title = "系统自动填充服务",
                    subtitle = "点击登录框，在键盘或输入框旁选择账号，无需无障碍",
                    active = autofillEnabled,
                    activeText = "已开启",
                    inactiveText = "去开启",
                    onClick = {
                        val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                            data = Uri.parse("package:${context.packageName}")
                        }
                        runCatching { context.startActivity(intent) }
                            .onFailure {
                                Toast.makeText(context, "请在系统设置 → 密码与自动填充中选择 LiteWarden", Toast.LENGTH_LONG).show()
                            }
                    },
                )
                HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                SettingsStatusRow(
                    icon = Icons.Default.AutoFixHigh,
                    title = "辅助填充（可选）",
                    subtitle = "仅用于从通知栏或磁贴直接填写其他 App，需允许读取登录窗口",
                    active = helperEnabled,
                    activeText = "已开启",
                    inactiveText = "未开启",
                    onClick = {
                        runCatching { context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                            .onFailure { Toast.makeText(context, "请在无障碍设置中选择 LiteWarden 辅助填充", Toast.LENGTH_LONG).show() }
                    },
                )
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    SettingsActionRow(
                        icon = Icons.Default.Key,
                        title = "系统密码与通行密钥",
                        subtitle = "在支持的应用中选择账号密码或使用通行密钥",
                        trailingText = "设置",
                        onClick = {
                            val intent = Intent("android.settings.CREDENTIAL_PROVIDER").apply {
                                data = Uri.parse("package:${context.packageName}")
                            }
                            runCatching { context.startActivity(intent) }
                                .onFailure {
                                    runCatching {
                                        context.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
                                    }
                                }
                        },
                    )
                }
                HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                SettingsSwitchRow(
                    icon = Icons.Default.Timer,
                    title = "填充后自动复制 TOTP",
                    subtitle = "填入带 2FA 的账号后自动复制 6 位动态验证码",
                    checked = autoCopyTotpOnFill,
                    enabled = true,
                    onCheckedChange = onAutoCopyTotpOnFillChange,
                )
                HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                SettingsSwitchRow(
                    icon = Icons.Default.NotificationsActive,
                    title = "通知栏常驻快捷填充",
                    subtitle = "快速查找和复制账号、密码或验证码",
                    checked = quickNotifyEnabled,
                    enabled = true,
                    onCheckedChange = { enable ->
                        if (enable) {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                                PackageManager.PERMISSION_GRANTED
                            ) {
                                notifyPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            } else {
                                QuickFillNotification.setEnabled(context, true)
                                quickNotifyEnabled = true
                                Toast.makeText(context, "已显示在通知栏", Toast.LENGTH_SHORT).show()
                            }
                        } else {
                            QuickFillNotification.setEnabled(context, false)
                            quickNotifyEnabled = false
                        }
                    },
                )
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    SettingsActionRow(
                        icon = Icons.Default.Widgets,
                        title = "添加控制中心快捷磁贴",
                        subtitle = "一键将「LiteWarden 填充」添加到下拉开关",
                        trailingText = "添加",
                        onClick = {
                            val sbm = context.getSystemService(StatusBarManager::class.java)
                            sbm?.requestAddTileService(
                                ComponentName(context, QuickFillTileService::class.java),
                                "LiteWarden 填充",
                                Icon.createWithResource(context, R.drawable.ic_stat_litewarden),
                                ContextCompat.getMainExecutor(context),
                            ) { result ->
                                val msg = when (result) {
                                    StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED -> "已添加到控制中心"
                                    StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED -> "磁贴已在控制中心中"
                                    else -> "未添加（可在控制中心编辑页手动添加）"
                                }
                                Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                            }
                        },
                    )
                }
                HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                SettingsActionRow(
                    icon = Icons.Default.AutoFixHigh,
                    title = "自动填充诊断日志",
                    subtitle = "排查系统是否已分发填充请求",
                    trailingText = "查看",
                    onClick = {
                        diagLogText = AutofillDiagLog.read(context)
                        showDiagLogDialog = true
                    },
                )
            }
        }

        Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.35f),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = "先在系统中选择 LiteWarden。Chrome 还需在「设置 → 自动填充服务」选择「使用其他服务自动填充」，按提示重启浏览器。\n登录后点验证器输入框，选择「填入动态验证码」。没有建议时可长按输入框选择「自动填充」，或用通知栏、磁贴复制。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(12.dp),
            )
        }

        // 4. 账号操作
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Button(
                onClick = { scope.launch { repository.lock() } },
                modifier = Modifier.weight(1f),
            ) {
                Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("立即锁定")
            }
            OutlinedButton(
                onClick = { showLogoutConfirm = true },
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = MaterialTheme.colorScheme.error
                ),
                modifier = Modifier.weight(1f),
            ) {
                Text("退出登录")
            }
        }

        Spacer(Modifier.height(16.dp))
    }

    if (showPinDialog) {
        AlertDialog(
            onDismissRequest = { showPinDialog = false },
            title = { Text("设置解锁 PIN 码") },
            text = {
                OutlinedTextField(
                    value = pinInput,
                    onValueChange = { pinInput = it },
                    label = { Text("至少 4 位数字或字符") },
                    singleLine = true,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val p = pinInput.trim()
                    if (p.length < 4) {
                        Toast.makeText(context, "PIN 至少需要 4 位", Toast.LENGTH_SHORT).show()
                        return@TextButton
                    }
                    showPinDialog = false
                    pinInput = ""
                    scope.launch {
                        runCatching { repository.setupPin(p) }
                            .onSuccess {
                                hasPin = true
                                Toast.makeText(context, "PIN 设置成功", Toast.LENGTH_SHORT).show()
                            }
                            .onFailure {
                                Toast.makeText(context, it.vaultMessage("设置失败"), Toast.LENGTH_SHORT).show()
                            }
                    }
                }) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showPinDialog = false }) { Text("取消") }
            },
        )
    }

    if (showAutoLockDialog) {
        SingleChoiceDialog(
            title = "切后台自动锁定",
            options = listOf(1 to "1 分钟", 5 to "5 分钟", 15 to "15 分钟", 0 to "从不自动锁定"),
            selected = autoLockMinutes,
            onSelect = {
                onAutoLockMinutesChange(it)
                showAutoLockDialog = false
            },
            onDismiss = { showAutoLockDialog = false },
        )
    }

    if (showClipboardDialog) {
        SingleChoiceDialog(
            title = "剪贴板自动清空",
            options = listOf(15 to "15 秒", 30 to "30 秒", 60 to "60 秒", 0 to "不自动清空"),
            selected = clipboardClearSecs,
            onSelect = {
                onClipboardClearSecsChange(it)
                showClipboardDialog = false
            },
            onDismiss = { showClipboardDialog = false },
        )
    }

    if (showLogoutConfirm) {
        AlertDialog(
            onDismissRequest = { showLogoutConfirm = false },
            title = { Text("确认退出登录？") },
            text = { Text("将清除本地加密缓存、PIN 与生物识别密钥。") },
            confirmButton = {
                TextButton(onClick = {
                    showLogoutConfirm = false
                    scope.launch { repository.logout() }
                }) {
                    Text("确认退出", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { showLogoutConfirm = false }) { Text("取消") }
            },
        )
    }

    if (showDiagLogDialog) {
        AlertDialog(
            onDismissRequest = { showDiagLogDialog = false },
            title = { Text("自动填充诊断日志") },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text(diagLogText, style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    ClipboardHelper.copySensitive(context, "诊断日志", diagLogText, isSensitive = false, clearAfterSecs = 0)
                    Toast.makeText(context, "已复制诊断日志", Toast.LENGTH_SHORT).show()
                    showDiagLogDialog = false
                }) { Text("复制") }
            },
            dismissButton = {
                TextButton(onClick = {
                    AutofillDiagLog.clear(context)
                    diagLogText = AutofillDiagLog.read(context)
                }) { Text("清空") }
            },
        )
    }
}

@Composable
private fun SettingsSectionHeader(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.primary,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(horizontal = 4.dp),
    )
}

@Composable
private fun SettingsSwitchRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, enabled = enabled, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun SettingsActionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    trailingText: String,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(
            text = trailingText,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary,
        )
        Icon(
            Icons.AutoMirrored.Filled.KeyboardArrowRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun SettingsStatusRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    active: Boolean,
    activeText: String,
    inactiveText: String,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Surface(
            shape = RoundedCornerShape(999.dp),
            color = if (active) Color(0xFF16A34A).copy(alpha = 0.14f)
            else MaterialTheme.colorScheme.surfaceVariant,
        ) {
            Text(
                text = if (active) activeText else inactiveText,
                style = MaterialTheme.typography.labelMedium,
                color = if (active) Color(0xFF16A34A) else MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            )
        }
        Spacer(Modifier.width(4.dp))
        Icon(
            Icons.AutoMirrored.Filled.KeyboardArrowRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun SingleChoiceDialog(
    title: String,
    options: List<Pair<Int, String>>,
    selected: Int,
    onSelect: (Int) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                options.forEach { (value, label) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSelect(value) }
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = selected == value, onClick = { onSelect(value) })
                        Spacer(Modifier.width(8.dp))
                        Text(label, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )
}

private fun formatSyncTime(raw: String?): String {
    if (raw.isNullOrBlank()) return "尚未同步"
    return raw.substringBefore('.').replace('T', ' ')
}
