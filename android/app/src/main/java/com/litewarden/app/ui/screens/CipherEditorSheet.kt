package com.litewarden.app.ui.screens

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedCard
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.foundation.clickable
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ListItem
import androidx.compose.material3.ButtonDefaults
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Smartphone
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.litewarden.app.core.VaultRepository
import com.litewarden.app.core.vaultMessage
import kotlinx.coroutines.launch
import uniffi.litewarden_ffi.FfiCipherWriteInput
import uniffi.litewarden_ffi.FfiPasswordOptions
import uniffi.litewarden_ffi.FfiVaultCard
import uniffi.litewarden_ffi.FfiVaultCipher
import uniffi.litewarden_ffi.FfiVaultField
import uniffi.litewarden_ffi.FfiVaultFolder
import uniffi.litewarden_ffi.FfiVaultUri

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CipherEditorScreen(
    existing: FfiVaultCipher?,
    folders: List<FfiVaultFolder>,
    repository: VaultRepository,
    onClose: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var cipherType by remember { mutableIntStateOf(existing?.entryType() ?: 1) }
    var name by remember { mutableStateOf(existing?.name ?: "") }
    var folderId by remember { mutableStateOf(existing?.folderId) }
    var favorite by remember { mutableStateOf(existing?.favorite ?: false) }

    var username by remember { mutableStateOf(existing?.username ?: "") }
    var password by remember { mutableStateOf(existing?.password ?: "") }
    var totpSecret by remember { mutableStateOf(existing?.totpSecret ?: "") }
    var notes by remember { mutableStateOf(existing?.notes ?: "") }
    val uris = remember {
        mutableStateListOf<FfiVaultUri>().apply {
            if (existing != null) addAll(addressEntries(existing.uriEntries, existing.uris))
        }
    }
    var ruleIndex by remember { mutableIntStateOf(-1) }
    val loadedDatabase = remember {
        existing?.takeIf { it.entryType() == databaseType }?.let { readDatabase(it.fields) }
    }
    var database by remember { mutableStateOf(loadedDatabase?.first.orEmpty()) }
    val loadedProfile = remember {
        if (existing?.cipherType?.toInt() == 4) readProfile(existing.identity, existing.fields)
        else emptyMap<String, String>() to existing?.fields.orEmpty()
    }
    var profile by remember { mutableStateOf(loadedProfile.first) }
    val customFields = remember {
        mutableStateListOf<FfiVaultField>().apply {
            addAll(loadedDatabase?.second ?: loadedProfile.second)
        }
    }
    var cardBrand by remember { mutableStateOf(existing?.card?.brand.orEmpty()) }
    var cardHolder by remember { mutableStateOf(existing?.card?.cardholderName ?: "") }
    var cardNumber by remember { mutableStateOf(existing?.card?.number ?: "") }
    var cardExpMonth by remember { mutableStateOf(existing?.card?.expMonth?.takeIf { it.isNotBlank() }?.padStart(2, '0').orEmpty()) }
    var cardExpYear by remember { mutableStateOf(existing?.card?.expYear ?: "") }
    var cardCode by remember { mutableStateOf(existing?.card?.code ?: "") }


    var showScanner by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }

    BackHandler {
        if (showScanner) showScanner = false else if (!saving) onClose()
    }

    if (showScanner) {
        QrScannerScreen(
            onResult = { scanned ->
                totpSecret = scanned
                showScanner = false
                Toast.makeText(context, "已录入 TOTP 密钥", Toast.LENGTH_SHORT).show()
            },
            onClose = { showScanner = false },
        )
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (existing == null) "新建条目" else "编辑条目") },
                navigationIcon = {
                    IconButton(enabled = !saving, onClick = onClose) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding)
                .imePadding()
                .wrapContentWidth()
                .widthIn(max = 720.dp)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (existing == null) {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(1 to "登录", 2 to "笔记", 3 to "卡片", 4 to "身份", databaseType to "数据库").forEach { (t, label) ->
                        FilterChip(
                            selected = cipherType == t,
                            onClick = { cipherType = t },
                            label = { Text(label) },
                        )
                    }
                }
            }

            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("名称 *") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            if (folders.isNotEmpty()) {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    item {
                        FilterChip(
                            selected = folderId == null,
                            onClick = { folderId = null },
                            label = { Text("无分组") },
                        )
                    }
                    items(folders, key = { it.id }) { f ->
                        FilterChip(
                            selected = folderId == f.id,
                            onClick = { folderId = f.id },
                            label = { Text(f.name) },
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("设为收藏", style = MaterialTheme.typography.bodyMedium)
                Switch(checked = favorite, onCheckedChange = { favorite = it })
            }

            when (cipherType) {
                1 -> {
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        label = { Text("用户名 / 邮箱 / 手机号") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("密码") },
                        singleLine = true,
                        trailingIcon = {
                            IconButton(onClick = {
                                password = repository.generatePassword(
                                    FfiPasswordOptions(
                                        length = 18u,
                                        uppercase = true,
                                        lowercase = true,
                                        digits = true,
                                        symbols = true,
                                        avoidAmbiguous = true,
                                        excludeStrictSymbols = false,
                                    )
                                )
                            }) {
                                Icon(Icons.Default.Casino, contentDescription = "随机生成密码")
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = totpSecret,
                        onValueChange = { totpSecret = it },
                        label = { Text("TOTP 密钥 / otpauth://") },
                        singleLine = true,
                        trailingIcon = {
                            IconButton(onClick = { showScanner = true }) {
                                Icon(Icons.Default.QrCodeScanner, contentDescription = "扫码录入")
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )

                    Row(verticalAlignment = Alignment.CenterVertically) {
                        val count = uris.count { !it.uri.isDesktopRule() && it.uri.isNotBlank() }
                        Text("网站与应用 · $count", style = MaterialTheme.typography.labelLarge,
                            modifier = Modifier.weight(1f))
                        TextButton(onClick = { uris.add(FfiVaultUri("", null)) }) {
                            Icon(Icons.Default.Add, contentDescription = null)
                            Text("添加地址")
                        }
                    }
                    uris.forEachIndexed { index, entry ->
                        if (entry.uri.isDesktopRule()) return@forEachIndexed
                        val mobile = entry.uri.isMobileAddress()
                        val rule = entry.matchType?.toInt()
                        val colors = MaterialTheme.colorScheme
                        OutlinedCard(Modifier.fillMaxWidth()) {
                            Row(Modifier.padding(start = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                                Icon(if (mobile) Icons.Default.Smartphone else Icons.Default.Language,
                                    contentDescription = null, modifier = Modifier.size(18.dp))
                                FieldInput(entry.uri, "网址或应用地址", Modifier.weight(1f)) {
                                    if (it.trim().isDesktopRule()) {
                                        Toast.makeText(context, "桌面规则请在电脑端编辑", Toast.LENGTH_SHORT).show()
                                    } else {
                                        uris[index] = entry.copy(uri = it)
                                    }
                                }
                                TextButton(
                                    onClick = { ruleIndex = index },
                                    colors = ButtonDefaults.textButtonColors(
                                        containerColor = when (rule) {
                                            null -> colors.surfaceVariant
                                            5 -> colors.errorContainer
                                            else -> colors.primaryContainer
                                        },
                                        contentColor = when (rule) {
                                            null -> colors.onSurfaceVariant
                                            5 -> colors.onErrorContainer
                                            else -> colors.onPrimaryContainer
                                        },
                                    ),
                                ) {
                                    Text(entry.ruleButtonLabel(), style = MaterialTheme.typography.labelSmall)
                                    Icon(Icons.Default.ArrowDropDown, contentDescription = "匹配规则",
                                        modifier = Modifier.size(16.dp))
                                }
                                IconButton(onClick = { uris.removeAt(index) }) {
                                    Icon(Icons.Default.Delete, contentDescription = "移除地址",
                                        tint = colors.onSurfaceVariant, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                    uris.getOrNull(ruleIndex)?.let { entry ->
                        ModalBottomSheet(onDismissRequest = { ruleIndex = -1 }) {
                            Text("匹配规则", style = MaterialTheme.typography.titleMedium,
                                modifier = Modifier.padding(horizontal = 16.dp))
                            Text(entry.uri, style = MaterialTheme.typography.bodySmall,
                                maxLines = 1, overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
                            Column(Modifier.verticalScroll(rememberScrollState())) {
                                for (choice in entry.ruleChoices()) {
                                    ListItem(
                                        headlineContent = { Text(choice.label) },
                                        supportingContent = { Text(choice.hint) },
                                        trailingContent = {
                                            if (entry.matchType == choice.type) Icon(Icons.Default.Check,
                                                contentDescription = "已选中", tint = MaterialTheme.colorScheme.primary)
                                        },
                                        modifier = Modifier.clickable {
                                            uris[ruleIndex] = entry.copy(matchType = choice.type)
                                            ruleIndex = -1
                                        },
                                    )
                                }
                            }
                        }
                    }
                }
                3 -> {
                    OutlinedTextField(
                        value = cardHolder,
                        onValueChange = { cardHolder = it },
                        label = { Text("持卡人姓名") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    CardChoice("卡片品牌", cardBrand, cardBrands, Modifier.fillMaxWidth(),
                        format = ::cardBrandLabel) { cardBrand = it }
                    OutlinedTextField(
                        value = cardNumber,
                        onValueChange = { cardNumber = it },
                        label = { Text("卡号") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        val monthFocus = remember { FocusRequester() }
                        val yearFocus = remember { FocusRequester() }
                        OutlinedCard(Modifier.weight(1.3f)) {
                            Column(Modifier.padding(horizontal = 14.dp, vertical = 8.dp)) {
                                Text("有效期", style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    ExpiryPart(cardExpMonth, "--", Modifier.width(32.dp)
                                        .focusRequester(monthFocus).onFocusChanged {
                                            if (!it.isFocused && cardExpMonth.length == 1 && cardExpMonth != "0")
                                                cardExpMonth = cardExpMonth.padStart(2, '0')
                                        }) {
                                        cardExpMonth = it
                                        if (it.length == 2 && it.toInt() in 1..12) yearFocus.requestFocus()
                                    }
                                    Text("/  ")
                                    ExpiryPart(cardExpYear, "----", Modifier.weight(1f)
                                        .focusRequester(yearFocus).onPreviewKeyEvent {
                                            if (it.key == Key.Backspace && it.type == KeyEventType.KeyDown && cardExpYear.isEmpty()) {
                                                monthFocus.requestFocus()
                                                true
                                            } else false
                                        }) { cardExpYear = it }
                                }
                            }
                        }
                        OutlinedTextField(
                            value = cardCode,
                            onValueChange = { cardCode = it },
                            label = { Text("CVV") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                databaseType -> {
                    var open by remember { mutableStateOf(false) }
                    Box {
                        OutlinedCard(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp)) {
                                Text("类型", style = MaterialTheme.typography.labelSmall)
                                Text(database["类型"].orEmpty().ifEmpty { "其他" } + "  ▾")
                            }
                        }
                        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                            databaseEngines.forEach { engine ->
                                DropdownMenuItem(text = { Text(engine) }, onClick = {
                                    database = database + ("类型" to engine)
                                    open = false
                                })
                            }
                        }
                    }
                    databaseKeys.drop(1).forEach { key ->
                        StackedField(label = key, value = database[key].orEmpty(),
                            onChange = { database = database + (key to it) },
                            hidden = databaseSecret(key),
                            keyboard = if (key == "端口") KeyboardType.Number else KeyboardType.Text,
                            placeholder = when (key) {
                                "端口" -> "1–65535"
                                "服务器" -> "主机名或 IP 地址"
                                "密码" -> "密码"
                                else -> "文本"
                            })
                    }
                }
                4 -> IdentityEditor(profile) { profile = it }
            }

            CustomFieldsEditor(customFields)

            OutlinedTextField(
                value = notes,
                onValueChange = { notes = it },
                label = { Text("备注") },
                minLines = 3,
                modifier = Modifier.fillMaxWidth(),
            )

            Spacer(Modifier.height(8.dp))
            Button(
                onClick = {
                    val trimmedName = name.trim()
                    if (trimmedName.isEmpty()) {
                        Toast.makeText(context, "请输入名称", Toast.LENGTH_SHORT).show()
                        return@Button
                    }
                    if (cipherType == 4) {
                        birthdayError(profile["出生日期"].orEmpty())?.let {
                            Toast.makeText(context, it, Toast.LENGTH_SHORT).show()
                            return@Button
                        }
                    }
                    if (cipherType == 3 && cardExpMonth.isNotEmpty() && (cardExpMonth.toIntOrNull() ?: 0) !in 1..12) {
                        Toast.makeText(context, "有效期月份请输入 01–12", Toast.LENGTH_SHORT).show()
                        return@Button
                    }
                    val isDatabase = cipherType == databaseType
                    if (isDatabase && !validDatabasePort(database["端口"].orEmpty())) {
                        Toast.makeText(context, "端口请输入 1 到 65535 之间的整数", Toast.LENGTH_SHORT).show()
                        return@Button
                    }
                    val finalUris = if (isDatabase) emptyList() else uris.filter { it.uri.isNotBlank() }.map {
                        if (it.uri.isDesktopRule() || it.matchType?.toInt() == 4) it else it.copy(uri = it.uri.trim())
                    }
                    val savedProfile = if (cipherType == 4) profile.forSave() else null
                    val input = FfiCipherWriteInput(
                        cipherType = (if (isDatabase) 2 else cipherType).toUByte(),
                        folderId = folderId,
                        name = trimmedName,
                        favorite = favorite,
                        username = username.takeIf { !isDatabase && it.isNotBlank() },
                        password = password.takeIf { !isDatabase && it.isNotEmpty() },
                        totpSecret = totpSecret.takeIf { !isDatabase && it.isNotBlank() },
                        notes = notes.takeIf { it.isNotBlank() },
                        uris = finalUris.map { it.uri },
                        uriEntries = finalUris,
                        fields = (if (isDatabase) databaseFields(database) else emptyList()) + customFields.filter { it.name.isNotBlank() || it.value.isNotEmpty() }
                            .map { it.copy(name = it.name.trim()) } +
                            savedProfile?.extensions().orEmpty(),
                        card = if (cipherType == 3) FfiVaultCard(
                            cardholderName = cardHolder.takeIf { it.isNotBlank() },
                            brand = cardBrand.takeIf { it.isNotBlank() },
                            number = cardNumber.takeIf { it.isNotBlank() },
                            expMonth = cardExpMonth.takeIf { it.isNotBlank() }?.removePrefix("0"),
                            expYear = cardExpYear.takeIf { it.isNotBlank() },
                            code = cardCode.takeIf { it.isNotBlank() },
                        ) else existing?.card,
                        identity = savedProfile?.identity() ?: existing?.identity,
                    )
                    scope.launch {
                        saving = true
                        runCatching {
                            if (existing == null) {
                                repository.createCipher(input)
                            } else {
                                repository.updateCipher(existing.id, input)
                            }
                        }.onSuccess {
                            Toast.makeText(context, "已同步保存", Toast.LENGTH_SHORT).show()
                            onClose()
                        }.onFailure {
                            Toast.makeText(context, it.vaultMessage("保存失败"), Toast.LENGTH_LONG).show()
                        }
                        saving = false
                    }
                },
                enabled = !saving,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
            ) {
                if (saving) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary,
                    )
                } else {
                    Text("加密保存并同步")
                }
            }
        }
    }
}

@Composable
private fun FieldInput(
    value: String, placeholder: String, modifier: Modifier,
    onChange: (String) -> Unit,
) {
    BasicTextField(
        value = value, onValueChange = onChange, modifier = modifier,
        singleLine = true,
        textStyle = MaterialTheme.typography.bodyMedium.copy(color = MaterialTheme.colorScheme.onSurface),
        decorationBox = { inner ->
            Box(Modifier.padding(horizontal = 14.dp, vertical = 14.dp)) {
                if (value.isEmpty()) Text(placeholder, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                inner()
            }
        },
    )
}

private val cardBrands = listOf(
    "Amex", "Carte Blanche", "Diners Club", "Discover", "JCB", "Laser", "Maestro",
    "Mastercard", "RuPay", "Visa", "Visa Electron", "UnionPay", "Other",
)

internal fun cardBrandLabel(brand: String) = when (brand) {
    "Amex" -> "American Express"
    "UnionPay" -> "银联"
    "Other" -> "其他"
    else -> brand
}

@Composable
private fun CardChoice(
    label: String, value: String, choices: List<String>, modifier: Modifier,
    format: (String) -> String = { it }, onChange: (String) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    Box(modifier) {
        OutlinedTextField(
            value = if (value.isEmpty()) "" else format(value),
            onValueChange = {},
            label = { Text(label) },
            singleLine = true,
            readOnly = true,
            trailingIcon = {
                IconButton(onClick = { expanded = true }) {
                    Icon(Icons.Default.ArrowDropDown, contentDescription = "选择$label")
                }
            },
            modifier = Modifier.fillMaxWidth(),
        )
        Box(Modifier.matchParentSize().clickable { expanded = true })
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            for (option in listOf("") + choices) {
                DropdownMenuItem(
                    text = { Text(if (option.isEmpty()) "未选择" else format(option)) },
                    onClick = { onChange(option); expanded = false },
                )
            }
        }
    }
}

@Composable
private fun ExpiryPart(value: String, placeholder: String, modifier: Modifier, onChange: (String) -> Unit) {
    BasicTextField(
        value = value, modifier = modifier, singleLine = true,
        onValueChange = { onChange(it.filter { c -> c in '0'..'9' }.take(placeholder.length)) },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        textStyle = MaterialTheme.typography.bodyLarge.copy(color = MaterialTheme.colorScheme.onSurface),
        decorationBox = { input ->
            Box {
                if (value.isEmpty()) Text(placeholder, color = MaterialTheme.colorScheme.onSurfaceVariant)
                input()
            }
        },
    )
}
