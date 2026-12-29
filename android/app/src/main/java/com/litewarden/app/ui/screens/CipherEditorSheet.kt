package com.litewarden.app.ui.screens

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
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
import uniffi.litewarden_ffi.FfiVaultIdentity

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

    var cipherType by remember { mutableIntStateOf(existing?.cipherType?.toInt() ?: 1) }
    var name by remember { mutableStateOf(existing?.name ?: "") }
    var folderId by remember { mutableStateOf(existing?.folderId) }
    var favorite by remember { mutableStateOf(existing?.favorite ?: false) }

    var username by remember { mutableStateOf(existing?.username ?: "") }
    var password by remember { mutableStateOf(existing?.password ?: "") }
    var totpSecret by remember { mutableStateOf(existing?.totpSecret ?: "") }
    var notes by remember { mutableStateOf(existing?.notes ?: "") }
    val uris = remember {
        mutableStateListOf<String>().apply {
            if (existing != null) addAll(existing.uris)
        }
    }
    var newUriInput by remember { mutableStateOf("") }
    val customFields = remember {
        mutableStateListOf<FfiVaultField>().apply {
            if (existing != null) addAll(existing.fields)
        }
    }
    var newFieldName by remember { mutableStateOf("") }
    var newFieldValue by remember { mutableStateOf("") }
    var newFieldHidden by remember { mutableStateOf(false) }

    var cardHolder by remember { mutableStateOf(existing?.card?.cardholderName ?: "") }
    var cardNumber by remember { mutableStateOf(existing?.card?.number ?: "") }
    var cardExpMonth by remember { mutableStateOf(existing?.card?.expMonth ?: "") }
    var cardExpYear by remember { mutableStateOf(existing?.card?.expYear ?: "") }
    var cardCode by remember { mutableStateOf(existing?.card?.code ?: "") }

    var idFirstName by remember { mutableStateOf(existing?.identity?.firstName ?: "") }
    var idLastName by remember { mutableStateOf(existing?.identity?.lastName ?: "") }
    var idEmail by remember { mutableStateOf(existing?.identity?.email ?: "") }
    var idPhone by remember { mutableStateOf(existing?.identity?.phone ?: "") }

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
                    listOf(1 to "登录", 2 to "笔记", 3 to "卡片", 4 to "身份").forEach { (t, label) ->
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

                    Text("关联网址 / 应用包名", style = MaterialTheme.typography.labelLarge)
                    uris.forEachIndexed { index, uri ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = uri,
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(onClick = { uris.removeAt(index) }) {
                                Icon(Icons.Default.Delete, contentDescription = "移除")
                            }
                        }
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = newUriInput,
                            onValueChange = { newUriInput = it },
                            placeholder = { Text("https://... 或 androidapp://包名") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        IconButton(onClick = {
                            val trimmed = newUriInput.trim()
                            if (trimmed.isNotEmpty()) {
                                uris.add(trimmed)
                                newUriInput = ""
                            }
                        }) {
                            Icon(Icons.Default.Add, contentDescription = "添加")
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
                    OutlinedTextField(
                        value = cardNumber,
                        onValueChange = { cardNumber = it },
                        label = { Text("卡号") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = cardExpMonth,
                            onValueChange = { cardExpMonth = it },
                            label = { Text("月 (MM)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = cardExpYear,
                            onValueChange = { cardExpYear = it },
                            label = { Text("年 (YYYY)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = cardCode,
                            onValueChange = { cardCode = it },
                            label = { Text("CVV") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                4 -> {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = idLastName,
                            onValueChange = { idLastName = it },
                            label = { Text("姓") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = idFirstName,
                            onValueChange = { idFirstName = it },
                            label = { Text("名") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    OutlinedTextField(
                        value = idEmail,
                        onValueChange = { idEmail = it },
                        label = { Text("邮箱") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = idPhone,
                        onValueChange = { idPhone = it },
                        label = { Text("电话") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            OutlinedTextField(
                value = notes,
                onValueChange = { notes = it },
                label = { Text("备注") },
                minLines = 3,
                modifier = Modifier.fillMaxWidth(),
            )

            Text("自定义字段", style = MaterialTheme.typography.labelLarge)
            customFields.forEachIndexed { idx, field ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = field.name.ifBlank { "未命名字段" } +
                                if (field.fieldType.toInt() == 1) "（隐藏）" else "",
                            style = MaterialTheme.typography.labelMedium,
                        )
                        Text(
                            text = if (field.fieldType.toInt() == 1) "••••••" else field.value,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    IconButton(onClick = { customFields.removeAt(idx) }) {
                        Icon(Icons.Default.Delete, contentDescription = "删除字段")
                    }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = newFieldName,
                    onValueChange = { newFieldName = it },
                    placeholder = { Text("字段名") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedTextField(
                    value = newFieldValue,
                    onValueChange = { newFieldValue = it },
                    placeholder = { Text("字段值") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("隐藏值", style = MaterialTheme.typography.bodySmall)
                    Spacer(Modifier.width(6.dp))
                    Switch(checked = newFieldHidden, onCheckedChange = { newFieldHidden = it })
                }
                TextButton(
                    enabled = newFieldName.isNotBlank() || newFieldValue.isNotBlank(),
                    onClick = {
                        customFields.add(
                            FfiVaultField(
                                name = newFieldName.trim(),
                                value = newFieldValue,
                                fieldType = if (newFieldHidden) 1u else 0u,
                            )
                        )
                        newFieldName = ""
                        newFieldValue = ""
                        newFieldHidden = false
                    },
                ) {
                    Icon(Icons.Default.Add, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("添加字段")
                }
            }

            Spacer(Modifier.height(8.dp))
            Button(
                onClick = {
                    val trimmedName = name.trim()
                    if (trimmedName.isEmpty()) {
                        Toast.makeText(context, "请输入名称", Toast.LENGTH_SHORT).show()
                        return@Button
                    }
                    val finalUris = uris.toMutableList().apply {
                        val pending = newUriInput.trim()
                        if (pending.isNotEmpty()) add(pending)
                    }
                    val input = FfiCipherWriteInput(
                        cipherType = cipherType.toUByte(),
                        folderId = folderId,
                        name = trimmedName,
                        favorite = favorite,
                        username = username.takeIf { it.isNotBlank() },
                        password = password.takeIf { it.isNotEmpty() },
                        totpSecret = totpSecret.takeIf { it.isNotBlank() },
                        notes = notes.takeIf { it.isNotBlank() },
                        uris = finalUris,
                        uriEntries = null,
                        fields = customFields.toList().let { list ->
                            if (newFieldName.isNotBlank() || newFieldValue.isNotBlank()) {
                                list + FfiVaultField(
                                    name = newFieldName.trim(),
                                    value = newFieldValue,
                                    fieldType = if (newFieldHidden) 1u else 0u,
                                )
                            } else list
                        },
                        card = if (cipherType == 3) FfiVaultCard(
                            cardholderName = cardHolder.takeIf { it.isNotBlank() },
                            brand = existing?.card?.brand,
                            number = cardNumber.takeIf { it.isNotBlank() },
                            expMonth = cardExpMonth.takeIf { it.isNotBlank() },
                            expYear = cardExpYear.takeIf { it.isNotBlank() },
                            code = cardCode.takeIf { it.isNotBlank() },
                        ) else existing?.card,
                        identity = if (cipherType == 4) FfiVaultIdentity(
                            title = existing?.identity?.title,
                            firstName = idFirstName.takeIf { it.isNotBlank() },
                            middleName = existing?.identity?.middleName,
                            lastName = idLastName.takeIf { it.isNotBlank() },
                            address1 = existing?.identity?.address1,
                            address2 = existing?.identity?.address2,
                            address3 = existing?.identity?.address3,
                            city = existing?.identity?.city,
                            state = existing?.identity?.state,
                            postalCode = existing?.identity?.postalCode,
                            country = existing?.identity?.country,
                            company = existing?.identity?.company,
                            email = idEmail.takeIf { it.isNotBlank() },
                            phone = idPhone.takeIf { it.isNotBlank() },
                            ssn = existing?.identity?.ssn,
                            username = existing?.identity?.username,
                            passportNumber = existing?.identity?.passportNumber,
                            licenseNumber = existing?.identity?.licenseNumber,
                        ) else existing?.identity,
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
