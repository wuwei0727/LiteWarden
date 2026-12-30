package com.litewarden.app.ui.screens

import androidx.compose.foundation.border
import androidx.compose.foundation.focusGroup
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import uniffi.litewarden_ffi.FfiVaultField

@Composable
internal fun StackedField(
    label: String,
    value: String,
    onChange: (String) -> Unit,
    modifier: Modifier = Modifier.fillMaxWidth(),
    placeholder: String = "文本",
    keyboard: KeyboardType = KeyboardType.Text,
    hidden: Boolean = false,
    onRename: ((String) -> Unit)? = null,
    nameModifier: Modifier = Modifier,
    actions: @Composable RowScope.() -> Unit = {},
) {
    val colors = MaterialTheme.colorScheme
    val focused = LocalWindowInfo.current.isWindowFocused
    var active by remember { mutableStateOf(false) }
    var visible by remember(hidden) { mutableStateOf(false) }
    LaunchedEffect(focused, value.isEmpty()) {
        if (!focused || value.isEmpty()) visible = false
    }
    val caption = MaterialTheme.typography.labelSmall.copy(
        color = if (active) colors.primary else colors.onSurfaceVariant,
    )
    val body = MaterialTheme.typography.bodyLarge.copy(color = colors.onSurface)
    val cursor = SolidColor(colors.primary)
    Row(
        modifier.onFocusChanged { active = it.hasFocus }.focusGroup()
            .border(if (active) 2.dp else 1.dp, if (active) colors.primary else colors.outlineVariant,
                MaterialTheme.shapes.small)
            .padding(start = 12.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f).padding(end = 4.dp)) {
            if (onRename != null) {
                BasicTextField(
                    label, onRename, singleLine = true, textStyle = caption, cursorBrush = cursor,
                    modifier = nameModifier.fillMaxWidth().semantics { contentDescription = "字段名" },
                    decorationBox = { inner ->
                        Box(Modifier.padding(top = 8.dp, bottom = 3.dp)) {
                            if (label.isEmpty()) Text("字段名", style = caption)
                            inner()
                        }
                    },
                )
            }
            BasicTextField(
                value, onChange, singleLine = true, textStyle = body, cursorBrush = cursor,
                modifier = Modifier.fillMaxWidth().semantics { contentDescription = label.ifBlank { "字段值" } },
                keyboardOptions = KeyboardOptions(keyboardType = if (hidden) KeyboardType.Password else keyboard),
                visualTransformation = if (hidden && !(visible && focused)) PasswordVisualTransformation() else VisualTransformation.None,
                decorationBox = { inner ->
                    Column(Modifier.padding(bottom = 8.dp)) {
                        if (onRename == null) Text(label, Modifier.padding(top = 8.dp, bottom = 3.dp), style = caption)
                        Box {
                            if (value.isEmpty()) Text(placeholder, style = body, color = colors.onSurfaceVariant, maxLines = 1)
                            inner()
                        }
                    }
                },
            )
        }
        if (hidden) IconButton(onClick = { visible = !visible }) {
            Icon(if (visible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                contentDescription = if (visible) "隐藏字段值" else "显示字段值", modifier = Modifier.size(18.dp))
        }
        actions()
    }
}

@Composable
internal fun CustomFieldsEditor(fields: MutableList<FfiVaultField>) {
    val lastName = remember { FocusRequester() }
    var focusNew by remember { mutableStateOf(false) }
    LaunchedEffect(fields.size) {
        if (focusNew && fields.isNotEmpty()) lastName.requestFocus()
        focusNew = false
    }
    if (fields.isNotEmpty()) BoxWithConstraints(Modifier.fillMaxWidth()) {
        val compact = maxWidth < 320.dp
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            fields.forEachIndexed { index, field ->
                val hidden = field.fieldType.toInt() == 1
                // 删除一项后不能把原来的明文显示状态移给下一项。
                key(fields.size, index) {
                    StackedField(
                        label = field.name, value = field.value, hidden = hidden, placeholder = "字段值",
                        nameModifier = if (index == fields.lastIndex) Modifier.focusRequester(lastName) else Modifier,
                        onRename = { fields[index] = fields[index].copy(name = it) },
                        onChange = { fields[index] = fields[index].copy(value = it) },
                    ) {
                        val toggle = {
                            fields[index] = fields[index].copy(fieldType = if (hidden) 0u else 1u)
                        }
                        if (compact) {
                            IconToggleButton(checked = hidden, onCheckedChange = { toggle() }) {
                                Icon(if (hidden) Icons.Default.Lock else Icons.Default.TextFields,
                                    contentDescription = if (hidden) "隐藏字段，切换为文本" else "文本字段，切换为隐藏",
                                    modifier = Modifier.size(18.dp))
                            }
                        } else {
                            FilterChip(
                                selected = hidden, onClick = toggle,
                                label = { Text(if (hidden) "隐藏" else "文本", style = MaterialTheme.typography.labelSmall) },
                            )
                        }
                        IconButton(onClick = { fields.removeAt(index) }) {
                            Icon(Icons.Default.Delete, contentDescription = "删除字段", modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }
        }
    }
    TextButton(onClick = {
        focusNew = true
        fields.add(FfiVaultField(name = "", value = "", fieldType = 0u))
    }) {
        Icon(Icons.Default.Add, contentDescription = null)
        Spacer(Modifier.width(4.dp))
        Text("添加其他字段")
    }
}
