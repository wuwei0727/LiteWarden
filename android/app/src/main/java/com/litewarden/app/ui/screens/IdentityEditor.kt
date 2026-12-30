package com.litewarden.app.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

@Composable
internal fun IdentityEditor(data: Profile, change: (Profile) -> Unit) {
    var expanded by remember { mutableStateOf(emptySet<String>()) }
    fun set(k: String, v: String) = change(data + (k to v))
    fun next(kind: String): String {
        val last = data.groups(kind).maxOfOrNull { it.removePrefix(kind).toInt() }
        return kind + ((last ?: if (kind == "地址") 0 else 1) + 1)
    }
    fun remove(group: String) {
        expanded -= group
        change(data.filterKeys { it != group && !it.startsWith("$group/") })
    }

    @Composable fun input(k: String, label: String = k, modifier: Modifier = Modifier.fillMaxWidth()) {
        StackedField(
            label = label, value = data[k].orEmpty(), onChange = { set(k, if (k == "出生日期") formatBirthday(it) else it) }, modifier = modifier,
            hidden = label == "证件号码",
            placeholder = when {
                label in listOf("出生日期", "签发日期", "有效期至") -> "YYYY-MM-DD"
                k.startsWith("电话") -> "可含国家区号，如 +86"
                k.startsWith("邮箱") -> "name@example.com"
                else -> "文本"
            },
            keyboard = when {
                k == "出生日期" -> KeyboardType.Number
                k.startsWith("电话") -> KeyboardType.Phone
                k.startsWith("邮箱") -> KeyboardType.Email
                else -> KeyboardType.Text
            },
        )
    }

    @Composable fun menu(label: String, options: List<String>, value: String? = null, modifier: Modifier = Modifier, onSelect: (String) -> Unit) {
        var open by remember { mutableStateOf(false) }
        Box(modifier) {
            if (value == null) {
                TextButton(onClick = { open = true }) {
                    Text(label)
                    Icon(Icons.Default.ArrowDropDown, contentDescription = null)
                }
            } else {
                OutlinedCard(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(value.ifBlank { "未选择" }, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        Icon(Icons.Default.ArrowDropDown, contentDescription = null)
                    }
                }
            }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                options.forEach { item ->
                    DropdownMenuItem(text = { Text(item.ifEmpty { "未选择" }) },
                        onClick = { open = false; onSelect(item) })
                }
            }
        }
    }

    @Composable fun panel(group: String, title: String, summary: String, content: @Composable () -> Unit) {
        key(group) {
            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                TextButton(onClick = { expanded = if (group in expanded) expanded - group else expanded + group },
                    modifier = Modifier.fillMaxWidth()) {
                    Text(title)
                    Spacer(Modifier.width(8.dp))
                    Text(summary, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Icon(if (group in expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, contentDescription = null)
                }
                if (group in expanded) {
                    Column(Modifier.padding(horizontal = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        content()
                        TextButton(onClick = { remove(group) }, modifier = Modifier.align(Alignment.End)) {
                            Text("移除", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
    }

    Text("个人资料", style = MaterialTheme.typography.titleSmall)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        input("姓", modifier = Modifier.weight(1f))
        input("名", modifier = Modifier.weight(1f))
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        menu("性别", listOf("", "男", "女", "其他"), data["性别"].orEmpty(), Modifier.weight(1f)) { set("性别", it) }
        input("出生日期", modifier = Modifier.weight(1.4f))
    }
    data["出生日期"]?.takeIf { it.length >= 10 }?.let { birthdayError(it) }?.let {
        Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        input("国籍", modifier = Modifier.weight(1f))
        input("英文姓名 / 拼音", modifier = Modifier.weight(1.7f))
        input("民族", modifier = Modifier.weight(1f))
    }
    val extraNames = remember { listOf("中间名", "称谓").filterNot { data[it].isNullOrBlank() } }
    if (extraNames.isNotEmpty()) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            extraNames.forEach { input(it, modifier = Modifier.weight(1f)) }
            if (extraNames.size == 1) Spacer(Modifier.weight(1f))
        }
    }

    Text("联系方式", style = MaterialTheme.typography.titleSmall)
    for (kind in listOf("电话", "邮箱")) {
        input(kind)
        for (k in data.groups(kind)) key(k) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                input(k, modifier = Modifier.weight(1f))
                IconButton(onClick = { remove(k) }) { Icon(Icons.Default.Delete, contentDescription = "移除$k") }
            }
        }
        TextButton(onClick = { set(next(kind), "") }) { Text("＋ 添加$kind") }
    }
    input("用户名", "常用用户名")
    input("单位", "公司 / 单位")
    input("职位")
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("证件信息", Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
        val options = documents.filterNot { data.hasGroup(it) }
        if (options.isNotEmpty()) menu("＋ 添加证件", options) { doc ->
            if (doc == "身份证") change(data + mapOf("身份证/证件号码" to "", "身份证/类型" to doc))
            else set("$doc/证件号码", "")
            expanded += doc
        }
    }
    for (doc in documents.filter { data.hasGroup(it) }) {
        val number = data["$doc/证件号码"].orEmpty()
        val end = "$doc/有效期至"
        val masked = if (number.isBlank()) "" else "••••" + if (number.length > 6) number.takeLast(4) else ""
        panel(doc, if (doc == "身份证" && "身份证/类型" !in data) "身份证 / 社保号" else doc, "$masked  ${data[end].orEmpty()}") {
            for (k in documentKeys.dropLast(1)) input("$doc/$k", k)
            val permanent = data[end] == "长期"
            if (!permanent) input(end, "有效期至")
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(permanent, onCheckedChange = { set(end, if (it) "长期" else "") })
                Text("长期有效")
            }
        }
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("联系地址", Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
        TextButton(onClick = {
            val group = next("地址")
            set("$group/类型", "")
            expanded += group
        }) { Text("＋ 添加地址") }
    }
    for (group in data.groups("地址")) {
        val title = data["$group/类型"].orEmpty().ifBlank { group }
        panel(group, title, data.addressText(group)) {
            menu("地址类型", listOf("", "家庭地址", "公司地址", "收货地址", "其他地址"), data["$group/类型"].orEmpty()) { set("$group/类型", it) }
            for (k in addressKeys.drop(1)) input("$group/$k", k)
        }
    }
}
