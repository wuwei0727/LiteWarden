package com.litewarden.app.ui.screens

import uniffi.litewarden_ffi.FfiVaultCipher
import uniffi.litewarden_ffi.FfiVaultField

// UI only. Keep wire format in sync with src/lib/databaseEntry.ts.
internal const val databaseType = -1
private const val prefix = "LW-DB1/"
internal val databaseEngines = listOf("DB2", "FileMaker", "Microsoft Access", "MS SQL Server", "MySQL", "Oracle", "PostgreSQL", "SQLite", "其他")
internal val databaseKeys = listOf("类型", "服务器", "端口", "数据库名", "用户名", "密码", "连接选项")
internal fun databaseSecret(key: String) = key == "密码" || key == "连接选项"
internal fun FfiVaultCipher.entryType() =
    if (cipherType.toInt() == 2 && fields.any { it.name == prefix + "类型" }) databaseType else cipherType.toInt()

internal fun readDatabase(fields: List<FfiVaultField>): Pair<Map<String, String>, List<FfiVaultField>> {
    val data = mutableMapOf<String, String>()
    val custom = fields.filter { field ->
        val key = field.name.removePrefix(prefix)
        if (field.name.startsWith(prefix) && key in databaseKeys && key !in data) {
            data[key] = field.value
            false
        } else true
    }
    return data to custom
}

internal fun databaseFields(data: Map<String, String>, display: Boolean = false) =
    databaseKeys.filter { it == "类型" || !data[it].isNullOrEmpty() }.map { key ->
        FfiVaultField(name = if (display) key else prefix + key,
            value = data[key].orEmpty().ifEmpty { "其他" },
            fieldType = if (databaseSecret(key)) 1u else 0u)
    }

internal fun validDatabasePort(port: String) = port.isEmpty() ||
    (port.length <= 5 && port.all { it in '0'..'9' } && (port.toIntOrNull() ?: 0) in 1..65535)
