package com.litewarden.app

import com.litewarden.app.ui.screens.*
import org.junit.Assert.*
import org.junit.Test
import uniffi.litewarden_ffi.FfiVaultField

class DatabaseEntryTest {
    @Test fun databaseRoundTrip() {
        val custom = FfiVaultField("密码", "separate", 1u)
        for (engine in databaseEngines) {
            val data = mapOf("类型" to engine, "服务器" to "test.local", "端口" to "5432",
                "用户名" to "demo", "密码" to " example ", "连接选项" to "ssl=true")
            val fields = databaseFields(data)
            assertEquals("LW-DB1/类型", fields.first().name)
            assertEquals(2, fields.count { it.fieldType.toInt() == 1 })
            assertEquals(data to listOf(custom), readDatabase(fields + custom))
            assertTrue(databaseFields(data, true).none { it.name.startsWith("LW-") })
        }
        assertEquals("其他", databaseFields(emptyMap()).single().value)
    }

    @Test fun portRange() {
        listOf("", "1", "65535").forEach { assertTrue(validDatabasePort(it)) }
        listOf("0", "65536", "-1", "1a", "3.2").forEach { assertFalse(validDatabasePort(it)) }
    }
}
