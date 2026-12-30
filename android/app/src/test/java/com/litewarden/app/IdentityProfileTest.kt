package com.litewarden.app

import com.litewarden.app.ui.screens.*
import org.junit.Assert.*
import org.junit.Test
import uniffi.litewarden_ffi.FfiVaultField

class IdentityProfileTest {
    @Test fun birthdayEditingAndValidation() {
        assertEquals("2000-02-29", formatBirthday("20000229"))
        assertEquals("2000-02-29", formatBirthday("2000/02/299"))
        assertEquals("2000-02", formatBirthday("2000-02-"))
        assertNull(birthdayError(""))
        assertNull(birthdayError("2000-02-29"))
        assertNull(birthdayError(java.time.LocalDate.now().toString()))
        for (invalid in listOf("1900-02-29", "222222222", "2000-02", "2000-13-01", "0000-01-01", "2999-01-01"))
            assertNotNull(invalid, birthdayError(invalid))
    }


    @Test fun roundTripKeepsAllStandardAndExtraFields() {
        val data = mapOf(
            "姓" to "测试", "名" to "甲", "称谓" to "女士", "中间名" to "A",
            "电话" to "+86 000", "电话2" to "+1 999", "邮箱" to "a@example.org", "邮箱2" to "b@example.org",
            "单位" to "示例", "用户名" to "demo", "地址1/详细地址" to "测试路", "地址2/类型" to "公司地址",
            "护照/签发机关" to "示例", "护照/有效期至" to "长期", "地址2/城市" to "乙城",
        ) + extras.associateWith { "示例" } + documents.associate { "$it/证件号码" to "demo-id" } +
            addressKeys.associate { "地址1/$it" to "地点" }
        val other = listOf(FfiVaultField(name = "电话", value = "保留", fieldType = 1u),
            FfiVaultField(name = "LW-ID1/未来字段", value = "保留", fieldType = 0u))
        val fields = data.extensions()
        assertEquals(6, fields.count { it.fieldType.toInt() == 1 })
        assertTrue(fields.any { it.name == "LW-ID1/居住证/证件号码" && it.fieldType.toInt() == 1 })
        val (loaded, custom) = readProfile(data.identity(), fields + other)
        assertEquals(data, loaded)
        assertEquals(other, custom)
        assertTrue(loaded.sections().any { it.title == "公司地址" && it.rows.first().second == "乙城" })
        assertEquals(9, loaded.sections().count { section -> section.rows.any { it.first == "证件号码" } })
        val promoted = loaded.filterKeys { !it.startsWith("地址1/") }.forSave()
        assertEquals("乙城", promoted.identity().city)
        assertEquals("公司地址", promoted["地址1/类型"])
        assertTrue(loaded.addressText("地址1").contains("地点"))
    }
}
