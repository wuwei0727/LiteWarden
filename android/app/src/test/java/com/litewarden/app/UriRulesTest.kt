package com.litewarden.app

import com.litewarden.app.ui.screens.*
import org.junit.Assert.*
import org.junit.Test
import uniffi.litewarden_ffi.FfiVaultUri

class UriRulesTest {
    @Test fun inlineChoicesPreserveStoredTypes() {
        val web = FfiVaultUri("https://example.org", null)
        assertEquals("默认", web.ruleButtonLabel())
        assertEquals(listOf(null, 0, 1, 2, 3, 4, 5), web.ruleChoices().map { it.type?.toInt() })
        val app = FfiVaultUri("androidapp://org.demo", null)
        assertEquals("按包名", app.ruleButtonLabel())
        assertEquals(listOf(null, 5), app.ruleChoices().map { it.type?.toInt() })
        assertEquals(listOf(null, 0, 5), app.copy(matchType = 0u).ruleChoices().map { it.type?.toInt() })
        assertEquals("从不", app.copy(matchType = 5u).ruleButtonLabel())
    }

    @Test fun editKeepsOtherRulesAndLegacyDefaults() {
        val old = listOf("https://example.org", "androidapp://org.demo", "litewarden://demo")
        val entries = addressEntries(emptyList(), old)
        assertTrue(entries.all { it.matchType == null })
        val saved = entries.mapIndexed { i, item -> item.copy(matchType = listOf(3, 0, 5)[i].toUByte()) }
        val reopened = addressEntries(saved, old)
        assertEquals("完全匹配", reopened[0].ruleLabel())
        assertNull(reopened[1].ruleLabel())
        assertTrue(reopened[2].uri.isDesktopRule())
        assertEquals("从不", reopened[1].copy(matchType = 5u).ruleLabel())
        assertEquals(saved, reopened)
    }
}
