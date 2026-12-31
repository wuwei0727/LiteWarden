package com.litewarden.app.autofill

import org.junit.Assert.assertEquals
import org.junit.Test
import uniffi.litewarden_ffi.FfiVaultCipher
import uniffi.litewarden_ffi.FfiVaultField

class LoginSaveTest {
    private val saved = FfiVaultCipher(
        "id", 1u, "folder", null, null, "Demo", true, false, null, null,
        "user", " pass ", true, "dummy", "notes", listOf("https://example.org"),
        emptyList(), emptyList(), listOf(FfiVaultField("custom", "test", 0u)), null, null,
    )

    @Test fun onlyNewAccountsCreateItems() {
        val matches = listOf(saved)
        assertEquals(SaveAction.Ignore, decideSave(" user ", " pass ", matches))
        assertEquals(SaveAction.Ignore, decideSave("user", "", matches))
        assertEquals(SaveAction.Ignore, decideSave(null, " pass ", matches))
        assertEquals(SaveAction.Create, decideSave("other", " pass ", matches))
        assertEquals(SaveAction.Create, decideSave("user", " pass ", emptyList()))
        assertEquals(SaveAction.Create, decideSave("user", " pass ", listOf(saved.copy(deleted = true))))
    }

    @Test fun updatesNeedAnUnambiguousAccount() {
        assertEquals(SaveAction.Update("id"), decideSave("user", "pass", listOf(saved)))
        assertEquals(SaveAction.Ambiguous, decideSave(null, "changed", listOf(saved)))
        val both = listOf(saved, saved.copy(id = "another", password = "different"))
        assertEquals(SaveAction.Ambiguous, decideSave("user", "changed", both))
        assertEquals(SaveAction.Ignore, decideSave("user", "different", both))
    }

    @Test fun updatingPreservesMetadata() {
        val input = saved.withNewPassword("new")
        assertEquals("new", input.password)
        assertEquals(saved.fields, input.fields)
        assertEquals(saved.notes, input.notes)
        assertEquals(saved.totpSecret, input.totpSecret)
        assertEquals(saved.uris, input.uris)
        assertEquals(saved.folderId, input.folderId)
        assertEquals(saved.favorite, input.favorite)
    }
}
