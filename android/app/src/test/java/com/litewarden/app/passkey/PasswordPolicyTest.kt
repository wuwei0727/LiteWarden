package com.litewarden.app.passkey

import org.junit.Assert.*
import org.junit.Test

class PasswordPolicyTest {
    @Test fun requiresExplicitAppBindingForAccountSuggestions() {
        val pkg = "com.example.demo"
        assertTrue(PasswordPolicy.matchesApp(listOf("androidapp://$pkg/"), pkg))
        assertFalse(PasswordPolicy.matchesApp(listOf("https://$pkg", "androidapp://$pkg.fake"), pkg))
        assertFalse(PasswordPolicy.matchesApp(listOf("androidapp://$pkg"), ""))
    }

    @Test fun enforcesRequestedAccountsAndRequiresBothValues() {
        assertTrue(PasswordPolicy.accepts("abc", "test", emptySet()))
        assertTrue(PasswordPolicy.accepts("abc", "test", setOf("abc")))
        assertFalse(PasswordPolicy.accepts("abc", "test", setOf("xyz")))
        assertFalse(PasswordPolicy.accepts(null, "test", emptySet()))
        assertFalse(PasswordPolicy.accepts("abc", "", emptySet()))
    }
}
