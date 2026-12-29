package com.litewarden.app.passkey

internal object PasswordPolicy {
    fun matchesApp(uris: List<String>, pkg: String) =
        pkg.isNotBlank() && uris.any { it.trimEnd('/') == "androidapp://$pkg" }

    fun accepts(username: String?, password: String?, allowed: Set<String>) =
        !username.isNullOrBlank() && !password.isNullOrEmpty() && (allowed.isEmpty() || username in allowed)
}
