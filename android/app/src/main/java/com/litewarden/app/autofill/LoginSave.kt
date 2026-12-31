package com.litewarden.app.autofill

import com.litewarden.app.core.VaultRepository
import com.litewarden.app.core.VaultUiState
import uniffi.litewarden_ffi.FfiCipherWriteInput
import uniffi.litewarden_ffi.FfiVaultCipher

internal sealed interface SaveAction {
    data object Ignore : SaveAction
    data object Create : SaveAction
    data object Ambiguous : SaveAction
    data class Update(val id: String) : SaveAction
}

// 调用方按网址规则或应用包名筛选，不能使用推荐排序、置顶或展示条数判断重复。
internal fun decideSave(username: String?, password: String?, matches: List<FfiVaultCipher>): SaveAction {
    if (password.isNullOrEmpty()) return SaveAction.Ignore
    val user = username.orEmpty().trim()
    val accounts = matches.filter { !it.deleted && it.cipherType.toInt() == 1 }
    val same = accounts.filter { it.username.orEmpty().trim() == user }
    if (same.any { it.password == password }) return SaveAction.Ignore
    if (user.isEmpty() && accounts.isNotEmpty()) {
        return if (accounts.any { it.password == password }) SaveAction.Ignore else SaveAction.Ambiguous
    }
    if (same.isEmpty()) return SaveAction.Create
    return same.singleOrNull()?.let { SaveAction.Update(it.id) } ?: SaveAction.Ambiguous
}

internal fun ParsedAutofillRequest.hasSaveTarget() = !webDomain.isNullOrBlank() ||
    (!packageName.isNullOrBlank() && !AutofillParser.isBrowserPackage(packageName))

private suspend fun VaultRepository.candidates(parsed: ParsedAutofillRequest) =
    matchCiphersForAndroid(parsed.packageName, parsed.webDomain).map { it.cipher }

internal suspend fun VaultRepository.alreadySaved(parsed: ParsedAutofillRequest): Boolean {
    if (parsed.passwordValue.isNullOrEmpty() || !isUnlockedNow()) return false
    return runCatching {
        decideSave(parsed.usernameValue, parsed.passwordValue, candidates(parsed)) == SaveAction.Ignore
    }.getOrDefault(false)
}

internal fun FfiVaultCipher.withNewPassword(password: String) = FfiCipherWriteInput(
    cipherType, folderId, name, favorite, username, password, totpSecret, notes,
    uris, uriEntries.ifEmpty { null }, fields, card, identity,
)

internal suspend fun VaultRepository.saveLogin(
    vault: VaultUiState.Unlocked,
    parsed: ParsedAutofillRequest,
    confirmedId: String? = null,
): SaveAction = withSaveSession(vault) {
    val password = requireNotNull(parsed.passwordValue)
    val matches = candidates(parsed)
    val action = decideSave(parsed.usernameValue, password, matches)
    if (confirmedId != null) {
        check(action == SaveAction.Update(confirmedId))
        val entry = matches.single { it.id == confirmedId }
        check(entry == vault.snapshot.ciphers.single { it.id == confirmedId })
        updateCipher(confirmedId, entry.withNewPassword(password))
    } else if (action == SaveAction.Create) {
        val domain = parsed.webDomain?.takeIf { it.isNotBlank() }
        val pkg = parsed.packageName
        val uri = if (domain != null) "https://$domain" else "androidapp://${requireNotNull(pkg)}"
        createCipher(FfiCipherWriteInput(
            cipherType = 1u, folderId = null, favorite = false,
            name = domain ?: pkg.orEmpty().substringAfterLast('.'),
            username = parsed.usernameValue?.trim()?.ifEmpty { null }, password = password,
            totpSecret = null, notes = null, uris = listOf(uri), uriEntries = null,
            fields = emptyList(), card = null, identity = null,
        ))
    }
    action
}
