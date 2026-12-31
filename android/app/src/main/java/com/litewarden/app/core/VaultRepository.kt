package com.litewarden.app.core

import android.content.Context
import android.os.SystemClock
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import uniffi.litewarden_ffi.FfiException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import uniffi.litewarden_ffi.FfiCipherWriteInput
import uniffi.litewarden_ffi.FfiCreatePasskeyRequest
import uniffi.litewarden_ffi.FfiCreatePasskeyResponse
import uniffi.litewarden_ffi.FfiLoginResult
import uniffi.litewarden_ffi.FfiMatchedCipher
import uniffi.litewarden_ffi.FfiPasskeyAssertionResponse
import uniffi.litewarden_ffi.FfiPasskeyCandidate
import uniffi.litewarden_ffi.FfiPassphraseOptions
import uniffi.litewarden_ffi.FfiPasswordOptions
import uniffi.litewarden_ffi.FfiPinOptions
import uniffi.litewarden_ffi.FfiSavedAccountInfo
import uniffi.litewarden_ffi.FfiSignAssertionRequest
import uniffi.litewarden_ffi.FfiTotpCode
import uniffi.litewarden_ffi.FfiVaultSnapshot
import uniffi.litewarden_ffi.MobileVaultEngine
import uniffi.litewarden_ffi.ffiGeneratePassphrase
import uniffi.litewarden_ffi.ffiGeneratePassword
import uniffi.litewarden_ffi.ffiGeneratePin
import uniffi.litewarden_ffi.ffiGenerateTotp
import java.io.File

fun Throwable.vaultMessage(fallback: String): String = when (this) {
    is FfiException.Locked -> "密码库已锁定，请重新解锁"
    is FfiException.NoAccount -> "请先登录账号"
    is FfiException.Auth -> msg
    is FfiException.Network -> msg
    is FfiException.Internal -> msg
    else -> message
}?.takeIf { it.isNotBlank() } ?: fallback

sealed interface VaultUiState {
    data object Loading : VaultUiState
    data object LoggedOut : VaultUiState
    data class Locked(val account: FfiSavedAccountInfo) : VaultUiState
    data class Unlocked(val snapshot: FfiVaultSnapshot) : VaultUiState
}

internal data class FillRanking(
    val key: String = "",
    val ids: List<String> = emptyList(),
    val pinned: String = "",
    val excluded: Set<String> = emptySet(),
    val last: String = "",
)

class VaultRepository(private val context: Context) {
    private val dbPath = File(context.filesDir, "vault.db").absolutePath
    private val engine: MobileVaultEngine by lazy { MobileVaultEngine.open(dbPath) }

    private val _state = MutableStateFlow<VaultUiState>(VaultUiState.Loading)
    val state: StateFlow<VaultUiState> = _state.asStateFlow()

    private val localSession = Mutex()
    private val _syncing = MutableStateFlow(false)
    val syncing = _syncing.asStateFlow()
    @Volatile private var lastUnlockMs = 0L

    private suspend fun <T> changeSession(block: () -> T): T = withContext(Dispatchers.IO) {
        localSession.withLock { block() }
    }

    private fun publishUnlock(snapshot: FfiVaultSnapshot) {
        lastUnlockMs = SystemClock.elapsedRealtime()
        _state.value = VaultUiState.Unlocked(snapshot)
    }

    suspend fun refreshState() = changeSession {
        val initial = _state.value
        if (engine.isUnlocked()) {
            runCatching { engine.getSnapshot() }
                .onSuccess { _state.compareAndSet(initial, VaultUiState.Unlocked(it)) }
                .onFailure { loadLockedOrLoggedOut() }
        } else {
            loadLockedOrLoggedOut()
        }
    }

    private fun loadLockedOrLoggedOut() {
        val account = runCatching { engine.getSavedAccountInfo() }.getOrNull()
        _state.value = if (account != null) {
            VaultUiState.Locked(account)
        } else {
            VaultUiState.LoggedOut
        }
    }

    fun loginSyncBytes(): Long = engine.loginSyncBytes().toLong()

    suspend fun loginPassword(
        serverUrl: String,
        email: String,
        masterPassword: String,
        acceptInvalidCerts: Boolean,
        twoFactorProvider: UByte? = null,
        twoFactorToken: String? = null,
    ): FfiLoginResult = withContext(Dispatchers.IO) {
        val result = engine.loginPassword(
            serverUrl = serverUrl,
            email = email,
            masterPassword = masterPassword,
            acceptInvalidCerts = acceptInvalidCerts,
            twoFactorProvider = twoFactorProvider,
            twoFactorToken = twoFactorToken,
        )
        if (result is FfiLoginResult.Success) {
            publishUnlock(result.snapshot)
        }
        result
    }

    suspend fun loginApiKey(
        serverUrl: String,
        clientId: String,
        clientSecret: String,
        masterPassword: String,
        acceptInvalidCerts: Boolean,
    ): FfiVaultSnapshot = withContext(Dispatchers.IO) {
        val snap = engine.loginApiKey(
            serverUrl = serverUrl,
            clientId = clientId,
            clientSecret = clientSecret,
            masterPassword = masterPassword,
            acceptInvalidCerts = acceptInvalidCerts,
        )
        publishUnlock(snap)
        snap
    }

    suspend fun unlockWithMasterPassword(masterPassword: String): FfiVaultSnapshot =
        changeSession {
            val snap = engine.unlockWithMasterPassword(masterPassword)
            publishUnlock(snap)
            snap
        }

    suspend fun unlockWithPin(pin: String): FfiVaultSnapshot = changeSession {
        val snap = engine.unlockWithPin(pin)
        publishUnlock(snap)
        snap
    }

    suspend fun unlockWithRawUserKey(userKeyB64: String): FfiVaultSnapshot =
        changeSession {
            val snap = engine.unlockWithRawUserKey(userKeyB64)
            publishUnlock(snap)
            snap
        }

    suspend fun exportUserKeyB64(): String = withContext(Dispatchers.IO) {
        engine.exportUserKeyB64()
    }

    suspend fun setupPin(pin: String) = withContext(Dispatchers.IO) {
        engine.setupPin(pin)
    }

    suspend fun clearPin() = withContext(Dispatchers.IO) {
        engine.clearPin()
    }

    suspend fun lockIfIdle(backgroundAtMs: Long, timeoutMs: Long) = changeSession {
        // 后台期间可能已在快捷填充窗口重新解锁。
        val idleMs = SystemClock.elapsedRealtime() - maxOf(backgroundAtMs, lastUnlockMs)
        if (idleMs >= timeoutMs && engine.isUnlocked()) {
            engine.lock()
            loadLockedOrLoggedOut()
        }
    }

    suspend fun lock() = changeSession {
        engine.lock()
        loadLockedOrLoggedOut()
    }

    suspend fun logout() = changeSession {
        BiometricKeyStore.clearBiometricKey(context)
        engine.logout()
        _state.value = VaultUiState.LoggedOut
    }

    // 迟到的同步或写入结果不能重新打开已经锁定或切换的账户。
    private fun updateSnapshot(snapshot: FfiVaultSnapshot) {
        _state.update { current ->
            val profile = (current as? VaultUiState.Unlocked)?.snapshot?.profile
            if (profile?.id == snapshot.profile.id && profile.serverUrl == snapshot.profile.serverUrl) {
                VaultUiState.Unlocked(snapshot)
            } else {
                current
            }
        }
    }

    suspend fun syncVault(): Boolean {
        if (!_syncing.compareAndSet(false, true)) return false
        try {
            return withContext(Dispatchers.IO) {
                val before = _state.value as? VaultUiState.Unlocked ?: return@withContext false
                val snap = engine.syncVault()
                _state.compareAndSet(before, VaultUiState.Unlocked(snap))
            }
        } catch (locked: FfiException.Locked) {
            refreshState()
            return false
        } finally {
            _syncing.value = false
        }
    }

    // 自动填充保存期间与切换账号、锁定和其他保存请求互斥。
    internal suspend fun <T> withSaveSession(vault: VaultUiState.Unlocked, block: suspend () -> T): T =
        withContext(Dispatchers.IO) {
            localSession.withLock {
                check(_state.value === vault && engine.isUnlocked())
                block()
            }
        }

    suspend fun createCipher(input: FfiCipherWriteInput): FfiVaultSnapshot =
        withContext(Dispatchers.IO) {
            val snap = engine.createCipher(input)
            updateSnapshot(snap)
            snap
        }

    suspend fun updateCipher(cipherId: String, input: FfiCipherWriteInput): FfiVaultSnapshot =
        withContext(Dispatchers.IO) {
            val snap = engine.updateCipher(cipherId, input)
            updateSnapshot(snap)
            snap
        }

    suspend fun softDeleteCipher(cipherId: String): FfiVaultSnapshot =
        withContext(Dispatchers.IO) {
            val snap = engine.softDeleteCipher(cipherId)
            updateSnapshot(snap)
            snap
        }

    suspend fun restoreCipher(cipherId: String): FfiVaultSnapshot =
        withContext(Dispatchers.IO) {
            val snap = engine.restoreCipher(cipherId)
            updateSnapshot(snap)
            snap
        }

    suspend fun permanentDeleteCipher(cipherId: String): FfiVaultSnapshot =
        withContext(Dispatchers.IO) {
            val snap = engine.permanentDeleteCipher(cipherId)
            updateSnapshot(snap)
            snap
        }

    suspend fun createFolder(name: String): FfiVaultSnapshot = withContext(Dispatchers.IO) {
        val snap = engine.createFolder(name)
        updateSnapshot(snap)
        snap
    }

    suspend fun renameFolder(folderId: String, name: String): FfiVaultSnapshot =
        withContext(Dispatchers.IO) {
            val snap = engine.renameFolder(folderId, name)
            updateSnapshot(snap)
            snap
        }

    suspend fun deleteFolder(folderId: String): FfiVaultSnapshot =
        withContext(Dispatchers.IO) {
            val snap = engine.deleteFolder(folderId)
            updateSnapshot(snap)
            snap
        }

    suspend fun matchCiphersForAndroid(
        packageName: String?,
        webDomain: String?,
    ): List<FfiMatchedCipher> = withContext(Dispatchers.IO) {
        engine.matchCiphersForAndroid(packageName, webDomain)
    }

    // 独立于通行密钥的 RP 校验，偏好仅用于 Android 自动填充。
    private fun fillKey(pkg: String?, domain: String?): String {
        val profile = (_state.value as? VaultUiState.Unlocked)?.snapshot?.profile ?: return ""
        val target = when {
            !domain.isNullOrBlank() -> "web:" + domain.trim().lowercase()
            !pkg.isNullOrBlank() && !com.litewarden.app.autofill.AutofillParser.isBrowserPackage(pkg) -> "app:$pkg"
            else -> return ""
        }
        val raw = listOf(profile.serverUrl, profile.id, target).joinToString("\u0000")
        return "fill_v1_" + java.security.MessageDigest.getInstance("SHA-256")
            .digest(raw.toByteArray()).joinToString("") { "%02x".format(it) }
    }

    internal suspend fun fillRanking(pkg: String?, domain: String?): FillRanking = withContext(Dispatchers.IO) {
        val key = fillKey(pkg, domain)
        if (key.isEmpty()) return@withContext FillRanking()
        val pinned = engine.getSetting(key + "_pin").orEmpty()
        val excluded = engine.getSetting(key + "_hide").orEmpty().split(',').filter { it.isNotEmpty() }.toSet()
        val last = engine.getSetting(key + "_last").orEmpty().takeUnless { it in excluded }.orEmpty()
        val matches = engine.matchCiphersForAndroid(pkg, domain)
        val ids = matches.sortedWith(compareByDescending<FfiMatchedCipher> { it.score / 100 }
            .thenByDescending { it.cipher.id == last }.thenByDescending { it.score })
            .map { it.cipher.id }
        val ranked = (listOf(pinned) + ids).filter { it.isNotEmpty() && it !in excluded }.distinct()
        if (fillKey(pkg, domain) != key) return@withContext FillRanking()
        FillRanking(key, ranked, pinned, excluded, last)
    }

    internal suspend fun updateFillRule(pkg: String?, domain: String?, ranking: FillRanking, id: String, pin: Boolean) =
        changeSession {
            val key = ranking.key
            check(key.isNotEmpty() && key == fillKey(pkg, domain))
            val hidden = ranking.excluded.toMutableSet()
            if (pin || id in hidden) hidden.remove(id) else hidden.add(id)
            val preferred = when {
                ranking.pinned == id -> ""
                pin -> id
                else -> ranking.pinned
            }
            engine.setSetting(key + "_hide", hidden.joinToString(","))
            engine.setSetting(key + "_pin", preferred)
        }

    internal suspend fun fillSuggestions(pkg: String?, domain: String?) = withContext(Dispatchers.IO) {
        val ranking = fillRanking(pkg, domain)
        val snapshot = (_state.value as? VaultUiState.Unlocked)?.snapshot
        if (ranking.key.isEmpty() || fillKey(pkg, domain) != ranking.key || snapshot == null) return@withContext emptyList()
        val byId = snapshot.ciphers.associateBy { it.id }
        ranking.ids.mapNotNull { byId[it] }.filter { !it.deleted && it.cipherType.toInt() == 1 }
    }

    suspend fun recordFillUsage(
        packageName: String,
        webDomain: String,
        isBrowser: Boolean,
        cipherId: String,
    ) = withContext(Dispatchers.IO) {
        val key = fillKey(packageName, webDomain)
        if (key.isNotEmpty()) engine.setSetting(key + "_last", cipherId)
        engine.recordFillUsage(packageName, webDomain, isBrowser, cipherId)
    }

    suspend fun listPasskeysForRp(
        rpId: String,
        allowCredentialIdsB64Url: List<String>,
    ): List<FfiPasskeyCandidate> = withContext(Dispatchers.IO) {
        engine.listPasskeysForRp(rpId, allowCredentialIdsB64Url)
    }

    suspend fun createPasskeyAndSave(
        cipherId: String?,
        request: FfiCreatePasskeyRequest,
    ): FfiCreatePasskeyResponse = withContext(Dispatchers.IO) {
        val resp = engine.createPasskeyAndSave(cipherId, request)
        runCatching { engine.getSnapshot() }.onSuccess {
            updateSnapshot(it)
        }
        resp
    }

    suspend fun signPasskeyAssertion(
        cipherId: String,
        credentialIdB64Url: String,
        request: FfiSignAssertionRequest,
    ): FfiPasskeyAssertionResponse = withContext(Dispatchers.IO) {
        engine.signPasskeyAssertion(cipherId, credentialIdB64Url, request)
    }

    suspend fun getSetting(key: String): String? = withContext(Dispatchers.IO) {
        engine.getSetting(key)
    }

    suspend fun setSetting(key: String, value: String) = withContext(Dispatchers.IO) {
        engine.setSetting(key, value)
    }

    fun isUnlockedNow(): Boolean = engine.isUnlocked()

    fun generateTotp(secretOrUri: String): FfiTotpCode = ffiGenerateTotp(secretOrUri)

    fun generatePassword(opts: FfiPasswordOptions): String = ffiGeneratePassword(opts)

    fun generatePassphrase(opts: FfiPassphraseOptions): String = ffiGeneratePassphrase(opts)

    fun generatePin(opts: FfiPinOptions): String = ffiGeneratePin(opts)
}
