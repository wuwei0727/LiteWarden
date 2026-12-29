package com.litewarden.app

import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.litewarden.app.core.VaultUiState
import com.litewarden.app.ui.screens.LoginScreen
import com.litewarden.app.ui.screens.MainVaultShell
import com.litewarden.app.ui.screens.UnlockScreen
import com.litewarden.app.ui.theme.LiteWardenTheme
import kotlinx.coroutines.launch

class MainActivity : FragmentActivity() {
    private var lastBackgroundAtMs: Long = 0L
    private var autoLockMinutesCache: Int = 5

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        val repo = (application as LiteWardenApp).repository

        setContent {
            LiteWardenTheme {
                val uiState by repo.state.collectAsState()
                var clipboardClearSecs by remember { mutableIntStateOf(30) }
                var autoLockMinutes by remember { mutableIntStateOf(5) }
                var preventScreenshots by remember { mutableStateOf(true) }
                var autoCopyTotpOnFill by remember { mutableStateOf(true) }

                LaunchedEffect(Unit) {
                    repo.refreshState()
                    repo.getSetting("mobile_clipboard_clear_secs")?.toIntOrNull()?.let {
                        clipboardClearSecs = it
                    }
                    repo.getSetting("mobile_auto_lock_minutes")?.toIntOrNull()?.let {
                        autoLockMinutes = it
                        autoLockMinutesCache = it
                    }
                    repo.getSetting("mobile_prevent_screenshots")?.let {
                        preventScreenshots = it != "false"
                    }
                    repo.getSetting("mobile_auto_copy_totp")?.let {
                        autoCopyTotpOnFill = it != "false"
                    }
                }

                LaunchedEffect(preventScreenshots) {
                    if (preventScreenshots) {
                        window.setFlags(
                            WindowManager.LayoutParams.FLAG_SECURE,
                            WindowManager.LayoutParams.FLAG_SECURE,
                        )
                    } else {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    }
                }

                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    when (val s = uiState) {
                        VaultUiState.Loading -> {
                            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                CircularProgressIndicator()
                            }
                        }
                        VaultUiState.LoggedOut -> LoginScreen(repository = repo)
                        is VaultUiState.Locked -> UnlockScreen(account = s.account, repository = repo)
                        is VaultUiState.Unlocked -> MainVaultShell(
                            snapshot = s.snapshot,
                            repository = repo,
                            clipboardClearSecs = clipboardClearSecs,
                            onClipboardClearSecsChange = { secs ->
                                clipboardClearSecs = secs
                                lifecycleScope.launch {
                                    repo.setSetting("mobile_clipboard_clear_secs", secs.toString())
                                }
                            },
                            autoLockMinutes = autoLockMinutes,
                            onAutoLockMinutesChange = { mins ->
                                autoLockMinutes = mins
                                autoLockMinutesCache = mins
                                lifecycleScope.launch {
                                    repo.setSetting("mobile_auto_lock_minutes", mins.toString())
                                }
                            },
                            preventScreenshots = preventScreenshots,
                            onPreventScreenshotsChange = { enabled ->
                                preventScreenshots = enabled
                                lifecycleScope.launch {
                                    repo.setSetting("mobile_prevent_screenshots", enabled.toString())
                                }
                            },
                            autoCopyTotpOnFill = autoCopyTotpOnFill,
                            onAutoCopyTotpOnFillChange = { enabled ->
                                autoCopyTotpOnFill = enabled
                                lifecycleScope.launch {
                                    repo.setSetting("mobile_auto_copy_totp", enabled.toString())
                                }
                            },
                        )
                    }
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        lastBackgroundAtMs = SystemClock.elapsedRealtime()
    }

    override fun onStart() {
        super.onStart()
        val repo = (application as LiteWardenApp).repository
        if (autoLockMinutesCache > 0 && lastBackgroundAtMs > 0L) {
            val backgroundAt = lastBackgroundAtMs
            val timeoutMs = autoLockMinutesCache * 60_000L
            lifecycleScope.launch { repo.lockIfIdle(backgroundAt, timeoutMs) }
        }
        lastBackgroundAtMs = 0L
    }
}
