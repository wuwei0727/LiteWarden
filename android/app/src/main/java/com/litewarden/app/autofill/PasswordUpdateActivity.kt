package com.litewarden.app.autofill

import android.app.AlertDialog
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import com.litewarden.app.LiteWardenApp
import com.litewarden.app.core.VaultUiState
import java.lang.ref.WeakReference
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay

class PasswordUpdateActivity : ComponentActivity() {
    private class Request(
        val token: String,
        val vault: WeakReference<VaultUiState.Unlocked>,
        val parsed: ParsedAutofillRequest,
        val id: String,
    )

    companion object {
        // 系统只收到一次性请求标识。凭据不进入 Intent、日志或持久化状态。
        private val pending = AtomicReference<Request?>()

        internal fun confirm(
            context: Context,
            vault: VaultUiState.Unlocked,
            parsed: ParsedAutofillRequest,
            id: String,
        ): IntentSender {
            val token = UUID.randomUUID().toString()
            pending.set(Request(token, WeakReference(vault), parsed, id))
            Handler(Looper.getMainLooper()).postDelayed({ discard(token) }, 60_000)
            val intent = Intent(context, PasswordUpdateActivity::class.java).setAction(token)
            return PendingIntent.getActivity(
                context, 0, intent, PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE,
            ).intentSender
        }

        private fun discard(token: String?) {
            pending.get()?.takeIf { it.token == token }?.let { pending.compareAndSet(it, null) }
        }
    }

    private var dialog: AlertDialog? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val repo = (application as LiteWardenApp).repository
        val request = pending.get()?.takeIf { it.token == intent.action }
        val vault = request?.vault?.get()
        val item = vault?.snapshot?.ciphers?.singleOrNull { it.id == request?.id }
        if (request == null || vault == null || item == null || repo.state.value !== vault || !repo.isUnlockedNow()) {
            finish()
            return
        }
        val site = request.parsed.webDomain ?: request.parsed.packageName
        val prompt = AlertDialog.Builder(this)
            .setTitle("更新已保存的密码？")
            .setMessage("来源　$site\n条目　${item.name}\n账号　${item.username}\n\n仅在确认登录成功后更新。")
            .setNegativeButton("取消") { _, _ -> finish() }
            .setOnCancelListener { finish() }
            .setPositiveButton("更新密码") { _, _ ->
                if (!pending.compareAndSet(request, null)) {
                    Toast.makeText(this, "确认已过期，未更新密码", Toast.LENGTH_SHORT).show()
                    finish()
                    return@setPositiveButton
                }
                lifecycleScope.launch {
                    val result = runCatching { repo.saveLogin(vault, request.parsed, request.id) }
                    Toast.makeText(this@PasswordUpdateActivity,
                        if (result.isSuccess) "密码已更新" else "未能确认更新结果，请同步后核对",
                        Toast.LENGTH_LONG).show()
                    finish()
                }
            }.create()
        prompt.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        dialog = prompt
        prompt.show()
        lifecycleScope.launch {
            delay(60_000)
            if (prompt.isShowing) finish()
        }
        lifecycleScope.launch {
            repo.state.collect { if (it !== vault && prompt.isShowing) finish() }
        }
    }

    override fun onDestroy() {
        dialog?.dismiss()
        if (!isChangingConfigurations) discard(intent.action)
        super.onDestroy()
    }
}
