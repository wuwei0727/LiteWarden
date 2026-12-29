package com.litewarden.app.accessibility

import android.accessibilityservice.AccessibilityService
import android.os.Bundle
import android.os.SystemClock
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.Toast
import com.litewarden.app.LiteWardenApp
import com.litewarden.app.autofill.AutofillParser
import com.litewarden.app.autofill.FieldRules
import com.litewarden.app.core.VaultUiState
import java.lang.ref.WeakReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class LiteWardenAccessibilityService : AccessibilityService() {
    data class Target(val pkg: String, val windowId: Int)

    companion object {
        private var reference: WeakReference<LiteWardenAccessibilityService>? = null
        val current get() = reference?.get()
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var pending: Job? = null
    var target: Target? = null
        private set

    override fun onServiceConnected() {
        super.onServiceConnected()
        reference = WeakReference(this)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val pkg = event?.packageName?.toString()?.takeIf { it.isNotBlank() } ?: return
        if (pkg == packageName || AutofillParser.isIgnoredPackage(pkg)) return
        if (event.windowId >= 0) target = Target(pkg, event.windowId)
    }

    // 关闭选择器之后才会恢复原窗口。等待期间只保留条目 ID，不缓存密码。
    fun fillAfterDismiss(expected: Target, cipherId: String) {
        pending?.cancel()
        pending = scope.launch {
            val deadline = SystemClock.elapsedRealtime() + 1500
            while (true) {
                delay(80)
                if (SystemClock.elapsedRealtime() >= deadline) break
                val root = rootInActiveWindow ?: continue
                val pkg = root.packageName?.toString() ?: continue
                if (pkg == packageName || AutofillParser.isIgnoredPackage(pkg)) continue
                if (pkg != expected.pkg || root.windowId != expected.windowId) break
                val repo = (application as LiteWardenApp).repository
                val vault = repo.state.value as? VaultUiState.Unlocked ?: break
                val cipher = vault.snapshot.ciphers.firstOrNull {
                    it.id == cipherId && !it.deleted && it.cipherType.toInt() == 1
                } ?: break
                val result = runCatching { fillLogin(root, cipher.username, cipher.password) }
                    .getOrNull() ?: "未识别到明确的登录框，请长按输入框选择自动填充"
                Toast.makeText(this@LiteWardenAccessibilityService, result, Toast.LENGTH_LONG).show()
                return@launch
            }
            Toast.makeText(this@LiteWardenAccessibilityService, "原登录窗口已变化，请重新选择", Toast.LENGTH_SHORT).show()
        }
    }

    private fun fillLogin(root: AccessibilityNodeInfo, username: String?, password: String?): String? {
        val fields = mutableListOf<AccessibilityNodeInfo>()
        fun visit(node: AccessibilityNodeInfo, depth: Int) {
            if (depth > 32 || fields.size > 2 || node.className == "android.webkit.WebView") return
            if (node.isVisibleToUser && node.isEnabled && node.isEditable) {
                val meta = listOfNotNull(node.hintText, node.contentDescription, node.viewIdResourceName)
                    .joinToString(" ").lowercase()
                if (!FieldRules.isVerificationCode(meta, emptyList())) fields.add(node)
            }
            for (i in 0 until node.childCount) node.getChild(i)?.let { visit(it, depth + 1) }
        }
        visit(root, 0)
        if (fields.size !in 1..2) return null
        val pass = fields.singleOrNull { it.isPassword } ?: return null
        val user = fields.firstOrNull()?.takeIf { !it.isPassword && fields.last() == pass }
        fun write(field: AccessibilityNodeInfo?, value: String?): Boolean {
            if (field == null || value.isNullOrEmpty() || !field.refresh() ||
                !field.isVisibleToUser || !field.isEnabled || !field.isEditable ||
                field.isPassword != (field == pass) || field.windowId != root.windowId ||
                field.packageName != root.packageName) return false
            val args = Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value)
            }
            return field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        }
        val userFilled = write(user, username)
        val passFilled = write(pass, password)
        return when {
            userFilled && passFilled -> "已填入账号和密码"
            passFilled -> "已填入密码"
            userFilled -> "仅填入账号，请手动填写密码"
            else -> null
        }
    }

    override fun onInterrupt() {
        pending?.cancel()
        target = null
    }

    override fun onDestroy() {
        scope.cancel()
        if (current === this) reference = null
        super.onDestroy()
    }
}
