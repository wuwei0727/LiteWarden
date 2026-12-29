package com.litewarden.app.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.litewarden.app.LiteWardenApp
import com.litewarden.app.R
import com.litewarden.app.core.ClipboardHelper
import com.litewarden.app.ui.components.FillPickerSheet
import com.litewarden.app.ui.theme.LiteWardenTheme
import kotlinx.coroutines.launch
import uniffi.litewarden_ffi.FfiVaultCipher
import java.util.regex.Pattern

class AutofillPromptActivity : FragmentActivity() {
    companion object {
        const val EXTRA_PACKAGE_NAME = "pkg"
        const val EXTRA_WEB_DOMAIN = "domain"
        const val EXTRA_SHOW_ALL = "show_all"
        const val EXTRA_REFRESH = "refresh_response"
        const val EXTRA_SELECTED_ID = "selected_id"
        const val EXTRA_OTP_IDS = "otp_ids"
        const val EXTRA_USERNAME_IDS = "user_ids"
        const val EXTRA_PASSWORD_IDS = "pass_ids"
        private val MATCH_ALL_PATTERN: Pattern = Pattern.compile(".*", Pattern.DOTALL)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        val repo = (application as LiteWardenApp).repository
        val pkg = intent.getStringExtra(EXTRA_PACKAGE_NAME)
        val domain = intent.getStringExtra(EXTRA_WEB_DOMAIN)
        val otpIds = getParcelableAutofillIds(EXTRA_OTP_IDS)
        val userIds = getParcelableAutofillIds(EXTRA_USERNAME_IDS)
        val passIds = getParcelableAutofillIds(EXTRA_PASSWORD_IDS)

        val selected = intent.getStringExtra(EXTRA_SELECTED_ID)
        if (selected != null && repo.isUnlockedNow()) {
            lifecycleScope.launch {
                val cipher = runCatching { repo.fillSuggestions(pkg, domain).find { it.id == selected } }.getOrNull()
                if (cipher == null || !repo.isUnlockedNow()) {
                    finishCancelled()
                    return@launch
                }
                runCatching { repo.recordFillUsage(pkg.orEmpty(), domain.orEmpty(), !domain.isNullOrBlank(), selected) }
                if (repo.isUnlockedNow()) returnFilledDataset(cipher, userIds, passIds) else finishCancelled()
            }
            return
        }

        val refresh: (suspend () -> Unit)? = if (intent.getBooleanExtra(EXTRA_REFRESH, false)) {
            {
                val request = ParsedAutofillRequest(pkg, domain, userIds, passIds, emptyList(), null, null)
                val response = runCatching { AccountResponse(this, repo).build(request) }.getOrNull()
                if (response != null && repo.isUnlockedNow()) {
                    setResult(Activity.RESULT_OK, Intent().apply {
                        putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response)
                    })
                    finish()
                } else finishCancelled()
            }
        } else null
        setContent {
            LiteWardenTheme {
                FillPickerSheet(
                    startWithAll = intent.getBooleanExtra(EXTRA_SHOW_ALL, false),
                    onReady = refresh,
                    targetSubtitle = if (otpIds.isEmpty()) domain ?: pkg else "动态验证码 · ${domain ?: pkg.orEmpty()}",
                    loginFilter = if (otpIds.isEmpty()) null else { item -> !item.totpSecret.isNullOrBlank() },
                    packageName = pkg,
                    webDomain = domain,
                    repository = repo,
                    onFillCipher = fill@{ cipher ->
                        if (otpIds.isNotEmpty()) {
                            val code = runCatching { repo.generateTotp(cipher.totpSecret.orEmpty()).code }.getOrNull()
                            if (code.isNullOrEmpty()) {
                                Toast.makeText(this, "无法生成动态验证码", Toast.LENGTH_SHORT).show()
                                return@fill
                            }
                            returnFilledDataset(cipher, emptyList(), emptyList(), otpIds, code)
                            return@fill
                        }
                        if ((cipher.username.isNullOrEmpty() || userIds.isEmpty()) &&
                            (cipher.password.isNullOrEmpty() || passIds.isEmpty())) {
                            Toast.makeText(this, "没有可填入的对应字段，请手动复制", Toast.LENGTH_SHORT).show()
                            return@fill
                        }
                        lifecycleScope.launch {
                            runCatching {
                                repo.recordFillUsage(
                                    packageName = pkg.orEmpty(),
                                    webDomain = domain.orEmpty(),
                                    isBrowser = !domain.isNullOrBlank(),
                                    cipherId = cipher.id,
                                )
                            }
                            val autoCopy = runCatching {
                                repo.getSetting("mobile_auto_copy_totp") != "false"
                            }.getOrDefault(true)
                            if (autoCopy && !cipher.totpSecret.isNullOrBlank()) {
                                runCatching { repo.generateTotp(cipher.totpSecret!!) }
                                    .onSuccess { totp ->
                                        ClipboardHelper.copySensitive(
                                            this@AutofillPromptActivity,
                                            "2FA 验证码",
                                            totp.code,
                                            isSensitive = true,
                                        )
                                        Toast.makeText(
                                            this@AutofillPromptActivity,
                                            "已自动复制验证码",
                                            Toast.LENGTH_SHORT,
                                        ).show()
                                    }
                            }
                            if (repo.isUnlockedNow()) returnFilledDataset(cipher, userIds, passIds) else finishCancelled()
                        }
                    },
                    onDismiss = { finishCancelled() },
                )
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun returnFilledDataset(
        cipher: FfiVaultCipher,
        userIds: List<AutofillId>,
        passIds: List<AutofillId>,
        otpIds: List<AutofillId> = emptyList(),
        code: String? = null,
    ) {
        val presentation = RemoteViews(packageName, R.layout.autofill_dataset_item).apply {
            setTextViewText(R.id.autofill_title, cipher.name)
            setTextViewText(R.id.autofill_subtitle, cipher.username ?: "LiteWarden")
        }
        val builder = Dataset.Builder(presentation)
        val user = cipher.username.orEmpty()
        val pass = cipher.password.orEmpty()
        if (user.isNotEmpty()) {
            userIds.forEach { id ->
                builder.setValue(id, AutofillValue.forText(user), MATCH_ALL_PATTERN, presentation)
            }
        }
        if (pass.isNotEmpty()) {
            passIds.forEach { id ->
                builder.setValue(id, AutofillValue.forText(pass), MATCH_ALL_PATTERN, presentation)
            }
        }
        if (code != null) {
            otpIds.forEach { builder.setValue(it, AutofillValue.forText(code), MATCH_ALL_PATTERN, presentation) }
        }
        val resultIntent = Intent().apply {
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build())
        }
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private fun finishCancelled() {
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    @Suppress("DEPRECATION")
    private fun getParcelableAutofillIds(key: String): List<AutofillId> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(key, AutofillId::class.java) ?: emptyList()
        } else {
            intent.getParcelableArrayListExtra(key) ?: emptyList()
        }
}
