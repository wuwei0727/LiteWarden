package com.litewarden.app.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import com.litewarden.app.LiteWardenApp
import com.litewarden.app.MainActivity
import com.litewarden.app.R
import com.litewarden.app.core.VaultRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import uniffi.litewarden_ffi.FfiCipherWriteInput
import java.util.regex.Pattern

class LiteWardenAutofillService : AutofillService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            AutofillDiagLog.append(this, "onFillRequest: structure=null")
            callback.onSuccess(null)
            return
        }
        val isManualRequest = (request.flags and FillRequest.FLAG_MANUAL_REQUEST) != 0
        val parsed = AutofillParser.parse(structure, isManualRequest)
        if (!isManualRequest && AutofillParser.isIgnoredPackage(parsed.packageName)) {
            callback.onSuccess(null)
            return
        }
        val ids = parsed.allIds
        // 小米原生登录页切换安全键盘时，内联候选可能随输入法一起消失。
        val dropdown = Build.MANUFACTURER.equals("Xiaomi", ignoreCase = true) &&
            parsed.webDomain.isNullOrBlank() && !AutofillParser.isBrowserPackage(parsed.packageName)
        val inlineRequest = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !dropdown) {
            request.inlineSuggestionsRequest
        } else {
            null
        }
        AutofillDiagLog.append(
            this,
            "onFillRequest pkg=${parsed.packageName} domain=${parsed.webDomain} " +
                "userIds=${parsed.usernameIds.size} passIds=${parsed.passwordIds.size} otpIds=${parsed.otpIds.size} " +
                "inline=${inlineRequest != null}",
        )
        if (ids.isEmpty()) {
            AutofillDiagLog.append(this, "未识别到可填充字段，跳过")
            callback.onSuccess(null)
            return
        }

        var inlineIndex = 0
        val maxInline = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            inlineRequest?.maxSuggestionCount ?: 0
        } else {
            0
        }

        fun nextInlinePresentation(title: String, subtitle: String): InlinePresentation? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R || inlineRequest == null) return null
            val specs = inlineRequest.inlinePresentationSpecs
            if (inlineIndex >= maxInline || specs.isEmpty()) return null
            val spec = specs.getOrElse(inlineIndex) { specs.last() }
            inlineIndex++
            return createInlinePresentation(spec, title, subtitle)
        }

        val repo = (application as LiteWardenApp).repository
        serviceScope.launch {
            try {
                if (cancellationSignal.isCanceled) return@launch

                val response = AccountResponse(this@LiteWardenAutofillService, repo).build(
                    parsed, maxInline, { inlineIndex = 0 }, ::nextInlinePresentation,
                )
                if (!cancellationSignal.isCanceled) callback.onSuccess(response)
            } catch (t: Throwable) {
                AutofillDiagLog.append(this@LiteWardenAutofillService, "异常: ${t.javaClass.simpleName}: ${t.message}")
                if (!cancellationSignal.isCanceled) {
                    callback.onSuccess(null)
                }
            }
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess()
            return
        }
        val parsed = AutofillParser.parse(structure)
        val username = parsed.usernameValue?.trim().orEmpty()
        val password = parsed.passwordValue.orEmpty()
        if (username.isEmpty() && password.isEmpty()) {
            callback.onSuccess()
            return
        }

        val repo = (application as LiteWardenApp).repository
        if (!repo.isUnlockedNow()) {
            callback.onFailure("LiteWarden 未解锁，无法自动保存凭据")
            return
        }

        val name = parsed.webDomain?.takeIf { it.isNotBlank() }
            ?: parsed.packageName?.substringAfterLast('.')
            ?: "新凭据"
        val uris = buildList {
            parsed.webDomain?.takeIf { it.isNotBlank() }?.let { add("https://$it") }
            parsed.packageName?.takeIf { it.isNotBlank() }?.let { add("androidapp://$it") }
        }

        serviceScope.launch {
            runCatching {
                repo.createCipher(
                    FfiCipherWriteInput(
                        cipherType = 1u,
                        folderId = null,
                        name = name,
                        favorite = false,
                        username = username.takeIf { it.isNotEmpty() },
                        password = password.takeIf { it.isNotEmpty() },
                        totpSecret = null,
                        notes = null,
                        uris = uris,
                        uriEntries = null,
                        fields = emptyList(),
                        card = null,
                        identity = null,
                    )
                )
            }.onSuccess {
                callback.onSuccess()
            }.onFailure {
                callback.onFailure(it.message ?: "保存凭据失败")
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.R)
    @SuppressLint("RestrictedApi")
    private fun createInlinePresentation(
        spec: android.widget.inline.InlinePresentationSpec,
        title: String,
        subtitle: String,
    ): InlinePresentation? = runCatching {
        if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) {
            return null
        }
        val pi = PendingIntent.getActivity(
            this,
            title.hashCode(),
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val slice = InlineSuggestionUi.newContentBuilder(pi)
            .setContentDescription(title)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setStartIcon(Icon.createWithResource(this, R.drawable.litewarden_logo))
            .build()
            .slice
        InlinePresentation(slice, spec, false)
    }.getOrNull()

}

// 解锁后用完整的新响应替换系统缓存的入口，账号仍在点选时重新校验。
internal class AccountResponse(private val context: Context, private val repo: VaultRepository) {
    companion object {
        private val MATCH_ALL_PATTERN: Pattern = Pattern.compile(".*", Pattern.DOTALL)
    }

    @Suppress("DEPRECATION")
    suspend fun build(
        parsed: ParsedAutofillRequest,
        maxInline: Int = 0,
        resetInline: () -> Unit = {},
        nextInlinePresentation: (String, String) -> InlinePresentation? = { _, _ -> null },
    ): FillResponse {
        val responseBuilder = FillResponse.Builder()
        val saveIds = parsed.credentialIds.toTypedArray()
        val saveType = buildSaveType(parsed)
        if (saveType != 0) {
            responseBuilder.setSaveInfo(SaveInfo.Builder(saveType, saveIds).build())
        }

        if (parsed.otpIds.isNotEmpty()) {
            val title = "填入动态验证码"
            val target = parsed.webDomain ?: parsed.packageName ?: "LiteWarden"
            responseBuilder.addDataset(buildAuthDataset(
                parsed, title, target, nextInlinePresentation(title, target), otpOnly = true,
            ))
        }
        // 两种建议属于不同字段，验证码不占用账号框的键盘名额。
        resetInline()
        if (parsed.credentialIds.isEmpty()) {
            return responseBuilder.build()
        }
        if (!repo.isUnlockedNow() && parsed.otpIds.isEmpty()) {
            val title = "LiteWarden · 选择账号"
            val subtitle = parsed.webDomain ?: parsed.packageName ?: "LiteWarden"
            val inline = nextInlinePresentation(title, subtitle)
            val sender = prompt(parsed, title, refresh = true).intentSender
            val view = presentation(title, subtitle)
            if (Build.VERSION.SDK_INT >= 30 && inline != null) {
                responseBuilder.setAuthentication(saveIds, sender, view, inline)
            } else {
                responseBuilder.setAuthentication(saveIds, sender, view)
            }
            return responseBuilder.build()
        }
        val matches = if (repo.isUnlockedNow()) {
            runCatching { repo.fillSuggestions(parsed.packageName, parsed.webDomain) }.getOrDefault(emptyList())
        } else emptyList()
        val usable = matches.filter { match ->
            (parsed.usernameIds.isNotEmpty() && !match.username.isNullOrBlank()) ||
                (parsed.passwordIds.isNotEmpty() && !match.password.isNullOrEmpty())
        }.take(5)
        val limit = FieldRules.inlineMatchLimit(maxInline, usable.size)
        usable.forEachIndexed { index, matched ->
            val sub = matched.username?.takeIf { it.isNotBlank() } ?: "LiteWarden"
            val inlinePres = if (index < limit) nextInlinePresentation(matched.name, sub) else null
            responseBuilder.addDataset(buildAuthDataset(
                parsed, matched.name, sub, inlinePres, selectedId = matched.id,
            ))

        }

        val title = if (usable.isEmpty()) "LiteWarden · 选择账号" else "选择其他账号"
        val target = parsed.webDomain ?: parsed.packageName ?: "浏览全部"
        responseBuilder.addDataset(buildAuthDataset(
            parsed, title, target, nextInlinePresentation(title, target), showAll = usable.isNotEmpty(),
        ))
        AutofillDiagLog.append(context, "已构建 ${usable.size} 个匹配账号和选择入口")
        return responseBuilder.build()
    }

    private fun prompt(
        parsed: ParsedAutofillRequest,
        title: String,
        otpOnly: Boolean = false,
        selectedId: String? = null,
        showAll: Boolean = false,
        refresh: Boolean = false,
    ): PendingIntent {
        val intent = Intent(context, AutofillPromptActivity::class.java).apply {
            // 每个请求独立，避免新页面覆盖旧页面的字段 ID。
            action = java.util.UUID.randomUUID().toString()
            putExtra(AutofillPromptActivity.EXTRA_PACKAGE_NAME, parsed.packageName)
            putExtra(AutofillPromptActivity.EXTRA_WEB_DOMAIN, parsed.webDomain)
            putExtra(AutofillPromptActivity.EXTRA_SELECTED_ID, selectedId)
            putExtra(AutofillPromptActivity.EXTRA_SHOW_ALL, showAll)
            putExtra(AutofillPromptActivity.EXTRA_REFRESH, refresh)
            if (otpOnly) {
                putParcelableArrayListExtra(AutofillPromptActivity.EXTRA_OTP_IDS, ArrayList(parsed.otpIds))
            } else {
                putParcelableArrayListExtra(AutofillPromptActivity.EXTRA_USERNAME_IDS, ArrayList(parsed.usernameIds))
                putParcelableArrayListExtra(AutofillPromptActivity.EXTRA_PASSWORD_IDS, ArrayList(parsed.passwordIds))
            }
        }
        val flags = PendingIntent.FLAG_MUTABLE
        return PendingIntent.getActivity(
            context,
            (title + parsed.packageName + parsed.webDomain).hashCode(),
            intent,
            flags,
        )
    }

    private fun presentation(title: String, subtitle: String) =
        RemoteViews(context.packageName, R.layout.autofill_dataset_item).apply {
            setTextViewText(R.id.autofill_title, title)
            setTextViewText(R.id.autofill_subtitle, subtitle)
        }

    @Suppress("DEPRECATION")
    private fun buildAuthDataset(
        parsed: ParsedAutofillRequest,
        title: String,
        subtitle: String,
        inlinePresentation: InlinePresentation?,
        otpOnly: Boolean = false,
        selectedId: String? = null,
        showAll: Boolean = false,
    ): Dataset {
        val pendingIntent = prompt(parsed, title, otpOnly, selectedId, showAll)
        val presentation = presentation(title, subtitle)
        val builder = Dataset.Builder(presentation)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
            builder.setInlinePresentation(inlinePresentation)
        }
        builder.setAuthentication(pendingIntent.intentSender)
        (if (otpOnly) parsed.otpIds else parsed.credentialIds).forEach { id ->
            builder.setValue(id, null, MATCH_ALL_PATTERN, presentation)
        }
        return builder.build()
    }

    private fun buildSaveType(parsed: ParsedAutofillRequest): Int {
        var type = 0
        if (parsed.usernameIds.isNotEmpty()) type = type or SaveInfo.SAVE_DATA_TYPE_USERNAME
        if (parsed.passwordIds.isNotEmpty()) type = type or SaveInfo.SAVE_DATA_TYPE_PASSWORD
        return type
    }
}
