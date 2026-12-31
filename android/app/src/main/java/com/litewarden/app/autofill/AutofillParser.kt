package com.litewarden.app.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

data class ParsedAutofillRequest(
    val packageName: String?,
    val webDomain: String?,
    val usernameIds: List<AutofillId>,
    val passwordIds: List<AutofillId>,
    val otpIds: List<AutofillId>,
    val usernameValue: String?,
    val passwordValue: String?,
) {
    val credentialIds: List<AutofillId>
        get() = (usernameIds + passwordIds).distinct()
    val allIds get() = credentialIds + otpIds
}

object AutofillParser {
    private val IGNORED_PACKAGES = setOf(
        "com.android.systemui",
        "com.miui.notification",
        "com.android.mms",
        "com.google.android.apps.messaging",
        "com.android.settings",
        "com.miui.home",
        "com.android.launcher",
        "com.android.launcher3",
        "com.android.dialer",
        "com.android.contacts",
        "com.litewarden.app",
    )

    private val NON_CREDENTIAL_KEYWORDS = listOf(
        "search", "query", "url_bar", "omnibox", "location_bar", "address_bar",
        "reply", "message", "comment", "chat", "sms", "mms", "note", "memo",
        "搜索", "搜一搜", "查找", "网址", "回复", "发消息", "评论", "说点什么", "输入短信",
    )

    fun isIgnoredPackage(packageName: String?): Boolean {
        if (packageName.isNullOrBlank()) return false
        val pkg = packageName.lowercase()
        return pkg in IGNORED_PACKAGES ||
            pkg.contains("inputmethod") ||
            pkg.contains("keyboard") ||
            pkg.contains("launcher")
    }

    fun isBrowserPackage(packageName: String?): Boolean {
        if (packageName.isNullOrBlank()) return false
        val pkg = packageName.lowercase()
        return pkg.contains("browser") ||
            pkg.contains("chrome") ||
            pkg.contains("firefox") ||
            pkg.contains("emmx") ||
            pkg.contains("quark") ||
            pkg.contains("ucmobile") ||
            pkg.contains("via")
    }

    fun parse(
        structure: AssistStructure,
        isManualRequest: Boolean = false,
    ): ParsedAutofillRequest {
        var packageName: String? = structure.activityComponent?.packageName
        var webDomain: String? = null
        val strongUsernameIds = mutableListOf<AutofillId>()
        val weakUsernameIds = mutableListOf<AutofillId>()
        val passwordIds = mutableListOf<AutofillId>()
        val otpIds = mutableListOf<AutofillId>()
        var focusedOtp: AutofillId? = null
        val accountValues = mutableMapOf<AutofillId, String>()
        val passwordValues = mutableSetOf<String>()
        var focusedTextId: AutofillId? = null
        val fallbackEditableIds = mutableListOf<AutofillId>()

        fun traverse(node: AssistStructure.ViewNode, parentVisible: Boolean) {
            val isVisible = parentVisible && node.visibility == View.VISIBLE
            if (packageName.isNullOrBlank() && !node.idPackage.isNullOrBlank()) {
                packageName = node.idPackage
            }
            if (webDomain.isNullOrBlank() && !node.webDomain.isNullOrBlank()) {
                webDomain = node.webDomain
            }

            val autofillId = node.autofillId
            if (isVisible && autofillId != null && node.autofillType != View.AUTOFILL_TYPE_NONE) {
                val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
                val htmlAttrs: Map<String, String> = node.htmlInfo?.attributes
                    ?.associate { p -> p.first.orEmpty().lowercase() to p.second.orEmpty().lowercase() }
                    ?: emptyMap()
                val htmlTag = node.htmlInfo?.tag?.lowercase().orEmpty()
                val htmlType = htmlAttrs["type"].orEmpty()
                val htmlAutocomplete = htmlAttrs["autocomplete"].orEmpty()
                val htmlMeta = listOfNotNull(
                    htmlAttrs["name"],
                    htmlAttrs["id"],
                    htmlAttrs["placeholder"],
                    htmlAutocomplete,
                ).joinToString(" ")

                val hintText = listOfNotNull(
                    node.hint,
                    node.idEntry,
                    node.contentDescription?.toString(),
                    htmlMeta,
                ).joinToString(" ").lowercase()

                val inputType = node.inputType
                val inputClass = inputType and InputType.TYPE_MASK_CLASS
                val variation = inputType and InputType.TYPE_MASK_VARIATION
                val isTextPassword = inputClass == InputType.TYPE_CLASS_TEXT &&
                    (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
                val isNumberPassword = inputClass == InputType.TYPE_CLASS_NUMBER &&
                    variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
                val isPasswordInput = isTextPassword || isNumberPassword ||
                    htmlType == "password" ||
                    htmlAutocomplete.contains("password")

                val isUriField = inputClass == InputType.TYPE_CLASS_TEXT &&
                    variation == InputType.TYPE_TEXT_VARIATION_URI
                val codeField = FieldRules.isVerificationCode(hintText, hints)
                if (codeField && !isUriField && htmlType != "search" && node.autofillType == View.AUTOFILL_TYPE_TEXT &&
                    FieldRules.isTotpCandidate(hintText, hints) && htmlAttrs["maxlength"] != "1"
                ) {
                    otpIds.add(autofillId)
                    if (node.isFocused) focusedOtp = autofillId
                }
                val excluded = codeField || (!isPasswordInput && (
                    isUriField ||
                        htmlType == "search" ||
                        NON_CREDENTIAL_KEYWORDS.any { hintText.contains(it) }
                    ))

                val valueText = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()

                if (!excluded && node.isFocused && node.autofillType == View.AUTOFILL_TYPE_TEXT && focusedTextId == null) {
                    focusedTextId = autofillId
                }
                if (!excluded && passwordIds.isEmpty() && node.autofillType == View.AUTOFILL_TYPE_TEXT &&
                    (htmlTag == "input" || node.className?.contains("EditText", ignoreCase = true) == true)
                ) {
                    fallbackEditableIds.add(autofillId)
                    if (!isPasswordInput && !valueText.isNullOrBlank()) accountValues[autofillId] = valueText
                }

                if (!excluded && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                    val isStrongPassword = hints.any { it.contains("password") } || isPasswordInput ||
                        hintText.contains("password") || hintText.contains("passwd") ||
                        hintText.contains("密码")

                    val isStrongUsername = FieldRules.isLoginId(hintText) || FieldRules.isLoginId(node.hint.orEmpty().lowercase()) ||
                        hints.any { it.contains("username") || it.contains("email") } ||
                        variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS ||
                        htmlType == "email" ||
                        htmlAutocomplete.contains("username") ||
                        htmlAutocomplete.contains("email")

                    val isWeakUsername = hints.any { it.contains("phone") } ||
                        htmlType == "tel" ||
                        hintText.contains("username") || hintText.contains("email") ||
                        hintText.contains("login") || hintText.contains("account") ||
                        hintText.contains("账号") || hintText.contains("帐号") || hintText.contains("账户") ||
                        hintText.contains("手机号") || hintText.contains("邮箱")

                    when {
                        isStrongPassword -> {
                            if (node.isFocused) passwordIds.add(0, autofillId) else passwordIds.add(autofillId)
                            if (!valueText.isNullOrEmpty()) passwordValues.add(valueText)
                        }
                        isStrongUsername -> {
                            if (node.isFocused) strongUsernameIds.add(0, autofillId) else strongUsernameIds.add(autofillId)
                            if (!valueText.isNullOrBlank()) accountValues[autofillId] = valueText
                        }
                        isWeakUsername -> {
                            if (node.isFocused) weakUsernameIds.add(0, autofillId) else weakUsernameIds.add(autofillId)
                            if (!valueText.isNullOrBlank()) accountValues[autofillId] = valueText
                        }
                    }
                }
            }

            for (i in 0 until node.childCount) {
                traverse(node.getChildAt(i), isVisible)
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode ?: continue
            traverse(root, true)
        }

        // 严格规则：
        // - 存在密码框时，强/弱账号框都可以一起填充；
        // - 不存在密码框时，仅采纳强登录账号信号（autofillHints / email / autocomplete），避免普通文本框误弹。
        val finalUsernameIds = mutableListOf<AutofillId>()
        finalUsernameIds.addAll(strongUsernameIds)
        if (passwordIds.isNotEmpty()) {
            finalUsernameIds.addAll(weakUsernameIds)
            if (finalUsernameIds.isEmpty()) {
                // 有密码框但没认出账号框时，取密码框之前最近的可编辑框
                val candidate = fallbackEditableIds.lastOrNull { it !in passwordIds }
                if (candidate != null) finalUsernameIds.add(candidate)
            }
        }

        // 分步登录页可能只有手机号框，限登录 Activity 中当前聚焦的账号候选。
        if (passwordIds.isEmpty() && finalUsernameIds.isEmpty() && focusedTextId?.let { it in weakUsernameIds } == true &&
            FieldRules.isLoginScreen(structure.activityComponent?.className.orEmpty())
        ) {
            focusedTextId?.let { finalUsernameIds.add(it) }
        }

        // 浏览器地址栏（webDomain == null 且无密码框）在非手动请求时不弹出
        if (!isManualRequest && isBrowserPackage(packageName) && webDomain.isNullOrBlank() && passwordIds.isEmpty()) {
            finalUsernameIds.clear()
        }

        // 仅在用户主动长按点「自动填充」时，才对未命中强信号的普通聚焦输入框兜底
        if (isManualRequest && otpIds.isEmpty() && finalUsernameIds.isEmpty() && passwordIds.isEmpty()) {
            (focusedTextId ?: weakUsernameIds.firstOrNull() ?: fallbackEditableIds.firstOrNull())?.let {
                finalUsernameIds.add(it)
            }
        }

        // 不向同页多个验证框广播同一个动态码。
        val selectedOtp = listOfNotNull(focusedOtp ?: otpIds.singleOrNull())

        return ParsedAutofillRequest(
            packageName = packageName,
            webDomain = webDomain,
            usernameIds = finalUsernameIds.distinct(),
            passwordIds = passwordIds.distinct(),
            otpIds = selectedOtp,
            usernameValue = finalUsernameIds.firstNotNullOfOrNull { accountValues[it] },
            // 注册确认框允许重复值，多个不同密码不能猜测哪个应写入密码库。
            passwordValue = passwordValues.singleOrNull(),
        )
    }
}
