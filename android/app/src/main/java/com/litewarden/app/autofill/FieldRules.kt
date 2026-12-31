package com.litewarden.app.autofill

import java.util.regex.Pattern

internal object FieldRules {
    // 由系统按输入框的实时内容过滤，避免延迟返回的候选打断输入。
    private val emptyField = Pattern.compile("")
    private val manualFill = Pattern.compile(".*", Pattern.DOTALL)
    fun suggestionFilter(manual: Boolean) = if (manual) manualFill else emptyField

    private val otp = Regex("""(?:^|[^a-z])(?:otp|totp|2fa|mfa|authenticator[ _-]?code|auth[ _-]?code|sms[_-]?code|verification[ _-]?code|one[ _-]?time[ _-]?(?:code|password))(?:$|[^a-z])""")
    private val login = Regex("""(?:^|[^a-z])(?:user[_-]?name|login[_-]?id|account[_-]?name|email[_-]?address)(?:$|[^a-z])""")

    fun isVerificationCode(text: String, hints: List<String>) =
        hints.any { it.contains("otp") || otp.containsMatchIn(it.lowercase()) } ||
            otp.containsMatchIn(text) || text.contains("验证码") || text.contains("动态密码") ||
            text.contains("动态口令") || text.contains("验证器代码")

    fun isTotpCandidate(text: String, hints: List<String>): Boolean {
        val meta = (text + " " + hints.joinToString(" ")).lowercase()
        return isVerificationCode(text, hints) &&
            listOf("sms", "短信", "手机验证码", "email", "邮箱", "邮件", "captcha", "图形", "图片", "cvv", "支付")
                .none(meta::contains)
    }

    fun isLoginScreen(className: String): Boolean {
        val screen = className.substringAfterLast('.').lowercase()
        return listOf("login", "signin", "sign_in", "log_in").any(screen::contains)
    }

    fun isLoginId(text: String) = login.containsMatchIn(text) ||
        text.trim().removePrefix("请输入").removePrefix("输入") in
            setOf("账号", "帐号", "账户", "用户名", "邮箱", "手机号", "email", "username", "login") ||
        listOf("登录账号", "登录帐号", "登录名", "邮箱登录", "qq号", "微信号").any(text::contains)

    // 为主动选择保留一格。只有一个位置时，有多个匹配就显示选择入口。
    fun inlineMatchLimit(slots: Int, matches: Int): Int =
        if (slots == 1 && matches == 1) 1 else (slots - 1).coerceAtLeast(0)
}
