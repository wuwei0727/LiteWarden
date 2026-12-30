package com.litewarden.app.ui.screens

import uniffi.litewarden_ffi.FfiVaultUri

internal val webRuleLabels = listOf("主域名", "域（含端口）", "匹配开头", "完全匹配", "正则表达式", "从不")

internal fun String.isDesktopRule() = startsWith("litewarden://", true) || startsWith("wardtype://", true)
internal fun String.isMobileAddress() = startsWith("androidapp://", true) || startsWith("iosapp://", true)

internal fun FfiVaultUri.ruleLabel(): String? {
    val rule = matchType?.toInt() ?: return null
    if (uri.isMobileAddress() && rule in listOf(0, 1, 3)) return null
    return webRuleLabels.getOrNull(rule) ?: "原有规则"
}

internal fun addressEntries(entries: List<FfiVaultUri>, legacy: List<String>) =
    entries.ifEmpty { legacy.map { FfiVaultUri(it, null) } }

internal data class RuleChoice(val type: UByte?, val label: String, val hint: String)

internal fun FfiVaultUri.ruleButtonLabel(): String = when {
    matchType == null -> if (uri.isMobileAddress()) "按包名" else "默认"
    uri.isMobileAddress() && matchType?.toInt() != 5 -> "原有规则"
    else -> ruleLabel() ?: "原有规则"
}

internal fun FfiVaultUri.ruleChoices(): List<RuleChoice> = buildList {
    if (uri.isMobileAddress()) {
        add(RuleChoice(null, "按包名匹配", "应用包名必须完全一致"))
        val old = matchType?.toInt()
        if (old != null && old != 5) {
            add(RuleChoice(matchType, "原规则 · ${webRuleLabels.getOrNull(old) ?: old}",
                if (old in listOf(0, 1, 3)) "应用按完整包名匹配" else "此规则不参与应用包名匹配"))
        }
    } else {
        add(RuleChoice(null, "默认", "按主域名匹配，同端口优先"))
        listOf("同主域名的子域名互认", "主机名与端口必须完全一致", "网址前缀一致即匹配",
            "完整网址完全一致才匹配", "使用正则表达式匹配网址").forEachIndexed { i, hint ->
            add(RuleChoice(i.toUByte(), webRuleLabels[i], hint))
        }
    }
    add(RuleChoice(5u, webRuleLabels[5], "仅作记录，不参与自动填充匹配"))
}
