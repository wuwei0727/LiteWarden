package com.litewarden.app.ui.screens

import java.time.LocalDate
import uniffi.litewarden_ffi.FfiVaultField
import uniffi.litewarden_ffi.FfiVaultIdentity

// 和 src/lib/identity.ts 共享的存储键，显示文案可以单独调整。
private const val prefix = "LW-ID1/"
internal val documents = listOf("身份证", "护照", "驾驶证", "港澳通行证", "台湾通行证", "居住证", "社保卡", "海外 SSN", "其他证件")
internal val addressKeys = listOf("类型", "国家 / 地区", "省 / 州", "城市", "区 / 县", "邮政编码", "详细地址", "楼栋 / 单元", "地址补充")
internal val documentKeys = listOf("证件号码", "签发机关", "签发日期", "有效期至")
internal val extras = listOf("性别", "出生日期", "国籍", "民族", "英文姓名 / 拼音", "职位")
internal typealias Profile = Map<String, String>

internal fun Profile.groups(kind: String) = keys.map { it.substringBefore('/') }
    .filter { it.startsWith(kind) && it.removePrefix(kind).toIntOrNull() != null }.distinct()

internal fun Profile.hasGroup(group: String) = keys.any { it.startsWith("$group/") }

internal fun Profile.addressText(group: String) =
    (addressKeys.drop(1) - "邮政编码" + "邮政编码").mapNotNull { get("$group/$it") }
        .filter { it.isNotBlank() }.joinToString(" ")

private fun standard(id: FfiVaultIdentity?) = mapOf(
    "姓" to id?.lastName, "名" to id?.firstName, "称谓" to id?.title, "中间名" to id?.middleName,
    "邮箱" to id?.email, "电话" to id?.phone, "单位" to id?.company, "用户名" to id?.username,
    "身份证/证件号码" to id?.ssn, "护照/证件号码" to id?.passportNumber, "驾驶证/证件号码" to id?.licenseNumber,
    "地址1/国家 / 地区" to id?.country, "地址1/省 / 州" to id?.state, "地址1/城市" to id?.city,
    "地址1/邮政编码" to id?.postalCode, "地址1/详细地址" to id?.address1,
    "地址1/楼栋 / 单元" to id?.address2, "地址1/地址补充" to id?.address3,
)

private val standardKeys = standard(null).keys
private val contact = Regex("(电话|邮箱)[0-9]+")
private val address = Regex("地址[0-9]+")
private fun extension(key: String): Boolean {
    if (key in standardKeys) return false
    if (key == "身份证/类型" || key in extras || contact.matches(key)) return true
    val group = key.substringBefore('/')
    val part = key.substringAfter('/', "")
    return (group in documents && part in documentKeys) || (address.matches(group) && part in addressKeys)
}

private fun fieldType(key: String): UByte = if (key.endsWith("/证件号码")) 1u else 0u

internal fun readProfile(id: FfiVaultIdentity?, fields: List<FfiVaultField>): Pair<Profile, List<FfiVaultField>> {
    val data = linkedMapOf<String, String>()
    standard(id).forEach { (k, v) -> if (!v.isNullOrEmpty()) data[k] = v }
    val custom = fields.filterNot { field ->
        val k = field.name.removePrefix(prefix)
        if (field.name.startsWith(prefix) && extension(k) && k !in data && field.fieldType == fieldType(k)) {
            data[k] = field.value
            true
        } else false
    }
    return data to custom
}

internal fun Profile.extensions() = mapNotNull { (k, v) ->
    if (extension(k) && v.isNotBlank()) FfiVaultField(name = prefix + k, value = v.trim(), fieldType = fieldType(k)) else null
}

internal fun Profile.identity(): FfiVaultIdentity {
    fun value(k: String) = get(k)?.trim()?.takeIf { it.isNotEmpty() }
    return FfiVaultIdentity(
        lastName = value("姓"), firstName = value("名"), title = value("称谓"), middleName = value("中间名"),
        email = value("邮箱"), phone = value("电话"), company = value("单位"), username = value("用户名"),
        ssn = value("身份证/证件号码"), passportNumber = value("护照/证件号码"), licenseNumber = value("驾驶证/证件号码"),
        country = value("地址1/国家 / 地区"), state = value("地址1/省 / 州"), city = value("地址1/城市"),
        postalCode = value("地址1/邮政编码"), address1 = value("地址1/详细地址"),
        address2 = value("地址1/楼栋 / 单元"), address3 = value("地址1/地址补充"),
    )
}

internal data class ProfileSection(val title: String, val rows: List<Pair<String, String>>)

internal fun Profile.sections(): List<ProfileSection> = buildList {
    fun rows(keys: List<String>, prefix: String = "") = keys.mapNotNull { k ->
        get(prefix + k)?.takeIf { it.isNotBlank() }?.let { k to it }
    }
    val names = listOfNotNull(get("名"), get("中间名"), get("姓"))
    val name = if (names.size == 2 && get("中间名") == null && names.any { s -> s.any { it in '一'..'鿿' } })
        names.reversed().joinToString("") else names.joinToString(" ")
    val full = listOfNotNull(get("称谓"), name).joinToString(" ").trim()
    add(ProfileSection("个人资料", listOfNotNull(full.takeIf { it.isNotBlank() }?.let { "姓名" to it }) + rows(extras.dropLast(1))))
    add(ProfileSection("联系方式", rows(listOf("电话") + groups("电话") + "邮箱" + groups("邮箱") + listOf("用户名", "单位", "职位"))))
    for (doc in documents) add(ProfileSection(if (doc == "身份证" && "身份证/类型" !in this@sections) "身份证 / 社保号" else doc, rows(documentKeys, "$doc/")))
    for (group in groups("地址")) {
        val text = addressText(group)
        if (text.isNotBlank()) add(ProfileSection(get("$group/类型") ?: "联系地址", listOf("地址" to text)))
    }
}.filter { it.rows.isNotEmpty() }

// 删除首地址时将下一条补到标准地址字段，与桌面端一致。
internal fun Profile.forSave(): Profile {
    val result = linkedMapOf<String, String>()
    val addresses = groups("地址").filter { g -> addressKeys.any { !get("$g/$it").isNullOrBlank() } }
    for ((key, value) in this) {
        val group = key.substringBefore('/')
        if (!address.matches(group)) result[key] = value
        else {
            val i = addresses.indexOf(group)
            if (i >= 0) result["地址${i + 1}/" + key.substringAfter('/')] = value
        }
    }
    if (documentKeys.none { !get("身份证/$it").isNullOrBlank() }) result.remove("身份证/类型")
    return result
}

internal fun formatBirthday(value: String): String {
    val digits = value.filter { it in '0'..'9' }.take(8)
    return listOf(digits.take(4), digits.drop(4).take(2), digits.drop(6))
        .filter { it.isNotEmpty() }.joinToString("-")
}

internal fun birthdayError(value: String): String? {
    if (value.isEmpty()) return null
    if (value.length != 10 || formatBirthday(value) != value) return "请按 YYYY-MM-DD 输入出生日期"
    val date = runCatching { LocalDate.parse(value) }.getOrNull()
    return when {
        date == null || date.year == 0 -> "出生日期不存在"
        date.isAfter(LocalDate.now()) -> "出生日期不能晚于今天"
        else -> null
    }
}
