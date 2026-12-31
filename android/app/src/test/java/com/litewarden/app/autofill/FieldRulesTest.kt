package com.litewarden.app.autofill

import org.junit.Assert.*
import org.junit.Test

class FieldRulesTest {
    @Test fun typingDismissesAutomaticSuggestionsButAllowsExplicitFill() {
        val automatic = FieldRules.suggestionFilter(manual = false)
        val manual = FieldRules.suggestionFilter(manual = true)
        assertTrue(automatic.matcher("").matches())
        for (input in listOf("a", "用", "1", " ", "a\nb", "🔐")) {
            assertFalse(automatic.matcher(input).matches())
            assertTrue(manual.matcher(input).matches())
        }
    }

    @Test fun excludesCodesEvenWhenMasked() {
        for (hint in listOf("短信验证码", "动态密码", "sms_code", "one-time-code", "otp_input")) {
            assertTrue(hint, FieldRules.isVerificationCode(hint, emptyList()))
        }
        assertTrue(FieldRules.isVerificationCode("", listOf("smsotpcode")))
        assertFalse(FieldRules.isVerificationCode("current-password", listOf("password")))
    }

    @Test fun detectsLoginIdsWithoutGuessingSearchOrPaymentFields() {
        assertTrue(FieldRules.isLoginId("输入qq号/qid/邮箱"))
        assertTrue(FieldRules.isLoginId("login_id"))
        assertFalse(FieldRules.isLoginId("account balance"))
        assertFalse(FieldRules.isLoginId("search"))
    }

    @Test fun offersTotpOnlyForCompatibleFields() {
        for (hint in listOf("one-time-code", "totp", "2fa", "authenticator code")) {
            assertTrue(FieldRules.isVerificationCode("", listOf(hint)))
            assertTrue(FieldRules.isTotpCandidate("", listOf(hint)))
        }
        for (hint in listOf("短信验证码", "邮箱验证码", "图形验证码", "smsotpcode", "支付验证码")) {
            assertFalse(FieldRules.isTotpCandidate(hint, listOf("one-time-code")))
        }
        assertFalse(FieldRules.isTotpCandidate("password", emptyList()))
        assertTrue(FieldRules.isLoginId("请输入手机号"))
        assertTrue(FieldRules.isLoginId("账号"))
    }

    @Test fun identifiesLoginActivitiesByClassOnly() {
        assertTrue(FieldRules.isLoginScreen("com.tencent.mobileqq.activity.LoginPublicFragmentActivity"))
        assertTrue(FieldRules.isLoginScreen("app.SignInActivity"))
        assertFalse(FieldRules.isLoginScreen("app.login.EditContactActivity"))
    }

    @Test fun reservesKeyboardPickerForMultipleAccounts() {
        assertEquals(0, FieldRules.inlineMatchLimit(0, 3))
        assertEquals(1, FieldRules.inlineMatchLimit(1, 1))
        assertEquals(0, FieldRules.inlineMatchLimit(1, 3))
        assertEquals(2, FieldRules.inlineMatchLimit(3, 5))
    }
}
