package com.litewarden.app.core

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object BiometricKeyStore {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "litewarden_biometric_user_key"
    private const val PREFS_NAME = "litewarden_bio_prefs"
    private const val PREF_CIPHERTEXT = "bio_enc_user_key"
    private const val PREF_IV = "bio_enc_iv"

    fun isHardwareAvailable(context: Context): Boolean {
        val manager = BiometricManager.from(context)
        val res = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        return res == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun isBiometricEnabled(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.contains(PREF_CIPHERTEXT) && prefs.contains(PREF_IV)
    }

    fun clearBiometricKey(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(PREF_CIPHERTEXT)
            .remove(PREF_IV)
            .apply()
        runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }
    }

    fun authenticateAndEncrypt(
        activity: FragmentActivity,
        userKeyB64: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val cipher = runCatching {
            val key = getOrCreateSecretKey()
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        }.getOrElse {
            onError("初始化生物识别密钥失败：${it.message}")
            return
        }

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        onError("生物识别加密句柄无效")
                        return
                    }
                    runCatching {
                        val encrypted = authedCipher.doFinal(userKeyB64.toByteArray(Charsets.UTF_8))
                        val iv = authedCipher.iv
                        activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                            .edit()
                            .putString(PREF_CIPHERTEXT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                            .putString(PREF_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                            .apply()
                    }.onSuccess {
                        onSuccess()
                    }.onFailure {
                        onError("保存生物识别密钥失败：${it.message}")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            }
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("启用生物识别解锁")
            .setSubtitle("验证指纹或面部以保护密码库解锁密钥")
            .setNegativeButtonText("取消")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun authenticateAndDecrypt(
        activity: FragmentActivity,
        title: String = "解锁 LiteWarden",
        subtitle: String = "请验证指纹或面部信息",
        onSuccess: (String) -> Unit,
        onError: (String) -> Unit,
    ) {
        val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val encB64 = prefs.getString(PREF_CIPHERTEXT, null)
        val ivB64 = prefs.getString(PREF_IV, null)
        if (encB64 == null || ivB64 == null) {
            onError("尚未配置生物识别解锁")
            return
        }

        val cipher = runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val key = ks.getKey(KEY_ALIAS, null) as? SecretKey
                ?: throw IllegalStateException("Keystore 密钥已失效，请重新启用")
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        }.getOrElse {
            clearBiometricKey(activity)
            onError("生物识别密钥已失效（可能系统变更了生物信息），请使用主密码解锁")
            return
        }

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        onError("生物识别解密句柄无效")
                        return
                    }
                    runCatching {
                        val encBytes = Base64.decode(encB64, Base64.NO_WRAP)
                        val plain = authedCipher.doFinal(encBytes)
                        String(plain, Charsets.UTF_8)
                    }.onSuccess {
                        onSuccess(it)
                    }.onFailure {
                        onError("解密生物识别密钥失败：${it.message}")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            }
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("取消")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun getOrCreateSecretKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }
}
