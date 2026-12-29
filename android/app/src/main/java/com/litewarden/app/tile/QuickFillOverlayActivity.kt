package com.litewarden.app.tile

import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import com.litewarden.app.accessibility.LiteWardenAccessibilityService
import com.litewarden.app.autofill.AutofillParser
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import com.litewarden.app.LiteWardenApp
import com.litewarden.app.ui.components.FillPickerSheet
import com.litewarden.app.ui.theme.LiteWardenTheme

class QuickFillOverlayActivity : FragmentActivity() {
    companion object {
        const val EXTRA_LAST_PACKAGE = "last_pkg"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        val repo = (application as LiteWardenApp).repository
        val target = LiteWardenAccessibilityService.current?.target
        val lastPkg = target?.pkg
        val canFill = target != null && !AutofillParser.isBrowserPackage(lastPkg)

        setContent {
            LiteWardenTheme {
                FillPickerSheet(
                    targetSubtitle = if (canFill) lastPkg else "点账号、密码或验证码复制，再回登录页粘贴",
                    packageName = lastPkg,
                    webDomain = null,
                    repository = repo,
                    onFillCipher = if (!canFill) null else { cipher ->
                        val service = LiteWardenAccessibilityService.current
                        when {
                            service == null || service.target != target ->
                                Toast.makeText(this, "请先点击目标应用的登录框，再打开快捷填充", Toast.LENGTH_LONG).show()
                            !isFinishing -> {
                                finish()
                                service.fillAfterDismiss(target, cipher.id)
                            }
                        }
                    },
                    onDismiss = { finish() },
                )
            }
        }
    }
}
