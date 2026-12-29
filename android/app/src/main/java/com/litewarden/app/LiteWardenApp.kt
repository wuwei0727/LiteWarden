package com.litewarden.app

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.litewarden.app.core.VaultRepository

class LiteWardenApp : Application() {
    companion object {
        const val CHANNEL_ID_GENERAL = "litewarden_general"
    }

    lateinit var repository: VaultRepository
        private set

    override fun onCreate() {
        super.onCreate()
        repository = VaultRepository(this)
        createNotificationChannel()
        if (com.litewarden.app.tile.QuickFillNotification.isEnabled(this)) {
            com.litewarden.app.tile.QuickFillNotification.show(this)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID_GENERAL,
                "LiteWarden 常规通知",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "密码库状态与快捷填充提示"
            }
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(channel)
        }
    }
}
