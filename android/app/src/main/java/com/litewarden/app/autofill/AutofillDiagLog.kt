package com.litewarden.app.autofill

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object AutofillDiagLog {
    private const val FILE_NAME = "autofill_diag.log"
    private val lock = Any()

    fun append(context: Context, message: String) {
        runCatching {
            val ts = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
            val line = "[$ts] $message"
            synchronized(lock) {
                val file = File(context.filesDir, FILE_NAME)
                val existing = if (file.exists()) file.readLines().takeLast(60) else emptyList()
                file.writeText((existing + line).joinToString("\n"))
            }
        }
    }

    fun read(context: Context): String = synchronized(lock) {
        val file = File(context.filesDir, FILE_NAME)
        if (!file.exists()) "暂无自动填充触发记录。\n如果打开其他 App 或网页输入框后这里依然为空，说明系统尚未将填充请求分发给 LiteWarden（请检查系统自动填充设置、输入法安全键盘或后台自启动限制）。"
        else file.readText()
    }

    fun clear(context: Context) {
        synchronized(lock) {
            runCatching { File(context.filesDir, FILE_NAME).delete() }
        }
    }
}
