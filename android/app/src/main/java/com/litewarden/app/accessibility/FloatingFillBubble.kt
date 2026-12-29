package com.litewarden.app.accessibility

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import com.litewarden.app.R
import com.litewarden.app.tile.QuickFillOverlayActivity
import kotlin.math.abs

class FloatingFillBubble(private val context: Context) {
    companion object {
        private const val PREFS_NAME = "litewarden_bubble_prefs"
        private const val KEY_OFFSET_Y = "bubble_y"
    }

    private val windowManager = context.getSystemService(Context.WINDOW_SERVICE) as WindowManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private var bubbleView: View? = null
    private var currentPackage: String? = null
    private val fadeRunnable = Runnable {
        bubbleView?.animate()?.alpha(0.55f)?.setDuration(300)?.start()
    }

    @SuppressLint("ClickableViewAccessibility")
    fun show(targetPackage: String) {
        if (!Settings.canDrawOverlays(context)) return
        currentPackage = targetPackage
        mainHandler.post {
            if (bubbleView != null) {
                bubbleView?.alpha = 1f
                scheduleFade()
                return@post
            }

            val density = context.resources.displayMetrics.density
            val container = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                val padH = (12 * density).toInt()
                val padV = (8 * density).toInt()
                setPadding(padH, padV, padH, padV)
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#2563EB"))
                    cornerRadius = 999f
                }
                elevation = 8 * density
            }

            val icon = ImageView(context).apply {
                setImageResource(R.drawable.litewarden_logo)
                val size = (16 * density).toInt()
                layoutParams = LinearLayout.LayoutParams(size, size).apply {
                    marginEnd = (6 * density).toInt()
                }
            }
            val label = TextView(context).apply {
                text = "填充"
                setTextColor(Color.WHITE)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            }
            container.addView(icon)
            container.addView(label)

            val savedY = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getInt(KEY_OFFSET_Y, (-40 * density).toInt())

            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT,
            ).apply {
                gravity = Gravity.END or Gravity.CENTER_VERTICAL
                x = (8 * density).toInt()
                y = savedY
            }

            var downRawY = 0f
            var startY = 0
            var moved = false
            val touchSlop = (10 * density)

            container.setOnTouchListener { _, event ->
                when (event.action) {
                    MotionEvent.ACTION_DOWN -> {
                        mainHandler.removeCallbacks(fadeRunnable)
                        container.alpha = 1f
                        downRawY = event.rawY
                        startY = params.y
                        moved = false
                        true
                    }
                    MotionEvent.ACTION_MOVE -> {
                        val dy = (event.rawY - downRawY).toInt()
                        if (abs(dy) > touchSlop) {
                            moved = true
                        }
                        if (moved) {
                            params.y = startY + dy
                            runCatching { windowManager.updateViewLayout(container, params) }
                        }
                        true
                    }
                    MotionEvent.ACTION_UP -> {
                        if (moved) {
                            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                                .edit()
                                .putInt(KEY_OFFSET_Y, params.y)
                                .apply()
                            scheduleFade()
                        } else {
                            val pkg = currentPackage
                            hide()
                            val intent = Intent(context, QuickFillOverlayActivity::class.java).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                putExtra(QuickFillOverlayActivity.EXTRA_LAST_PACKAGE, pkg)
                            }
                            runCatching { context.startActivity(intent) }
                        }
                        true
                    }
                    else -> false
                }
            }

            runCatching {
                windowManager.addView(container, params)
                bubbleView = container
                scheduleFade()
            }
        }
    }

    fun hide() {
        mainHandler.removeCallbacks(fadeRunnable)
        mainHandler.post {
            bubbleView?.let { v ->
                runCatching { windowManager.removeView(v) }
                bubbleView = null
            }
        }
    }

    private fun scheduleFade() {
        mainHandler.removeCallbacks(fadeRunnable)
        mainHandler.postDelayed(fadeRunnable, 3000L)
    }
}
