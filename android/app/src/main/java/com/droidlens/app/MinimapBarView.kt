package com.droidlens.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.util.AttributeSet
import android.view.MotionEvent
import android.view.View

class MinimapBarView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {

    private var totalSpan: Long = 0x5000L
    private var minAddr: Long = 0L
    private var currentAddr: Long = 0L
    private var segments: List<Triple<Long, Long, Int>> = emptyList() // start, end, color
    var onSeekAddr: ((Long) -> Unit)? = null

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val triPath = Path()

    fun setBinaryData(bin: LoadedBinary) {
        val allAddrs = bin.sections.filter { it.addr > 0 && it.size > 0 }
        if (allAddrs.isEmpty()) {
            minAddr = 0L
            totalSpan = maxOf(1L, bin.fileSize.toLong())
            segments = listOf(Triple(0L, totalSpan, 0xFF3A82F6.toInt()))
        } else {
            minAddr = allAddrs.minOf { it.addr }
            val maxAddr = allAddrs.maxOf { it.addr + it.size }
            totalSpan = maxOf(1L, maxAddr - minAddr)
            segments = allAddrs.map { sec ->
                val color = when {
                    sec.name == ".text" || sec.flags.contains("X") && sec.name != ".plt" -> 0xFF3A82F6.toInt()
                    sec.name == ".plt" -> 0xFFC678DD.toInt()
                    sec.name == ".rodata" || sec.name == ".dynstr" -> 0xFF7D8590.toInt()
                    else -> 0xFFA59958.toInt()
                }
                Triple(sec.addr, sec.addr + sec.size, color)
            }
        }
        invalidate()
    }

    fun setCursorAddr(addr: Long) {
        currentAddr = addr
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0 || h <= 0) return

        paint.color = 0xFF20242A.toInt()
        canvas.drawRect(0f, 0f, w, h, paint)

        val barTop = h * 0.18f
        val barBot = h * 0.65f
        for ((s, e, color) in segments) {
            val x1 = ((s - minAddr).toFloat() / totalSpan) * w
            val x2 = ((e - minAddr).toFloat() / totalSpan) * w
            paint.color = color
            canvas.drawRect(x1.coerceIn(0f, w), barTop, maxOf(x1 + 2f, x2).coerceIn(0f, w), barBot, paint)
        }

        val cx = (((currentAddr - minAddr).toFloat() / totalSpan) * w).coerceIn(6f, w - 6f)
        paint.color = 0xFFE5C07B.toInt()
        triPath.reset()
        triPath.moveTo(cx, barBot - 2f)
        triPath.lineTo(cx - 8f, h)
        triPath.lineTo(cx + 8f, h)
        triPath.close()
        canvas.drawPath(triPath, paint)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (event.action == MotionEvent.ACTION_DOWN || event.action == MotionEvent.ACTION_MOVE) {
            if (width > 0) {
                val ratio = (event.x / width).coerceIn(0f, 1f)
                val target = minAddr + (ratio * totalSpan).toLong()
                onSeekAddr?.invoke(target)
                return true
            }
        }
        return super.onTouchEvent(event)
    }
}
