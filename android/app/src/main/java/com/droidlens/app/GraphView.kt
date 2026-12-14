package com.droidlens.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Typeface
import android.util.AttributeSet
import android.view.GestureDetector
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View

class GraphView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {

    private data class LayoutNode(
        val block: BasicBlock,
        val rect: RectF,
        val lines: List<String>
    )

    private var nodes: List<LayoutNode> = emptyList()
    private var nodeById: Map<Int, LayoutNode> = emptyMap()
    private var edges: List<GraphEdge> = emptyList()
    private var contentMaxX = 800f
    private var contentMaxY = 600f
    private var offsetX = 40f
    private var offsetY = 40f
    private var scaleFactor = 1.0f
    private var lastTouchX = 0f
    private var lastTouchY = 0f
    private var isDragging = false
    private var activePointerId = MotionEvent.INVALID_POINTER_ID
    private var hasUserInteracted = false

    private val scaleDetector = ScaleGestureDetector(context, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
        override fun onScale(detector: ScaleGestureDetector): Boolean {
            hasUserInteracted = true
            val prevScale = scaleFactor
            val nextScale = (scaleFactor * detector.scaleFactor).coerceIn(0.25f, 2.5f)
            val fx = detector.focusX
            val fy = detector.focusY
            // Keep focal point stationary on screen while zooming
            offsetX = fx - (fx - offsetX) * (nextScale / prevScale)
            offsetY = fy - (fy - offsetY) * (nextScale / prevScale)
            scaleFactor = nextScale
            invalidate()
            return true
        }
    })

    private val gestureDetector = GestureDetector(context, object : GestureDetector.SimpleOnGestureListener() {
        override fun onDoubleTap(e: MotionEvent): Boolean {
            fitToViewport()
            invalidate()
            return true
        }
    })

    private val bgPaint = Paint().apply { color = 0xFF15181C.toInt() }
    private val nodeFillPaint = Paint().apply { color = 0xFF23272D.toInt() }
    private val headerBgPaint = Paint().apply { color = 0xFF2A2F37.toInt() }
    private val nodeBorderEntry = Paint().apply {
        color = 0xFF2997FF.toInt()
        style = Paint.Style.STROKE
        strokeWidth = 3f
    }
    private val nodeBorderNormal = Paint().apply {
        color = 0xFF454C56.toInt()
        style = Paint.Style.STROKE
        strokeWidth = 2f
    }
    private val headerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFE5C07B.toInt()
        textSize = 26f
        typeface = Typeface.MONOSPACE
    }
    private val codePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFDADEE5.toInt()
        textSize = 24f
        typeface = Typeface.MONOSPACE
    }
    private val mutedPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF8E95A2.toInt()
        textSize = 24f
        typeface = Typeface.MONOSPACE
    }
    private val commentPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFE06C75.toInt()
        textSize = 23f
        typeface = Typeface.MONOSPACE
    }
    private val edgePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 3f
    }
    private val arrowPath = Path()

    fun setCfg(cfg: ControlFlowAnalyzer.FunctionCfg, binary: LoadedBinary, renames: Map<Long, String>) {
        edges = cfg.edges
        if (cfg.blocks.isEmpty()) {
            nodes = emptyList()
            nodeById = emptyMap()
            invalidate()
            return
        }

        // O(1) lookup via binary.funcByAddr instead of allocating a 200k-entry map on the UI thread!
        fun resolveFuncName(addr: Long): String? {
            renames[addr]?.let { return it }
            val fn = binary.funcByAddr[addr] ?: return null
            return if (ProjectStore.demangleSymbols) CppDemangler.demangleShort(fn.rawName, 36) else fn.rawName
        }

        // Simple layered BFS layout
        val depthMap = HashMap<Int, Int>(cfg.blocks.size * 2)
        val adj = HashMap<Int, MutableList<Int>>(cfg.blocks.size)
        for (e in cfg.edges) {
            adj.getOrPut(e.fromBlockId) { ArrayList(2) }.add(e.toBlockId)
        }
        val queue = ArrayDeque<Int>()
        depthMap[0] = 0
        queue.add(0)
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            val d = depthMap[cur] ?: 0
            for (nxt in adj[cur].orEmpty()) {
                if (!depthMap.containsKey(nxt)) {
                    depthMap[nxt] = d + 1
                    queue.add(nxt)
                }
            }
        }
        for (b in cfg.blocks) {
            if (!depthMap.containsKey(b.id)) depthMap[b.id] = b.id
        }

        val byLayer = cfg.blocks.groupBy { depthMap[it.id] ?: 0 }.toSortedMap()
        val tempNodes = ArrayList<LayoutNode>(cfg.blocks.size)
        var yCursor = 40f

        for ((_, layerBlocks) in byLayer) {
            var xCursor = 40f
            var maxLayerH = 0f
            for (b in layerBlocks) {
                val lines = ArrayList<String>(minOf(b.instructions.size, 16))
                val displayList = if (b.instructions.size > 18) {
                    b.instructions.take(10) + listOf(null) + b.instructions.takeLast(4)
                } else {
                    b.instructions
                }
                for (ins in displayList) {
                    if (ins == null) {
                        lines.add("... ${b.instructions.size - 14} more ...")
                    } else {
                        val tgtName = ins.targetAddr?.let { resolveFuncName(it) ?: "loc_${it.toString(16).uppercase()}" }
                        val opsText = if (tgtName != null && (ins.isCall || ins.isBranch)) {
                            if (ins.operands.contains(",")) {
                                ins.operands.substringBeforeLast(",") + ", $tgtName"
                            } else {
                                tgtName
                            }
                        } else {
                            ins.operands
                        }
                        val cmt = if (ins.autoComment.isNotEmpty()) " ; ${ins.autoComment}" else ""
                        lines.add("${ins.mnemonic.padEnd(6)} $opsText$cmt")
                    }
                }
                val maxChars = maxOf(b.label.length, lines.maxOfOrNull { it.length } ?: 16).coerceIn(18, 56)
                val boxW = maxChars * 15f + 44f
                val boxH = 54f + lines.size * 30f + 20f
                val rect = RectF(xCursor, yCursor, xCursor + boxW, yCursor + boxH)
                tempNodes.add(LayoutNode(b, rect, lines))
                xCursor += boxW + 48f
                if (boxH > maxLayerH) maxLayerH = boxH
            }
            yCursor += maxLayerH + 72f
        }

        // Center single root node above children if needed
        if (tempNodes.size > 1) {
            val layer0 = tempNodes.filter { (depthMap[it.block.id] ?: 0) == 0 }
            val layer1 = tempNodes.filter { (depthMap[it.block.id] ?: 0) == 1 }
            if (layer0.size == 1 && layer1.isNotEmpty()) {
                val minX = layer1.minOf { it.rect.left }
                val maxX = layer1.maxOf { it.rect.right }
                val midX = (minX + maxX) / 2f
                val root = layer0[0]
                val w = root.rect.width()
                root.rect.left = maxOf(20f, midX - w / 2f)
                root.rect.right = root.rect.left + w
            }
        }

        nodes = tempNodes
        val map = HashMap<Int, LayoutNode>(tempNodes.size * 2)
        var maxX = 800f
        var maxY = 600f
        for (n in tempNodes) {
            map[n.block.id] = n
            if (n.rect.right > maxX) maxX = n.rect.right
            if (n.rect.bottom > maxY) maxY = n.rect.bottom
        }
        nodeById = map
        contentMaxX = maxX + 60f
        contentMaxY = maxY + 60f
        hasUserInteracted = false
        fitToViewport()
        invalidate()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (w > 0 && nodes.isNotEmpty() && !hasUserInteracted) {
            fitToViewport()
            invalidate()
        }
    }

    private fun fitToViewport() {
        offsetX = 24f
        offsetY = 24f
        scaleFactor = if (width > 0) {
            (width / contentMaxX).coerceIn(0.35f, 1.0f)
        } else {
            0.85f
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), bgPaint)
        if (nodes.isEmpty()) {
            canvas.drawText("Select a function to view its control-flow graph.", 40f, 90f, mutedPaint)
            return
        }

        // Compute visible world frustum for culling off-screen blocks & edges
        val invScale = 1f / scaleFactor
        val visLeft = -offsetX * invScale - 120f
        val visTop = -offsetY * invScale - 120f
        val visRight = (width - offsetX) * invScale + 120f
        val visBottom = (height - offsetY) * invScale + 120f
        val lowDetail = scaleFactor < 0.48f

        canvas.save()
        canvas.translate(offsetX, offsetY)
        canvas.scale(scaleFactor, scaleFactor)

        // Draw edges first (cull edges completely outside viewport)
        for (edge in edges) {
            val from = nodeById[edge.fromBlockId] ?: continue
            val to = nodeById[edge.toBlockId] ?: continue
            val minX = minOf(from.rect.left, to.rect.left)
            val maxX = maxOf(from.rect.right, to.rect.right)
            val minY = minOf(from.rect.top, to.rect.top)
            val maxY = maxOf(from.rect.bottom, to.rect.bottom)
            if (maxX < visLeft || minX > visRight || maxY < visTop || minY > visBottom) continue

            edgePaint.color = when (edge.kind) {
                "TRUE" -> 0xFF4CAF50.toInt()
                "FALSE" -> 0xFFE06C75.toInt()
                else -> 0xFF2997FF.toInt()
            }
            val startX = when (edge.kind) {
                "FALSE" -> from.rect.centerX() - 24f
                "TRUE" -> from.rect.centerX() + 24f
                else -> from.rect.centerX()
            }
            val startY = from.rect.bottom
            val endX = to.rect.centerX()
            val endY = to.rect.top
            val midY = if (endY > startY) (startY + endY) / 2f else startY + 28f

            arrowPath.reset()
            arrowPath.moveTo(startX, startY)
            arrowPath.lineTo(startX, midY)
            arrowPath.lineTo(endX, midY)
            arrowPath.lineTo(endX, endY - 6f)
            canvas.drawPath(arrowPath, edgePaint)

            if (!lowDetail) {
                canvas.drawLine(endX, endY, endX - 9f, endY - 14f, edgePaint)
                canvas.drawLine(endX, endY, endX + 9f, endY - 14f, edgePaint)
            }
        }

        // Draw blocks (frustum-culled + zoom LOD)
        for (node in nodes) {
            val r = node.rect
            if (r.right < visLeft || r.left > visRight || r.bottom < visTop || r.top > visBottom) continue

            canvas.drawRect(r, nodeFillPaint)
            canvas.drawRect(r, if (node.block.id == 0) nodeBorderEntry else nodeBorderNormal)

            // Header bar (uses pre-allocated Paint)
            canvas.drawRect(r.left, r.top, r.right, r.top + 42f, headerBgPaint)
            canvas.drawText(node.block.label, r.left + 14f, r.top + 29f, headerPaint)

            if (!lowDetail) {
                var ty = r.top + 72f
                for (line in node.lines) {
                    val p = if (line.contains(";")) commentPaint else codePaint
                    canvas.drawText(line, r.left + 14f, ty, p)
                    ty += 30f
                }
            }
        }

        canvas.restore()
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        gestureDetector.onTouchEvent(event)
        scaleDetector.onTouchEvent(event)
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                activePointerId = event.getPointerId(0)
                lastTouchX = event.x
                lastTouchY = event.y
                isDragging = true
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                // Pause single-finger pan cleanly while pinching
                val idx = event.findPointerIndex(activePointerId)
                if (idx >= 0) {
                    lastTouchX = event.getX(idx)
                    lastTouchY = event.getY(idx)
                }
            }
            MotionEvent.ACTION_MOVE -> {
                val idx = event.findPointerIndex(activePointerId)
                if (idx >= 0) {
                    val x = event.getX(idx)
                    val y = event.getY(idx)
                    if (!scaleDetector.isInProgress && isDragging) {
                        offsetX += (x - lastTouchX)
                        offsetY += (y - lastTouchY)
                        hasUserInteracted = true
                        invalidate()
                    }
                    lastTouchX = x
                    lastTouchY = y
                }
            }
            MotionEvent.ACTION_POINTER_UP -> {
                val pointerIdx = event.actionIndex
                val pointerId = event.getPointerId(pointerIdx)
                if (pointerId == activePointerId) {
                    val newIdx = if (pointerIdx == 0) 1 else 0
                    if (newIdx < event.pointerCount) {
                        activePointerId = event.getPointerId(newIdx)
                        lastTouchX = event.getX(newIdx)
                        lastTouchY = event.getY(newIdx)
                    } else {
                        activePointerId = MotionEvent.INVALID_POINTER_ID
                        isDragging = false
                    }
                } else {
                    val idx = event.findPointerIndex(activePointerId)
                    if (idx >= 0) {
                        lastTouchX = event.getX(idx)
                        lastTouchY = event.getY(idx)
                    }
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                activePointerId = MotionEvent.INVALID_POINTER_ID
                isDragging = false
            }
        }
        return true
    }
}
