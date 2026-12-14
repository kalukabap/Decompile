package com.droidlens.app

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextWatcher
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import android.content.res.ColorStateList
import android.os.Process
import android.provider.DocumentsContract
import android.widget.ProgressBar
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class WorkspaceActivity : AppCompatActivity() {

    private lateinit var binary: LoadedBinary
    private var binaryLease: BinaryBuffer.ReadLease? = null
    private lateinit var rowMapper: DisasmRowMapper
    private var currentAddr: Long = 0L
    private var currentFunc: ElfFunction? = null
    private val navHistory = ArrayDeque<Long>()
    private val visitedLog = ArrayList<Long>()
    private var hexHighlightOffset: Int = -1
    private val mainHandler = Handler(Looper.getMainLooper())

    private val tabNames = listOf(
        "IDA VIEW-A", "PSEUDOCODE", "GRAPH", "HEX",
        "FUNCTIONS", "STRINGS", "NAMES", "IMPORTS",
        "IL2CPP", "XREFS", "SEARCH", "SEGMENTS", "INFO", "NOTES"
    )
    private var activeTab = "IDA VIEW-A"
    private val tabButtons = HashMap<String, TextView>()

    private lateinit var minimapBar: MinimapBarView
    private lateinit var contentContainer: FrameLayout
    private lateinit var outputConsole: TextView
    private lateinit var statusFooter: TextView
    private var outputExpanded = false

    // Virtualized Disassembly UI state
    private var disasmRecycler: RecyclerView? = null
    private var disasmAdapter: DisasmAdapter? = null
    private var disasmSearchMatches: List<DisasmHit> = emptyList()
    private var disasmMatchCursor = -1
    private var disasmLastQuery: String = ""
    private var disasmSearchCounterTv: TextView? = null
    private val searchGeneration = AtomicInteger(0)
    private var pendingDisasmSearchRunnable: Runnable? = null

    private data class DisasmHit(val rowPos: Int, val addr: Long, val label: String)

    // Non-blocking Streaming Export state & docked bottom progress bar
    private enum class ExportKind { FULL_LST, ALL_C, FUNC_C, PATCHED_SO }
    private var pendingExportKind: ExportKind = ExportKind.FULL_LST
    private lateinit var exportProgressPanel: LinearLayout
    private lateinit var exportStatusTv: TextView
    private lateinit var exportProgressBar: ProgressBar
    private val isExporting = AtomicBoolean(false)
    private val exportCancelled = AtomicBoolean(false)

    private fun formatEta(seconds: Double): String {
        val s = seconds.toLong().coerceAtLeast(0L)
        return when {
            s < 60L -> "~${s}s"
            else -> "~${s / 60L}m ${s % 60L}s"
        }
    }

    private val exportDocLauncher = registerForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri: Uri? ->
        uri ?: return@registerForActivityResult
        if (!isExporting.compareAndSet(false, true)) {
            Toast.makeText(this, "An export is already in progress. Tap Cancel to stop it first.", Toast.LENGTH_SHORT).show()
            return@registerForActivityResult
        }
        val kind = pendingExportKind
        exportCancelled.set(false)
        val label = when (kind) {
            ExportKind.FULL_LST -> "${binary.fileName}.lst"
            ExportKind.ALL_C -> "${binary.fileName}.c"
            ExportKind.FUNC_C -> "${currentFunc?.let { ProjectStore.displayNameShort(it.addr, it.rawName, 24) } ?: "func"}.c"
            ExportKind.PATCHED_SO -> "${binary.fileName}.patched"
        }

        exportProgressBar.progress = 0
        exportStatusTv.text = "Exporting $label · 0.0%"
        exportProgressPanel.visibility = View.VISIBLE

        val startMs = System.currentTimeMillis()
        startBinaryTask { binary ->
            Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND)
            var lastUiUpdateMs = 0L

            fun reportUi(done: Long, total: Long, bytesWritten: Long): Boolean {
                if (exportCancelled.get()) return false
                val now = System.currentTimeMillis()
                if (now - lastUiUpdateMs >= 100L || done >= total) {
                    lastUiUpdateMs = now
                    val safeTotal = total.coerceAtLeast(1L)
                    val pct = ((done.toDouble() * 100.0) / safeTotal.toDouble()).coerceIn(0.0, 100.0)
                    val permille = (pct * 10.0).toInt().coerceIn(0, 1000)
                    val elapsedSec = ((now - startMs).coerceAtLeast(1L)) / 1000.0
                    val mb = bytesWritten / (1024.0 * 1024.0)
                    val speed = if (elapsedSec >= 0.1) mb / elapsedSec else 0.0
                    val eta = if (pct >= 1.5 && pct < 99.9 && elapsedSec >= 0.25) {
                        val remSec = elapsedSec * ((100.0 - pct) / pct)
                        " · ${formatEta(remSec)}"
                    } else ""
                    val statusLine = "Exporting $label · %.1f%%  (%.1f MB · %.1f MB/s%s)".format(pct, mb, speed, eta)
                    mainHandler.post {
                        if (!isDestroyed && this@WorkspaceActivity.binary === binary) {
                            exportProgressBar.progress = permille
                            exportStatusTv.text = statusLine
                        }
                    }
                }
                return !exportCancelled.get()
            }

            try {
                var wasCancelled = false
                var summary = "Could not open output stream."

                contentResolver.openOutputStream(uri)?.use { os ->
                    when (kind) {
                        ExportKind.PATCHED_SO -> {
                            val ok = binary.buffer.writePatchedTo(os) { written, total ->
                                reportUi(written, total, written)
                            }
                            wasCancelled = !ok
                            val elapsedSec = ((System.currentTimeMillis() - startMs).coerceAtLeast(1L)) / 1000.0
                            summary = if (wasCancelled) {
                                "Export cancelled."
                            } else {
                                "Saved patched binary (${ApkHelper.formatSize(binary.fileSize.toLong())}, ${binary.buffer.patchCount} patch(es)) in %.1fs.".format(elapsedSec)
                            }
                        }
                        ExportKind.FULL_LST -> {
                            val res = ExportManager.writeFullLstFast(
                                os = os,
                                bin = binary,
                                renames = ProjectStore.renames,
                                comments = ProjectStore.comments,
                                onProgress = ::reportUi
                            )
                            wasCancelled = res.cancelled
                            val elapsedSec = ((System.currentTimeMillis() - startMs).coerceAtLeast(1L)) / 1000.0
                            val mb = res.bytesWritten / (1024.0 * 1024.0)
                            val speed = mb / elapsedSec
                            summary = if (wasCancelled) {
                                "Export cancelled at ${res.lineCount} instructions (%.1f MB).".format(mb)
                            } else {
                                "Exported .lst: ${res.lineCount} insns (%.1f MB) in %.1fs (%.1f MB/s).".format(mb, elapsedSec, speed)
                            }
                        }
                        ExportKind.ALL_C -> {
                            val res = ExportManager.writeAllCFast(
                                os = os,
                                bin = binary,
                                renames = ProjectStore.renames,
                                onProgress = ::reportUi
                            )
                            wasCancelled = res.cancelled
                            val elapsedSec = ((System.currentTimeMillis() - startMs).coerceAtLeast(1L)) / 1000.0
                            val mb = res.bytesWritten / (1024.0 * 1024.0)
                            summary = if (wasCancelled) {
                                "Export cancelled at ${res.lineCount} functions."
                            } else {
                                "Exported .c for ${res.lineCount} functions (%.1f MB) in %.1fs.".format(mb, elapsedSec)
                            }
                        }
                        ExportKind.FUNC_C -> {
                            val fn = currentFunc ?: binary.functions.firstOrNull()
                            if (fn != null) {
                                val cBytes = ExportManager.exportCurrentFunctionC(binary, fn, ProjectStore.renames).toByteArray(Charsets.UTF_8)
                                os.write(cBytes)
                                os.flush()
                                reportUi(1L, 1L, cBytes.size.toLong())
                                summary = "Exported .c for ${ProjectStore.displayNameShort(fn.addr, fn.rawName)}."
                            } else {
                                summary = "No function selected."
                            }
                        }
                    }
                }

                if (wasCancelled) {
                    try {
                        DocumentsContract.deleteDocument(contentResolver, uri)
                    } catch (_: Throwable) {
                    }
                }

                postBinaryResult(binary) {
                    isExporting.set(false)
                    exportProgressPanel.visibility = View.GONE
                    appendLog(summary)
                    Toast.makeText(this, summary, Toast.LENGTH_LONG).show()
                }
            } catch (e: Throwable) {
                postBinaryResult(binary) {
                    isExporting.set(false)
                    exportProgressPanel.visibility = View.GONE
                    Toast.makeText(this, "Export error: ${e.message}", Toast.LENGTH_LONG).show()
                }
            } finally {
                // A stale-screen callback may be discarded after a project switch.
                isExporting.set(false)
            }
        }
    }

    private val compareOldBinaryLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@registerForActivityResult
        val dlg = AlertDialog.Builder(this)
            .setTitle("Comparing Versions")
            .setMessage("Streaming and parsing older binary...")
            .setCancelable(false)
            .show()
        startBinaryTask { binary ->
            var oldParsed: LoadedBinary? = null
            try {
                val cacheFile = contentResolver.openInputStream(uri)?.use { ins ->
                    ProjectStore.streamToCacheFile(this, "compare_old.so", ins)
                } ?: error("Could not read file")
                oldParsed = ElfParser.parseFile("old_library.so", cacheFile)
                val (oldRenames, oldComments) = ProjectStore.readAnnotationsForHash(this, oldParsed.sha256)
                val res = DiffAnalyzer.compareAndCopyNames(
                    current = binary,
                    older = oldParsed,
                    olderRenames = oldRenames,
                    olderComments = oldComments,
                    currentRenames = ProjectStore.renames,
                    currentComments = ProjectStore.comments
                )
                ProjectStore.saveAnnotationsForActive(this)
                postBinaryResult(binary) {
                    dlg.dismiss()
                    appendLog(res.summary)
                    disasmAdapter?.notifyDataSetChanged()
                    AlertDialog.Builder(this)
                        .setTitle("Version Compare Result")
                        .setMessage(res.summary)
                        .setPositiveButton("OK", null)
                        .show()
                }
            } catch (e: Throwable) {
                postBinaryResult(binary) {
                    dlg.dismiss()
                    Toast.makeText(this, "Compare failed: ${e.message}", Toast.LENGTH_LONG).show()
                }
            } finally {
                oldParsed?.buffer?.closeQuietly()
            }
        }
    }

    private val metadataPickerLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@registerForActivityResult
        val dlg = AlertDialog.Builder(this)
            .setTitle("Loading IL2CPP Metadata")
            .setMessage("Streaming global-metadata.dat...")
            .setCancelable(false)
            .show()
        startBinaryTask { binary ->
            try {
                val cacheFile = contentResolver.openInputStream(uri)?.use { ins ->
                    ProjectStore.streamToCacheFile(this, "il2cpp_meta.dat", ins)
                } ?: error("Read failed")
                ProjectStore.activeIl2Cpp = Il2CppParser.parseFile(cacheFile)
                postBinaryResult(binary) {
                    dlg.dismiss()
                    val data = ProjectStore.activeIl2Cpp
                    appendLog("Loaded IL2CPP v${data?.version}: ${data?.classes?.size} classes, ${data?.methods?.size} methods")
                    if (activeTab == "IL2CPP") renderActiveTab()
                }
            } catch (e: Throwable) {
                postBinaryResult(binary) {
                    dlg.dismiss()
                    Toast.makeText(this, "Metadata error: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProjectStore.loadUiPrefs(this)
        val loaded = ProjectStore.acquireActiveBinary()
        if (loaded == null) {
            finish()
            return
        }
        binary = loaded.first
        binaryLease = loaded.second
        rowMapper = DisasmRowMapper(binary)
        currentFunc = binary.functions.firstOrNull { !it.isPlt } ?: binary.functions.firstOrNull()
        currentAddr = currentFunc?.addr ?: binary.entryPoint
        recordVisited(currentAddr)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFF121417.toInt())
            fitsSystemWindows = true
        }

        root.addView(buildTopToolbar())

        minimapBar = MinimapBarView(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 40)
            setBinaryData(binary)
            setCursorAddr(currentAddr)
            onSeekAddr = { target -> jumpToAddress(target and -4L, recordHistory = false, switchToDisasm = false) }
        }
        root.addView(minimapBar)

        root.addView(buildTabStrip())

        contentContainer = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        root.addView(contentContainer)

        // Docked non-blocking bottom export progress bar (shows live %, MB written, MB/s, ETA, Cancel)
        exportProgressPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFF1A2029.toInt())
            setPadding(20, 10, 20, 10)
            visibility = View.GONE
        }
        val exportTopRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        exportStatusTv = TextView(this).apply {
            text = "Exporting... 0.0%"
            setTextColor(0xFFE6E8EC.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            isSingleLine = true
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val cancelExportBtn = TextView(this).apply {
            text = "Cancel"
            setTextColor(0xFFE06C75.toInt())
            setBackgroundColor(0xFF2D1E22.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setPadding(18, 6, 18, 6)
            setOnClickListener {
                exportCancelled.set(true)
                exportStatusTv.text = "Cancelling export..."
            }
        }
        exportTopRow.addView(exportStatusTv)
        exportTopRow.addView(cancelExportBtn)
        exportProgressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 1000
            progress = 0
            progressTintList = ColorStateList.valueOf(0xFF2997FF.toInt())
            progressBackgroundTintList = ColorStateList.valueOf(0xFF2E333B.toInt())
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 14).apply {
                topMargin = 6
            }
        }
        exportProgressPanel.addView(exportTopRow)
        exportProgressPanel.addView(exportProgressBar)
        root.addView(exportProgressPanel)

        val outHeader = TextView(this).apply {
            text = "Output (tap to show/hide)"
            setTextColor(0xFF9EA5B1.toInt())
            setBackgroundColor(0xFF23272D.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 12f
            setPadding(20, 8, 20, 8)
            setOnClickListener {
                outputExpanded = !outputExpanded
                outputConsole.visibility = if (outputExpanded) View.VISIBLE else View.GONE
            }
        }
        root.addView(outHeader)

        outputConsole = TextView(this).apply {
            text = ProjectStore.scriptOutputLog
            setTextColor(0xFF98A0AC.toInt())
            setBackgroundColor(0xFF16191D.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setPadding(20, 8, 20, 8)
            maxLines = 4
            visibility = if (outputExpanded) View.VISIBLE else View.GONE
        }
        root.addView(outputConsole)

        statusFooter = TextView(this).apply {
            setTextColor(0xFF9EA5B1.toInt())
            setBackgroundColor(0xFF20242A.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 12f
            isSingleLine = true
            setPadding(20, 9, 20, 12)
        }
        root.addView(statusFooter)

        setContentView(root)
        updateFooterAndCursor()
        selectTab("IDA VIEW-A")
    }

    override fun onResume() {
        super.onResume()
        if (!::binary.isInitialized) return
        val snapshot = ProjectStore.acquireActiveBinary()
        val latest = snapshot?.first
        if (latest != null && latest !== binary) {
            searchGeneration.incrementAndGet()
            exportCancelled.set(true)
            exportProgressPanel.visibility = View.GONE
            val previousLease = binaryLease
            binary = latest
            binaryLease = snapshot?.second
            previousLease?.close()
            rowMapper = DisasmRowMapper(binary)
            currentFunc = binary.functions.firstOrNull { !it.isPlt } ?: binary.functions.firstOrNull()
            currentAddr = currentFunc?.addr ?: binary.entryPoint
            minimapBar.setBinaryData(binary)
            outputConsole.text = ProjectStore.scriptOutputLog
            updateFooterAndCursor()
            renderActiveTab()
        } else if (::binary.isInitialized) {
            snapshot?.second?.close()
            outputConsole.text = ProjectStore.scriptOutputLog
            updateFooterAndCursor()
            disasmAdapter?.notifyDataSetChanged()
        }
    }

    override fun onDestroy() {
        exportCancelled.set(true)
        searchGeneration.incrementAndGet()
        mainHandler.removeCallbacksAndMessages(null)
        binaryLease?.close()
        binaryLease = null
        super.onDestroy()
    }

    /** Pin the exact binary before scheduling; release even on cancellation or failure. */
    private fun startBinaryTask(work: (LoadedBinary) -> Unit) {
        if (isDestroyed || !::binary.isInitialized) return
        val snapshot = binary
        val lease = snapshot.buffer.retain()
        try {
            Thread {
                try { work(snapshot) } finally { lease.close() }
            }.start()
        } catch (failure: Throwable) {
            lease.close()
            throw failure
        }
    }

    private fun postBinaryResult(expected: LoadedBinary, work: () -> Unit) {
        runOnUiThread {
            if (!isDestroyed && ::binary.isInitialized && binary === expected) work()
        }
    }

    private fun codeTextSize(): Float = ProjectStore.codeFontSizeSp
    private fun rowPadV(): Int = if (ProjectStore.compactMode) 3 else 6
    private fun listPadV(): Int = if (ProjectStore.compactMode) 8 else 14

    private fun recordVisited(addr: Long) {
        if (visitedLog.lastOrNull() != addr) {
            visitedLog.add(addr)
            if (visitedLog.size > 120) visitedLog.removeAt(0)
        }
    }

    private fun buildTopToolbar(): HorizontalScrollView {
        val scroll = HorizontalScrollView(this).apply {
            setBackgroundColor(0xFF1C2026.toInt())
            isHorizontalScrollBarEnabled = false
        }
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(6, 10, 6, 10)
        }

        fun addBtn(label: String, color: Int = 0xFFE6E8EC.toInt(), onLongClick: (() -> Unit)? = null, onClick: (View) -> Unit) {
            val tv = TextView(this).apply {
                text = label
                setTextColor(color)
                textSize = 14f
                typeface = Typeface.MONOSPACE
                setPadding(16, 10, 16, 10)
                setOnClickListener(onClick)
                if (onLongClick != null) {
                    setOnLongClickListener { onLongClick(); true }
                }
            }
            row.addView(tv)
        }

        addBtn("‹ Back", onLongClick = { showHistoryDialog() }) {
            if (navHistory.isNotEmpty()) {
                val prev = navHistory.removeLast()
                jumpToAddress(prev, recordHistory = false, switchToDisasm = true)
            } else {
                finish()
            }
        }
        addBtn("File") {
            val intent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            }
            startActivity(intent)
        }
        addBtn("Apps") {
            startActivity(Intent(this, InstalledAppsActivity::class.java))
        }
        addBtn("Jump") { showJumpDialog() }
        addBtn("Edit") { showContextMenuForAddr(currentAddr) }
        addBtn("Xrefs") { selectTab("XREFS") }
        addBtn("★", 0xFFE5C07B.toInt()) { showBookmarksDialog() }
        addBtn("Hist") { showHistoryDialog() }
        addBtn("Python", 0xFF56B6C2.toInt()) { startActivity(Intent(this, ScriptActivity::class.java)) }
        addBtn("Search") { selectTab("SEARCH") }
        addBtn("Audit", 0xFF98C379.toInt()) { showAuditDialog() }
        addBtn("Export") { anchor -> showExportMenu(anchor) }
        addBtn("Aa") { showDisplaySettingsDialog() }
        addBtn("?") { showHelpDialog() }

        scroll.addView(row)
        return scroll
    }

    private fun makeActiveTabBg(): LayerDrawable {
        val bg = GradientDrawable().apply { setColor(0xFF1A1D22.toInt()) }
        val underline = GradientDrawable().apply { setColor(0xFF2997FF.toInt()) }
        return LayerDrawable(arrayOf(bg, underline)).apply {
            setLayerInset(1, 0, 80, 0, 0)
            setLayerGravity(1, Gravity.BOTTOM)
            setLayerHeight(1, 6)
        }
    }

    private fun buildTabStrip(): HorizontalScrollView {
        val scroll = HorizontalScrollView(this).apply {
            setBackgroundColor(0xFF252930.toInt())
            isHorizontalScrollBarEnabled = false
        }
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }

        for (tab in tabNames) {
            val btn = TextView(this).apply {
                text = tab
                textSize = 13f
                typeface = Typeface.MONOSPACE
                setPadding(24, 18, 24, 18)
                setOnClickListener { selectTab(tab) }
            }
            tabButtons[tab] = btn
            row.addView(btn)
        }

        scroll.addView(row)
        return scroll
    }

    private fun selectTab(tab: String) {
        activeTab = tab
        for ((name, btn) in tabButtons) {
            if (name == tab) {
                btn.setTextColor(0xFF2997FF.toInt())
                btn.background = makeActiveTabBg()
            } else {
                btn.setTextColor(0xFF9EA5B1.toInt())
                btn.setBackgroundColor(Color.TRANSPARENT)
            }
        }
        renderActiveTab()
    }

    private fun renderActiveTab() {
        searchGeneration.incrementAndGet()
        contentContainer.removeAllViews()
        when (activeTab) {
            "IDA VIEW-A" -> renderDisasmTab()
            "PSEUDOCODE" -> renderPseudocodeTab()
            "GRAPH" -> renderGraphTab()
            "HEX" -> renderHexViewTab()
            "FUNCTIONS" -> renderFunctionsTab()
            "STRINGS" -> renderStringsTab()
            "NAMES" -> renderNamesTab()
            "IMPORTS" -> renderImportsTab()
            "IL2CPP" -> renderIl2CppTab()
            "XREFS" -> renderXrefsTab()
            "SEARCH" -> renderSearchTab()
            "SEGMENTS" -> renderSegmentsTab()
            "INFO" -> renderInfoTab()
            "NOTES" -> renderNotesTab()
        }
    }

    // ==================== IDA VIEW-A (DISASSEMBLY + FIXED INLINE SEARCH) ====================

    private fun renderDisasmTab() {
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        val searchRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(0xFF1A1D22.toInt())
            setPadding(16, 8, 10, 8)
            gravity = Gravity.CENTER_VERTICAL
        }
        val searchInput = EditText(this).apply {
            hint = "find: sub_, func, 0xaddr, mnemonic..."
            setText(disasmLastQuery)
            setTextColor(0xFFE6E8EC.toInt())
            setHintTextColor(0xFF6B7380.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 13f
            background = null
            isSingleLine = true
            imeOptions = EditorInfo.IME_ACTION_SEARCH
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val counterTv = TextView(this).apply {
            text = if (disasmSearchMatches.isNotEmpty() && disasmMatchCursor >= 0) {
                "${disasmMatchCursor + 1}/${disasmSearchMatches.size}"
            } else ""
            setTextColor(0xFF8E95A2.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setPadding(8, 0, 8, 0)
        }
        disasmSearchCounterTv = counterTv

        val prevBtn = makeMiniBtn("▲") { stepDisasmMatch(-1) }
        val nextBtn = makeMiniBtn("▼") { stepDisasmMatch(1) }
        val allBtn = makeMiniBtn("ALL", 0xFF2997FF.toInt()) { showAllDisasmMatches(searchInput.text.toString()) }
        val refBtn = makeMiniBtn("REF", 0xFFE5C07B.toInt()) { explainInstructionAt(currentAddr) }

        fun runDisasmSearch(rawQuery: String, jumpImmediately: Boolean) {
            val trimmed = rawQuery.trim()
            disasmLastQuery = rawQuery
            val gen = searchGeneration.incrementAndGet()
            if (trimmed.isEmpty()) {
                disasmSearchMatches = emptyList()
                disasmMatchCursor = -1
                counterTv.text = ""
                return
            }

            // Direct hex address jump on Enter (e.g. "0x3AD878" or "3AD878")
            val hexClean = trimmed.removePrefix("0x").removePrefix("0X")
            if (jumpImmediately && hexClean.length in 3..16 && hexClean.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                val targetAddr = hexClean.toLongOrNull(16)
                if (targetAddr != null && binary.findRegionForAddr(targetAddr) != null) {
                    jumpToAddress(targetAddr and -4L, recordHistory = true, switchToDisasm = false)
                    counterTv.text = "addr"
                    return
                }
            }

            val q = trimmed.lowercase()
            if (q.length < 2) {
                disasmSearchMatches = emptyList()
                disasmMatchCursor = -1
                counterTv.text = ""
                return
            }

            counterTv.text = "..."
            startBinaryTask { binary ->
                val matches = ArrayList<DisasmHit>(200)
                val seenAddrs = HashSet<Long>(256)

                // 1) Fast pass: search ALL functions (demangled + raw + hex addr)
                for (f in binary.functions) {
                    if (searchGeneration.get() != gen) return@startBinaryTask
                    val disp = ProjectStore.displayName(f.addr, f.rawName)
                    val hexAddr = f.addr.toString(16)
                    if (disp.lowercase().contains(q) || f.rawName.lowercase().contains(q) || hexAddr.contains(q)) {
                        val rowPos = rowMapper.rowPositionForAddr(f.addr)
                        if (rowPos != null && seenAddrs.add(f.addr)) {
                            matches.add(DisasmHit(rowPos, f.addr, "${f.addr.toString(16).uppercase().padStart(8, '0')}  fn ${CppDemangler.demangleShort(disp, 44)}"))
                            if (matches.size >= 250) break
                        }
                    }
                }

                // 2) Fast pass: search inside the currently selected function's instructions FIRST
                val curFn = currentFunc
                if (curFn != null && matches.size < 250 && searchGeneration.get() == gen) {
                    val insns = binary.decodeFunctionInsns(curFn, maxInsns = 4096)
                    for (insn in insns) {
                        if (searchGeneration.get() != gen) return@startBinaryTask
                        val lineText = "${insn.mnemonic} ${insn.operands} ${insn.autoComment}"
                        if (lineText.lowercase().contains(q)) {
                            val rowPos = rowMapper.rowPositionForAddr(insn.addr)
                            if (rowPos != null && seenAddrs.add(insn.addr)) {
                                matches.add(DisasmHit(rowPos, insn.addr, "${insn.addr.toString(16).uppercase().padStart(8, '0')}  ${insn.mnemonic} ${insn.operands}"))
                                if (matches.size >= 250) break
                            }
                        }
                    }
                }

                // 3) Fast pass: search strings (with precomputed xref jump if available)
                if (matches.size < 250 && binary.xrefsPrecomputed) {
                    for (s in binary.strings) {
                        if (searchGeneration.get() != gen) return@startBinaryTask
                        if (s.value.lowercase().contains(q)) {
                            val ref = binary.xrefsTo[s.addr]?.firstOrNull()
                            if (ref != null) {
                                val rowPos = rowMapper.rowPositionForAddr(ref.fromAddr)
                                if (rowPos != null && seenAddrs.add(ref.fromAddr)) {
                                    matches.add(DisasmHit(rowPos, ref.fromAddr, "${ref.fromAddr.toString(16).uppercase().padStart(8, '0')}  str \"${s.value.take(36)}\""))
                                    if (matches.size >= 250) break
                                }
                            }
                        }
                    }
                }

                // 4) Bounded instruction scan around current cursor + start of .text (capped at 120K insns so 100 MB files stay <0.4s!)
                if (matches.size < 100 && searchGeneration.get() == gen) {
                    val maxScanInsns = 120_000
                    var scanned = 0
                    val adrpPages = HashMap<Int, Long>(8)
                    outer@ for (region in binary.codeRegions) {
                        adrpPages.clear()
                        // Start near currentAddr if inside this region
                        val startLocal = if (currentAddr >= region.vaddr && currentAddr < region.endAddr) {
                            maxOf(0, ((currentAddr - region.vaddr) ushr 2).toInt() - 4096)
                        } else 0
                        var off = region.fileOffset + startLocal * 4
                        var addr = region.vaddr + startLocal.toLong() * 4L
                        for (i in startLocal until region.insnCount) {
                            if ((i and 0x3FF) == 0 && searchGeneration.get() != gen) return@startBinaryTask
                            if (scanned++ >= maxScanInsns) break@outer
                            val insn = ArmDisassembler.decodeSingle(
                                binary.buffer, off, addr, binary.arch, binary.isLittleEndian, adrpPages, binary.stringsByAddr
                            )
                            val lineText = "${insn.mnemonic} ${insn.operands} ${insn.autoComment}"
                            if (lineText.lowercase().contains(q)) {
                                val rowPos = rowMapper.rowPositionForAddr(addr)
                                if (rowPos != null && seenAddrs.add(addr)) {
                                    matches.add(DisasmHit(rowPos, addr, "${addr.toString(16).uppercase().padStart(8, '0')}  ${insn.mnemonic} ${insn.operands}"))
                                    if (matches.size >= 250) break@outer
                                }
                            }
                            off += 4
                            addr += 4
                        }
                    }
                }

                if (searchGeneration.get() == gen) {
                    postBinaryResult(binary) {
                        disasmSearchMatches = matches
                        disasmMatchCursor = if (matches.isNotEmpty()) 0 else -1
                        counterTv.text = if (matches.isEmpty()) "0/0" else "1/${matches.size}"
                        if (matches.isNotEmpty() && jumpImmediately) {
                            selectDisasmHit(0)
                        }
                    }
                }
            }
        }

        searchInput.setOnEditorActionListener { _, actionId, event ->
            if (actionId == EditorInfo.IME_ACTION_SEARCH ||
                (event != null && event.keyCode == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_DOWN)
            ) {
                pendingDisasmSearchRunnable?.let { mainHandler.removeCallbacks(it) }
                runDisasmSearch(searchInput.text.toString(), jumpImmediately = true)
                true
            } else false
        }

        searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                pendingDisasmSearchRunnable?.let { mainHandler.removeCallbacks(it) }
                val txt = s?.toString().orEmpty()
                val r = Runnable { runDisasmSearch(txt, jumpImmediately = false) }
                pendingDisasmSearchRunnable = r
                mainHandler.postDelayed(r, 240L)
            }
        })

        searchRow.addView(searchInput)
        searchRow.addView(counterTv)
        searchRow.addView(prevBtn)
        searchRow.addView(nextBtn)
        searchRow.addView(allBtn)
        searchRow.addView(refBtn)
        layout.addView(searchRow)

        val rv = RecyclerView(this).apply {
            layoutManager = LinearLayoutManager(this@WorkspaceActivity)
            setHasFixedSize(false)
            itemAnimator = null
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        val adapter = DisasmAdapter()
        rv.adapter = adapter
        disasmRecycler = rv
        disasmAdapter = adapter
        layout.addView(rv)

        contentContainer.addView(layout)
        scrollDisasmTo(currentAddr)
    }

    private fun selectDisasmHit(index: Int) {
        if (index !in disasmSearchMatches.indices) return
        disasmMatchCursor = index
        disasmSearchCounterTv?.text = "${index + 1}/${disasmSearchMatches.size}"
        val hit = disasmSearchMatches[index]
        jumpToAddress(hit.addr, recordHistory = true, switchToDisasm = false)
        (disasmRecycler?.layoutManager as? LinearLayoutManager)?.scrollToPositionWithOffset(maxOf(0, hit.rowPos - 1), 0)
    }

    private fun stepDisasmMatch(delta: Int) {
        if (disasmSearchMatches.isEmpty()) {
            Toast.makeText(this, "No matches — type 2+ characters to search", Toast.LENGTH_SHORT).show()
            return
        }
        val next = (disasmMatchCursor + delta + disasmSearchMatches.size) % disasmSearchMatches.size
        selectDisasmHit(next)
    }

    private fun showAllDisasmMatches(query: String) {
        if (disasmSearchMatches.isEmpty()) {
            Toast.makeText(this, "No matches for '${query.trim()}'", Toast.LENGTH_SHORT).show()
            return
        }
        val items = disasmSearchMatches.map { it.label }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("${disasmSearchMatches.size} matches for '${query.trim()}'")
            .setItems(items) { _, i -> selectDisasmHit(i) }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun scrollDisasmTo(addr: Long) {
        val pos = rowMapper.rowPositionForAddr(addr) ?: return
        (disasmRecycler?.layoutManager as? LinearLayoutManager)?.scrollToPositionWithOffset(maxOf(0, pos - 2), 0)
    }

    private inner class DisasmAdapter : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
        override fun getItemViewType(position: Int): Int =
            if (rowMapper.getRow(position) is DisasmRowMapper.MappedRow.Banner) 0 else 1

        override fun getItemCount(): Int = rowMapper.totalRowCount

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
            val tv = TextView(parent.context).apply {
                typeface = Typeface.MONOSPACE
                textSize = codeTextSize()
                setPadding(16, rowPadV(), 16, rowPadV())
                layoutParams = ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
            }
            return object : RecyclerView.ViewHolder(tv) {}
        }

        override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
            val tv = holder.itemView as TextView
            tv.textSize = codeTextSize()
            tv.setPadding(16, rowPadV(), 16, rowPadV())
            when (val mapped = rowMapper.getRow(position)) {
                is DisasmRowMapper.MappedRow.Banner -> {
                    val fn = mapped.func
                    val dispName = ProjectStore.displayName(fn.addr, fn.rawName)
                    val bmTag = if (ProjectStore.bookmarks.containsKey(fn.addr)) " ★" else ""
                    val hint = buildString {
                        if (fn.hasStrRef) append(" // str")
                        if (fn.isPlt) append(" // import")
                    }
                    tv.setBackgroundColor(0xFF171A1F.toInt())
                    val text = "; =============== S U B R O U T I N E ===============\n" +
                        "; __int64 $dispName$bmTag$hint"
                    val span = SpannableStringBuilder(text)
                    span.setSpan(ForegroundColorSpan(0xFF7D8590.toInt()), 0, text.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    val nameStart = text.indexOf(dispName)
                    if (nameStart >= 0) {
                        span.setSpan(
                            ForegroundColorSpan(0xFFE5C07B.toInt()),
                            nameStart,
                            nameStart + dispName.length,
                            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                        )
                    }
                    tv.text = span
                    tv.setOnClickListener {
                        jumpToAddress(fn.addr, recordHistory = false, switchToDisasm = false)
                    }
                    tv.setOnLongClickListener {
                        currentAddr = fn.addr
                        currentFunc = fn
                        updateFooterAndCursor()
                        showContextMenuForAddr(fn.addr)
                        true
                    }
                }
                is DisasmRowMapper.MappedRow.Code -> {
                    val insn = binary.decodeInsnAtIndex(mapped.globalInsnIdx) ?: return
                    val isSelected = insn.addr == currentAddr
                    val isBookmarked = ProjectStore.bookmarks.containsKey(insn.addr)
                    val isPatched = binary.buffer.isInsnPatched(insn.offset.toInt())
                    tv.setBackgroundColor(
                        when {
                            isSelected -> 0xFF24364A.toInt()
                            isPatched -> 0xFF2E2018.toInt()
                            isBookmarked -> 0xFF2A2418.toInt()
                            else -> Color.TRANSPARENT
                        }
                    )

                    val targetLabel = insn.targetAddr?.let { t ->
                        ProjectStore.renames[t] ?: binary.funcByAddr[t]?.let {
                            if (ProjectStore.demangleSymbols) CppDemangler.demangleShort(it.rawName, 44) else it.rawName
                        } ?: if (insn.isBranch && !insn.isCall) "loc_${t.toString(16).uppercase()}" else null
                    }
                    val userCmt = ProjectStore.comments[insn.addr]
                    val bmNote = ProjectStore.bookmarks[insn.addr]?.let { "★ $it" }
                    val patchNote = if (isPatched) "[PATCHED]" else null
                    val combinedCmt = listOfNotNull(
                        patchNote,
                        insn.autoComment.takeIf { it.isNotEmpty() },
                        userCmt?.takeIf { it.isNotEmpty() },
                        bmNote
                    ).joinToString(" | ")

                    val addrStr = insn.addr.toString(16).uppercase().padStart(8, '0')
                    val opsStr = if (targetLabel != null && (insn.isCall || insn.isBranch)) {
                        if (insn.operands.contains(",")) {
                            insn.operands.substringBeforeLast(",") + ", $targetLabel"
                        } else {
                            targetLabel
                        }
                    } else {
                        insn.operands
                    }
                    val cmtStr = if (combinedCmt.isNotEmpty()) " ; $combinedCmt" else ""
                    val full = "$addrStr  ${insn.mnemonic.padEnd(7)} $opsStr$cmtStr"

                    val span = SpannableStringBuilder(full)
                    val addrColor = when {
                        isPatched -> 0xFFE06C75.toInt()
                        isBookmarked -> 0xFFE5C07B.toInt()
                        else -> 0xFF7D8590.toInt()
                    }
                    span.setSpan(ForegroundColorSpan(addrColor), 0, 8, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)

                    val mnemStart = 10
                    val mnemEnd = minOf(full.length, mnemStart + insn.mnemonic.length)
                    val mnemColor = when {
                        insn.isReturn -> 0xFFC678DD.toInt()
                        insn.isCall || insn.isBranch -> 0xFF2997FF.toInt()
                        else -> 0xFF4DA6FF.toInt()
                    }
                    span.setSpan(ForegroundColorSpan(mnemColor), mnemStart, mnemEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)

                    val opsStart = minOf(full.length, 18)
                    val opsEnd = minOf(full.length, opsStart + opsStr.length)
                    if (opsEnd > opsStart) {
                        span.setSpan(ForegroundColorSpan(0xFFDADEE5.toInt()), opsStart, opsEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                        // Highlight branch/call target in amber/gold (matching Screenshot 1)
                        if (targetLabel != null) {
                            val tIdx = opsStr.lastIndexOf(targetLabel)
                            if (tIdx >= 0) {
                                span.setSpan(
                                    ForegroundColorSpan(0xFFE5C07B.toInt()),
                                    opsStart + tIdx,
                                    opsStart + tIdx + targetLabel.length,
                                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                                )
                            }
                        }
                        // Highlight immediates (#0x..., #-0x..., #123) in green (matching Screenshot 1)
                        var p = 0
                        while (p < opsStr.length) {
                            if (opsStr[p] == '#') {
                                var q = p + 1
                                while (q < opsStr.length && opsStr[q] != ',' && opsStr[q] != ']' && opsStr[q] != ' ') q++
                                span.setSpan(
                                    ForegroundColorSpan(0xFF98C379.toInt()),
                                    opsStart + p,
                                    opsStart + q,
                                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                                )
                                p = q
                            } else {
                                p++
                            }
                        }
                    }

                    if (cmtStr.isNotEmpty()) {
                        val cStart = full.length - cmtStr.length
                        val cColor = if (isPatched) 0xFFE5C07B.toInt() else 0xFFE06C75.toInt()
                        span.setSpan(ForegroundColorSpan(cColor), cStart, full.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    }
                    tv.text = span

                    tv.setOnClickListener {
                        if (insn.targetAddr != null) {
                            jumpToAddress(insn.targetAddr, recordHistory = true, switchToDisasm = true)
                        } else {
                            jumpToAddress(insn.addr, recordHistory = false, switchToDisasm = false)
                        }
                    }
                    tv.setOnLongClickListener {
                        currentAddr = insn.addr
                        currentFunc = binary.findContainingFunc(insn.addr) ?: currentFunc
                        updateFooterAndCursor()
                        notifyDataSetChanged()
                        showContextMenuForAddr(insn.addr)
                        true
                    }
                }
                null -> tv.text = ""
            }
        }
    }

    // ==================== PSEUDOCODE (WITH CONTEXT MENU + PATCH BAR) ====================

    private fun renderPseudocodeTab() {
        val fn = currentFunc ?: binary.functions.firstOrNull()
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        // Action bar at top of Pseudocode (mirrors Screenshot 2 quick access)
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(0xFF1A1D22.toInt())
            setPadding(16, 10, 12, 10)
            gravity = Gravity.CENTER_VERTICAL
        }
        val fnLabel = TextView(this).apply {
            text = fn?.let { ProjectStore.displayNameShort(it.addr, it.rawName, 30) } ?: "No function"
            setTextColor(0xFFE5C07B.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 12.5f
            isSingleLine = true
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        bar.addView(fnLabel)
        if (fn != null) {
            bar.addView(makeMiniBtn("Menu ▾", 0xFF2997FF.toInt()) { showContextMenuForAddr(fn.addr) })
            bar.addView(makeMiniBtn("Patch", 0xFFE5C07B.toInt()) { showPatchDialog(fn.addr) })
            bar.addView(makeMiniBtn("Copy", 0xFF98C379.toInt()) {
                val disp = ProjectStore.renames[fn.addr] ?: fn.rawName
                val cText = PseudocodeGenerator.generate(binary, fn, disp)
                copyToClipboard("Pseudocode", cText)
            })
        }
        layout.addView(bar)

        val code = if (fn != null) {
            val disp = ProjectStore.renames[fn.addr] ?: fn.rawName
            PseudocodeGenerator.generate(binary, fn, disp)
        } else {
            "// No function selected"
        }

        val scroll = ScrollView(this).apply {
            setBackgroundColor(0xFF121417.toInt())
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        val tv = TextView(this).apply {
            text = highlightPseudocode(code)
            typeface = Typeface.MONOSPACE
            textSize = codeTextSize() + 0.5f
            setPadding(24, 20, 24, 24)
            setOnLongClickListener {
                if (fn != null) showContextMenuForAddr(fn.addr)
                true
            }
        }
        scroll.addView(tv)
        layout.addView(scroll)
        contentContainer.addView(layout)
    }

    private fun highlightPseudocode(code: String): CharSequence {
        val span = SpannableStringBuilder(code)
        span.setSpan(ForegroundColorSpan(0xFFDADEE5.toInt()), 0, code.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        for (kw in listOf("__int64", "uint64_t", "uint32_t", "uint16_t", "uint8_t", "int64_t", "int32_t", "if", "else", "return", "goto")) {
            var idx = code.indexOf(kw)
            while (idx >= 0) {
                val beforeOk = idx == 0 || !code[idx - 1].isLetterOrDigit() && code[idx - 1] != '_'
                val afterOk = idx + kw.length >= code.length || !code[idx + kw.length].isLetterOrDigit() && code[idx + kw.length] != '_'
                if (beforeOk && afterOk) {
                    span.setSpan(ForegroundColorSpan(0xFFC678DD.toInt()), idx, idx + kw.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
                idx = code.indexOf(kw, idx + kw.length)
            }
        }
        var lineStart = 0
        for (line in code.split("\n")) {
            val trimmed = line.trimStart()
            if (trimmed.startsWith("//")) {
                span.setSpan(ForegroundColorSpan(0xFF98C379.toInt()), lineStart, lineStart + line.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            } else if (trimmed.startsWith("__int64 ") && line.contains("(")) {
                val fnStart = line.indexOf("__int64 ") + 8
                val fnEnd = line.indexOf('(', fnStart)
                if (fnEnd > fnStart) {
                    span.setSpan(ForegroundColorSpan(0xFFE5C07B.toInt()), lineStart + fnStart, lineStart + fnEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
            }
            val q1 = line.indexOf('"')
            if (q1 >= 0) {
                val q2 = line.indexOf('"', q1 + 1)
                if (q2 > q1) {
                    span.setSpan(ForegroundColorSpan(0xFFE06C75.toInt()), lineStart + q1, lineStart + q2 + 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
            }
            lineStart += line.length + 1
        }
        return span
    }

    // ==================== GRAPH (CFG + ASYNC CALLS) ====================

    private fun renderGraphTab() {
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val subBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(0xFF1A1D22.toInt())
        }
        val flowBtn = TextView(this).apply {
            text = "flow"
            textSize = 14f
            typeface = Typeface.MONOSPACE
            setPadding(36, 16, 36, 16)
        }
        val callsBtn = TextView(this).apply {
            text = "calls"
            textSize = 14f
            typeface = Typeface.MONOSPACE
            setPadding(36, 16, 36, 16)
        }
        subBar.addView(flowBtn)
        subBar.addView(callsBtn)
        layout.addView(subBar)

        val body = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        layout.addView(body)

        fun showFlow() {
            flowBtn.setTextColor(0xFF2997FF.toInt())
            flowBtn.setBackgroundColor(0xFF23272D.toInt())
            callsBtn.setTextColor(0xFF8E95A2.toInt())
            callsBtn.setBackgroundColor(Color.TRANSPARENT)
            body.removeAllViews()
            val gv = GraphView(this)
            val fn = currentFunc ?: binary.functions.firstOrNull()
            if (fn != null) {
                gv.setCfg(ControlFlowAnalyzer.buildCfg(binary, fn), binary, ProjectStore.renames)
            }
            body.addView(gv)
        }

        fun showCalls() {
            callsBtn.setTextColor(0xFF2997FF.toInt())
            callsBtn.setBackgroundColor(0xFF23272D.toInt())
            flowBtn.setTextColor(0xFF8E95A2.toInt())
            flowBtn.setBackgroundColor(Color.TRANSPARENT)
            body.removeAllViews()
            val fn = currentFunc ?: binary.functions.firstOrNull()
            if (fn == null) {
                body.addView(makeSimpleListRecycler(listOf("No function selected.")) {})
                return
            }
            body.addView(makeSimpleListRecycler(listOf("Scanning callers & callees...")) {})
            val gen = searchGeneration.incrementAndGet()
            startBinaryTask { binary ->
                val fnTitle = ProjectStore.displayNameShort(fn.addr, fn.rawName, 48)
                val cg = ControlFlowAnalyzer.buildCallGraph(binary, fn)
                val lines = ArrayList<String>()
                lines.add("=== Callers of $fnTitle (${cg.callers.size}) ===")
                if (cg.callers.isEmpty()) lines.add("  (none detected)") else cg.callers.forEach { lines.add("  <- $it") }
                lines.add("")
                lines.add("=== Callees from $fnTitle (${cg.callees.size}) ===")
                if (cg.callees.isEmpty()) lines.add("  (none detected)") else cg.callees.forEach { lines.add("  -> $it") }
                if (searchGeneration.get() == gen) {
                    postBinaryResult(binary) {
                        body.removeAllViews()
                        body.addView(makeSimpleListRecycler(lines) {})
                    }
                }
            }
        }

        flowBtn.setOnClickListener { showFlow() }
        callsBtn.setOnClickListener { showCalls() }
        showFlow()
        contentContainer.addView(layout)
    }

    // ==================== HEX VIEW (MEMORY-MAPPED + PATCH HIGHLIGHT + EDIT) ====================

    private fun renderHexViewTab() {
        val totalRows = (binary.fileSize + 7) / 8
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        val infoBar = TextView(this).apply {
            val hintOff = if (hexHighlightOffset >= 0) " · +0x${hexHighlightOffset.toString(16).uppercase()}" else ""
            text = "HEX (${ApkHelper.formatSize(binary.fileSize.toLong())}$hintOff) · Tap: Disasm | Long-press: Patch"
            setTextColor(0xFF8E95A2.toInt())
            setBackgroundColor(0xFF1A1D22.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setPadding(18, 10, 18, 10)
        }
        layout.addView(infoBar)

        val lm = LinearLayoutManager(this)
        val rv = RecyclerView(this).apply {
            layoutManager = lm
            setBackgroundColor(0xFF121417.toInt())
            itemAnimator = null
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        rv.adapter = object : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
            override fun getItemCount(): Int = totalRows
            override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
                val tv = TextView(parent.context).apply {
                    typeface = Typeface.MONOSPACE
                    textSize = maxOf(11.5f, codeTextSize() - 0.5f)
                    setPadding(16, rowPadV(), 16, rowPadV())
                }
                return object : RecyclerView.ViewHolder(tv) {}
            }

            override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
                val tv = holder.itemView as TextView
                val off = position * 8
                val isHi = hexHighlightOffset >= off && hexHighlightOffset < off + 8
                var rowHasPatch = false
                val addrStr = off.toString(16).uppercase().padStart(8, '0')
                val hexSb = StringBuilder()
                val ascSb = StringBuilder()
                for (i in 0 until 8) {
                    if (off + i < binary.fileSize) {
                        if (binary.buffer.isPatched(off + i)) rowHasPatch = true
                        val b = binary.buffer.getU8(off + i)
                        hexSb.append("%02X ".format(b))
                        ascSb.append(if (b in 0x20..0x7E) b.toChar() else '.')
                    } else {
                        hexSb.append("   ")
                        ascSb.append(' ')
                    }
                }
                tv.setBackgroundColor(
                    when {
                        isHi -> 0xFF24364A.toInt()
                        rowHasPatch -> 0xFF2E2018.toInt()
                        else -> Color.TRANSPARENT
                    }
                )
                val line = "$addrStr  $hexSb $ascSb"
                val span = SpannableStringBuilder(line)
                span.setSpan(ForegroundColorSpan(if (rowHasPatch) 0xFFE5C07B.toInt() else 0xFF7D8590.toInt()), 0, 8, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                span.setSpan(ForegroundColorSpan(0xFFDADEE5.toInt()), 10, 34, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                span.setSpan(ForegroundColorSpan(0xFFE06C75.toInt()), 35, line.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                tv.text = span

                tv.setOnClickListener {
                    hexHighlightOffset = off
                    val vaddr = BinaryAnalytics.fileOffsetToCodeVaddr(binary, off)
                    if (vaddr != null && binary.findRegionForAddr(vaddr) != null) {
                        AlertDialog.Builder(this@WorkspaceActivity)
                            .setTitle("File offset +0x${off.toString(16).uppercase()}")
                            .setMessage("Maps to executable address 0x${vaddr.toString(16).uppercase()}.")
                            .setPositiveButton("Jump to Disasm") { _, _ ->
                                jumpToAddress(vaddr, recordHistory = true, switchToDisasm = true)
                            }
                            .setNeutralButton("Patch bytes...") { _, _ -> promptWriteHexBytesAtOffset(off, vaddr) }
                            .setNegativeButton("Close", null)
                            .show()
                    } else {
                        promptWriteHexBytesAtOffset(off, 0L)
                    }
                }
                tv.setOnLongClickListener {
                    val vaddr = BinaryAnalytics.fileOffsetToCodeVaddr(binary, off) ?: 0L
                    promptWriteHexBytesAtOffset(off, vaddr)
                    true
                }
            }
        }
        layout.addView(rv)
        contentContainer.addView(layout)

        if (hexHighlightOffset >= 0) {
            val targetRow = (hexHighlightOffset / 8).coerceIn(0, maxOf(0, totalRows - 1))
            lm.scrollToPositionWithOffset(maxOf(0, targetRow - 2), 0)
        }
    }

    // ==================== FUNCTIONS (BACKGROUND FILTERED + LONG-PRESS MENU) ====================

    private fun renderFunctionsTab() {
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val filterInput = makeFilterEdit("filter ${binary.functions.size} functions (name, demangled, hex)...")
        layout.addView(filterInput)

        val chipsScroll = HorizontalScrollView(this).apply {
            setBackgroundColor(0xFF16191D.toInt())
            isHorizontalScrollBarEnabled = false
        }
        val chipsRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val chipLabels = listOf("all", "named", "sub_", "str", "@plt", "★")
        var activeChip = "all"
        val chipViews = HashMap<String, TextView>()

        val countBar = TextView(this).apply {
            text = "Showing ${binary.functions.size} functions"
            setTextColor(0xFF7D8590.toInt())
            setBackgroundColor(0xFF15181C.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setPadding(24, 6, 24, 6)
        }

        val rv = RecyclerView(this).apply {
            layoutManager = LinearLayoutManager(this@WorkspaceActivity)
            itemAnimator = null
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        var filtered: List<ElfFunction> = binary.functions

        val adapter = object : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
            override fun getItemCount(): Int = filtered.size
            override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
                val tv = TextView(parent.context).apply {
                    typeface = Typeface.MONOSPACE
                    textSize = codeTextSize()
                    setPadding(24, listPadV(), 24, listPadV())
                }
                return object : RecyclerView.ViewHolder(tv) {}
            }

            override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
                val fn = filtered[position]
                val tv = holder.itemView as TextView
                val name = ProjectStore.displayNameShort(fn.addr, fn.rawName, 64)
                val addrHex = fn.addr.toString(16).uppercase().padStart(8, '0')
                val strFlag = if (fn.hasStrRef) "  str" else ""
                val bmFlag = if (ProjectStore.bookmarks.containsKey(fn.addr)) "  ★" else ""
                val text = "$name\n    $addrHex  len 0x${fn.size.toString(16)}$strFlag$bmFlag"
                val span = SpannableStringBuilder(text)
                val nameColor = when {
                    fn.isPlt -> 0xFFC678DD.toInt()
                    fn.isNamed || ProjectStore.renames.containsKey(fn.addr) -> 0xFFE5C07B.toInt()
                    else -> 0xFFDADEE5.toInt()
                }
                span.setSpan(ForegroundColorSpan(nameColor), 0, name.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                span.setSpan(ForegroundColorSpan(0xFF7D8590.toInt()), name.length, text.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                tv.text = span
                tv.setOnClickListener {
                    jumpToAddress(fn.addr, recordHistory = true, switchToDisasm = true)
                }
                tv.setOnLongClickListener {
                    currentAddr = fn.addr
                    currentFunc = fn
                    updateFooterAndCursor()
                    showContextMenuForAddr(fn.addr)
                    true
                }
            }
        }
        rv.adapter = adapter

        var pendingRun: Runnable? = null
        fun applyFilterAsync() {
            pendingRun?.let { mainHandler.removeCallbacks(it) }
            val q = filterInput.text.toString().trim().lowercase()
            val chip = activeChip
            val gen = searchGeneration.incrementAndGet()
            countBar.text = "Filtering..."
            val r = Runnable {
                startBinaryTask { binary ->
                    val out = ArrayList<ElfFunction>()
                    for (fn in binary.functions) {
                        if (searchGeneration.get() != gen) return@startBinaryTask
                        val disp = ProjectStore.displayName(fn.addr, fn.rawName)
                        val chipOk = when (chip) {
                            "sub_" -> disp.startsWith("sub_")
                            "named" -> !disp.startsWith("sub_") && !fn.isPlt
                            "str" -> fn.hasStrRef
                            "@plt" -> fn.isPlt
                            "★" -> ProjectStore.bookmarks.containsKey(fn.addr)
                            else -> true
                        }
                        if (!chipOk) continue
                        if (q.isEmpty() ||
                            disp.lowercase().contains(q) ||
                            fn.rawName.lowercase().contains(q) ||
                            fn.addr.toString(16).contains(q)
                        ) {
                            out.add(fn)
                        }
                    }
                    if (searchGeneration.get() == gen) {
                        postBinaryResult(binary) {
                            filtered = out
                            countBar.text = "Showing ${out.size} / ${binary.functions.size} functions"
                            adapter.notifyDataSetChanged()
                        }
                    }
                }
            }
            pendingRun = r
            mainHandler.postDelayed(r, 150L)
        }

        for (lbl in chipLabels) {
            val c = TextView(this).apply {
                text = lbl
                typeface = Typeface.MONOSPACE
                textSize = 13f
                setPadding(28, 14, 28, 14)
                setOnClickListener {
                    activeChip = lbl
                    for ((k, v) in chipViews) {
                        if (k == lbl) {
                            v.setTextColor(0xFFE6E8EC.toInt())
                            v.setBackgroundColor(0xFF285F94.toInt())
                        } else {
                            v.setTextColor(0xFF8E95A2.toInt())
                            v.setBackgroundColor(Color.TRANSPARENT)
                        }
                    }
                    applyFilterAsync()
                }
            }
            chipViews[lbl] = c
            chipsRow.addView(c)
        }
        chipViews["all"]?.apply {
            setTextColor(0xFFE6E8EC.toInt())
            setBackgroundColor(0xFF285F94.toInt())
        }
        chipsScroll.addView(chipsRow)
        layout.addView(chipsScroll)
        layout.addView(countBar)
        layout.addView(rv)

        filterInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) { applyFilterAsync() }
        })

        contentContainer.addView(layout)
    }

    // ==================== STRINGS (BACKGROUND FILTERED + ASYNC XREF JUMP) ====================

    private fun renderStringsTab() {
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val filterInput = makeFilterEdit("filter ${binary.strings.size} strings...")
        layout.addView(filterInput)

        val countBar = TextView(this).apply {
            text = "Showing ${binary.strings.size} strings (tap for Xrefs / Hex)"
            setTextColor(0xFF7D8590.toInt())
            setBackgroundColor(0xFF15181C.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setPadding(24, 6, 24, 6)
        }
        layout.addView(countBar)

        var items = binary.strings
        val rv = RecyclerView(this).apply {
            layoutManager = LinearLayoutManager(this@WorkspaceActivity)
            itemAnimator = null
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        val adapter = object : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
            override fun getItemCount(): Int = items.size
            override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
                val tv = TextView(parent.context).apply {
                    typeface = Typeface.MONOSPACE
                    textSize = codeTextSize()
                    setPadding(24, listPadV(), 24, listPadV())
                }
                return object : RecyclerView.ViewHolder(tv) {}
            }

            override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
                val s = items[position]
                val tv = holder.itemView as TextView
                val xrefLabel = if (binary.xrefsPrecomputed) {
                    " (${binary.xrefsTo[s.addr]?.size ?: 0} xrefs)"
                } else ""
                val text = "${s.addr.toString(16).uppercase().padStart(8, '0')}  [${s.section}]$xrefLabel\n\"${s.value}\""
                val span = SpannableStringBuilder(text)
                val qIdx = text.indexOf('"')
                span.setSpan(ForegroundColorSpan(0xFF7D8590.toInt()), 0, qIdx, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                span.setSpan(ForegroundColorSpan(0xFFE06C75.toInt()), qIdx, text.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                tv.text = span
                tv.setOnClickListener {
                    openStringActions(s)
                }
            }
        }
        rv.adapter = adapter
        layout.addView(rv)

        var pendingRun: Runnable? = null
        filterInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                pendingRun?.let { mainHandler.removeCallbacks(it) }
                val q = s?.toString()?.trim()?.lowercase().orEmpty()
                val gen = searchGeneration.incrementAndGet()
                val r = Runnable {
                    startBinaryTask { binary ->
                        val out = if (q.isEmpty()) binary.strings else binary.strings.filter {
                            it.value.lowercase().contains(q) || it.addr.toString(16).contains(q)
                        }
                        if (searchGeneration.get() == gen) {
                            postBinaryResult(binary) {
                                items = out
                                countBar.text = "Showing ${out.size} / ${binary.strings.size} strings"
                                adapter.notifyDataSetChanged()
                            }
                        }
                    }
                }
                pendingRun = r
                mainHandler.postDelayed(r, 150L)
            }
        })
        contentContainer.addView(layout)
    }

    private fun openStringActions(s: ElfString) {
        val dlg = AlertDialog.Builder(this)
            .setTitle("Finding Xrefs...")
            .setMessage("Scanning references to \"${s.value.take(40)}\"...")
            .setCancelable(false)
            .show()
        startBinaryTask { binary ->
            val xrefs = binary.getXrefsTo(s.addr, 50)
            postBinaryResult(binary) {
                dlg.dismiss()
                if (xrefs.isEmpty()) {
                    AlertDialog.Builder(this)
                        .setTitle("String @ 0x${s.addr.toString(16).uppercase()}")
                        .setMessage("\"${s.value}\"\n\nNo direct ADRP/ADR xrefs found.")
                        .setPositiveButton("Open in Hex") { _, _ ->
                            hexHighlightOffset = s.offset.toInt()
                            selectTab("HEX")
                        }
                        .setNeutralButton("Copy String") { _, _ -> copyToClipboard("String", s.value) }
                        .setNegativeButton("Close", null)
                        .show()
                } else if (xrefs.size == 1) {
                    jumpToAddress(xrefs[0].fromAddr, recordHistory = true, switchToDisasm = true)
                } else {
                    val items = xrefs.map {
                        val fn = if (ProjectStore.demangleSymbols) CppDemangler.demangleShort(it.fromFunc, 36) else it.fromFunc
                        "0x${it.fromAddr.toString(16).uppercase().padStart(8, '0')}  ($fn)"
                    }.toTypedArray()
                    AlertDialog.Builder(this)
                        .setTitle("${xrefs.size} Xrefs to \"${s.value.take(28)}\"")
                        .setItems(items) { _, i ->
                            jumpToAddress(xrefs[i].fromAddr, recordHistory = true, switchToDisasm = true)
                        }
                        .setNeutralButton("Open in Hex") { _, _ ->
                            hexHighlightOffset = s.offset.toInt()
                            selectTab("HEX")
                        }
                        .setNegativeButton("Close", null)
                        .show()
                }
            }
        }
    }

    // ==================== NAMES (WITH FILTER) ====================

    private fun renderNamesTab() {
        val allNamed = binary.functions.filter { it.isNamed || ProjectStore.renames.containsKey(it.addr) }
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val filter = makeFilterEdit("filter ${allNamed.size} named symbols...")
        layout.addView(filter)

        var shown = allNamed
        val rv = RecyclerView(this).apply {
            layoutManager = LinearLayoutManager(this@WorkspaceActivity)
            itemAnimator = null
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        val adapter = object : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
            override fun getItemCount(): Int = shown.size
            override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
                val tv = TextView(parent.context).apply {
                    typeface = Typeface.MONOSPACE
                    textSize = codeTextSize()
                    setPadding(24, listPadV(), 24, listPadV())
                }
                return object : RecyclerView.ViewHolder(tv) {}
            }

            override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
                val fn = shown[position]
                val tv = holder.itemView as TextView
                val n = ProjectStore.displayNameShort(fn.addr, fn.rawName, 64)
                tv.setTextColor(if (fn.isPlt) 0xFFC678DD.toInt() else 0xFFE5C07B.toInt())
                tv.text = "${fn.addr.toString(16).uppercase().padStart(8, '0')}  $n"
                tv.setOnClickListener { jumpToAddress(fn.addr, recordHistory = true, switchToDisasm = true) }
            }
        }
        rv.adapter = adapter
        layout.addView(rv)

        filter.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val q = s?.toString()?.trim()?.lowercase().orEmpty()
                shown = if (q.isEmpty()) allNamed else allNamed.filter {
                    val d = ProjectStore.displayName(it.addr, it.rawName).lowercase()
                    d.contains(q) || it.rawName.lowercase().contains(q)
                }
                adapter.notifyDataSetChanged()
            }
        })
        contentContainer.addView(layout)
    }

    // ==================== IMPORTS (WITH FILTER + JUMP TO PLT) ====================

    private fun renderImportsTab() {
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val filter = makeFilterEdit("filter ${binary.imports.size} imports...")
        layout.addView(filter)

        var shown = binary.imports
        val rv = RecyclerView(this).apply {
            layoutManager = LinearLayoutManager(this@WorkspaceActivity)
            itemAnimator = null
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        val adapter = object : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
            override fun getItemCount(): Int = shown.size
            override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
                val tv = TextView(parent.context).apply {
                    typeface = Typeface.MONOSPACE
                    textSize = codeTextSize()
                    setTextColor(0xFFC678DD.toInt())
                    setPadding(24, listPadV(), 24, listPadV())
                }
                return object : RecyclerView.ViewHolder(tv) {}
            }

            override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
                val imp = shown[position]
                val tv = holder.itemView as TextView
                val name = if (ProjectStore.demangleSymbols) CppDemangler.demangleShort(imp.name, 64) else imp.name
                tv.text = "${imp.type.padEnd(7)} $name"
                tv.setOnClickListener {
                    val pltFn = binary.functions.firstOrNull { it.rawName == "${imp.name}@plt" || it.rawName == imp.name }
                    if (pltFn != null) {
                        jumpToAddress(pltFn.addr, recordHistory = true, switchToDisasm = true)
                    } else {
                        copyToClipboard("Import", imp.name)
                    }
                }
            }
        }
        rv.adapter = adapter
        layout.addView(rv)

        filter.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val q = s?.toString()?.trim()?.lowercase().orEmpty()
                shown = if (q.isEmpty()) binary.imports else binary.imports.filter {
                    val d = CppDemangler.demangle(it.name).lowercase()
                    d.contains(q) || it.name.lowercase().contains(q)
                }
                adapter.notifyDataSetChanged()
            }
        })
        contentContainer.addView(layout)
    }

    // ==================== IL2CPP (REUSABLE ADAPTER + BACKGROUND FILTER + TAP TO SEARCH) ====================

    private fun renderIl2CppTab() {
        val data = ProjectStore.activeIl2Cpp
        if (data == null) {
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(36, 48, 36, 36)
            }
            val msg = TextView(this).apply {
                text = "No global-metadata.dat loaded yet.\nLoad a Unity global-metadata.dat file to browse IL2CPP classes and methods alongside ${binary.fileName}."
                setTextColor(0xFF9EA5B1.toInt())
                typeface = Typeface.MONOSPACE
                textSize = 13.5f
                setPadding(0, 0, 0, 24)
            }
            val btn = TextView(this).apply {
                text = "▶  Load global-metadata.dat..."
                setTextColor(0xFF2997FF.toInt())
                setBackgroundColor(0xFF1E2228.toInt())
                typeface = Typeface.MONOSPACE
                textSize = 14f
                setPadding(28, 24, 28, 24)
                setOnClickListener { metadataPickerLauncher.launch(arrayOf("*/*")) }
            }
            box.addView(msg)
            val bundled = ProjectStore.bundledMetadataApkHint
            if (bundled != null) {
                val bundledBtn = TextView(this).apply {
                    text = "▶  Load bundled global-metadata.dat from APK"
                    setTextColor(0xFF98C379.toInt())
                    setBackgroundColor(0xFF1E2620.toInt())
                    typeface = Typeface.MONOSPACE
                    textSize = 14f
                    setPadding(28, 24, 28, 24)
                    setOnClickListener { loadBundledIl2CppMetadata(bundled.first, bundled.second) }
                }
                box.addView(bundledBtn, LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = 16 })
            }
            box.addView(btn)
            contentContainer.addView(box)
            return
        }

        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val hdrRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(20, 12, 16, 12)
        }
        val header = TextView(this).apply {
            text = "IL2CPP v${data.version} · ${data.classes.size} classes · ${data.methods.size} methods"
            setTextColor(0xFF2997FF.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 12.5f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val linkBtn = makeMiniBtn("Link RVAs", 0xFF98C379.toInt()) { linkIl2CppCodeGenModules(data) }
        val reloadBtn = makeMiniBtn("Load...", 0xFFE5C07B.toInt()) { metadataPickerLauncher.launch(arrayOf("*/*")) }
        hdrRow.addView(header)
        hdrRow.addView(linkBtn)
        hdrRow.addView(reloadBtn)
        layout.addView(hdrRow)

        val filter = makeFilterEdit("filter IL2CPP classes / methods...")
        layout.addView(filter)

        var shown: List<Pair<String, String>> = data.classes.take(1500).map {
            val full = if (it.namespace.isNotEmpty()) "${it.namespace}.${it.name}" else it.name
            "[CLASS] $full" to it.name
        }

        val rv = RecyclerView(this).apply {
            layoutManager = LinearLayoutManager(this@WorkspaceActivity)
            itemAnimator = null
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        val adapter = object : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
            override fun getItemCount(): Int = shown.size
            override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
                val tv = TextView(parent.context).apply {
                    typeface = Typeface.MONOSPACE
                    textSize = codeTextSize()
                    setPadding(24, listPadV(), 24, listPadV())
                }
                return object : RecyclerView.ViewHolder(tv) {}
            }

            override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
                val (label, rawName) = shown[position]
                val tv = holder.itemView as TextView
                tv.setTextColor(if (label.startsWith("[CLASS]")) 0xFFE5C07B.toInt() else 0xFF56B6C2.toInt())
                tv.text = label
                tv.setOnClickListener {
                    // Jump to matching symbol in .so if present, otherwise copy name
                    val fn = binary.functions.firstOrNull {
                        it.rawName.contains(rawName, ignoreCase = true) ||
                            ProjectStore.displayName(it.addr, it.rawName).contains(rawName, ignoreCase = true)
                    }
                    if (fn != null) {
                        jumpToAddress(fn.addr, recordHistory = true, switchToDisasm = true)
                    } else {
                        copyToClipboard("IL2CPP", label)
                        Toast.makeText(this@WorkspaceActivity, "Copied '$rawName' (stripped binary — load symbol map or search strings)", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
        rv.adapter = adapter
        layout.addView(rv)

        var pendingRun: Runnable? = null
        filter.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                pendingRun?.let { mainHandler.removeCallbacks(it) }
                val q = s?.toString()?.trim()?.lowercase().orEmpty()
                val gen = searchGeneration.incrementAndGet()
                val r = Runnable {
                    startBinaryTask { binary ->
                        val out = ArrayList<Pair<String, String>>(500)
                        for (c in data.classes) {
                            if (searchGeneration.get() != gen) return@startBinaryTask
                            val full = if (c.namespace.isNotEmpty()) "${c.namespace}.${c.name}" else c.name
                            if (q.isEmpty() || full.lowercase().contains(q)) {
                                out.add("[CLASS] $full" to c.name)
                                if (out.size >= 1500) break
                            }
                        }
                        if (q.isNotEmpty() && out.size < 1500) {
                            for (m in data.methods) {
                                if (searchGeneration.get() != gen) return@startBinaryTask
                                val full = if (m.className.isNotEmpty()) "${m.className}::${m.name}()" else "${m.name}()"
                                if (full.lowercase().contains(q)) {
                                    out.add("[METHOD] $full" to m.name)
                                    if (out.size >= 1500) break
                                }
                            }
                        }
                        if (searchGeneration.get() == gen) {
                            postBinaryResult(binary) {
                                shown = out
                                adapter.notifyDataSetChanged()
                            }
                        }
                    }
                }
                pendingRun = r
                mainHandler.postDelayed(r, 180L)
            }
        })
        contentContainer.addView(layout)
    }

    // ==================== XREFS (ASYNC ON-DEMAND FOR 100+ MB BINARIES) ====================

    private fun renderXrefsTab() {
        val targetAddr = currentAddr
        val funcAddr = currentFunc?.addr ?: targetAddr
        val status = TextView(this).apply {
            text = "Scanning Xrefs to 0x${targetAddr.toString(16).uppercase()}..."
            setTextColor(0xFF9EA5B1.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 13f
            setPadding(24, 24, 24, 24)
        }
        contentContainer.addView(status)

        val gen = searchGeneration.incrementAndGet()
        startBinaryTask { binary ->
            val direct = binary.getXrefsTo(targetAddr, 200)
            val funcRefs = if (funcAddr != targetAddr) binary.getXrefsTo(funcAddr, 200) else emptyList()
            val all = (direct + funcRefs).distinctBy { it.fromAddr to it.toAddr }
            if (searchGeneration.get() != gen) return@startBinaryTask
            postBinaryResult(binary) {
                contentContainer.removeAllViews()
                if (all.isEmpty()) {
                    contentContainer.addView(makeSimpleListRecycler(listOf("No Xrefs pointing to 0x${targetAddr.toString(16).uppercase()}.")) {})
                    return@postBinaryResult
                }
                val lines = all.map {
                    val fromFn = if (ProjectStore.demangleSymbols) CppDemangler.demangleShort(it.fromFunc, 38) else it.fromFunc
                    "${it.type.padEnd(5)} from ${it.fromAddr.toString(16).uppercase().padStart(8, '0')} ($fromFn) -> 0x${it.toAddr.toString(16).uppercase()}"
                }
                contentContainer.addView(makeSimpleListRecycler(lines) { idx ->
                    jumpToAddress(all[idx].fromAddr, recordHistory = true, switchToDisasm = true)
                })
            }
        }
    }

    // ==================== UNIFIED SEARCH TAB (FIXED & FAST) ====================

    private data class UnifiedSearchHit(
        val title: String,
        val kind: String, // "FUNC", "STR", "IMP", "RAW"
        val vaddr: Long?,
        val fileOffset: Int?
    )

    private fun renderSearchTab() {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(18, 14, 18, 14)
        }

        val modes = listOf("All", "Functions", "Strings", "Bytes/AOB", "Text", "Imports")
        var selectedMode = "All"
        val modeViews = HashMap<String, TextView>()
        val modeScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            setPadding(0, 0, 0, 10)
        }
        val modeRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for (m in modes) {
            val chip = TextView(this).apply {
                text = m
                typeface = Typeface.MONOSPACE
                textSize = 12.5f
                setPadding(22, 12, 22, 12)
                setOnClickListener {
                    selectedMode = m
                    for ((k, v) in modeViews) {
                        if (k == m) {
                            v.setTextColor(0xFFE6E8EC.toInt())
                            v.setBackgroundColor(0xFF285F94.toInt())
                        } else {
                            v.setTextColor(0xFF8E95A2.toInt())
                            v.setBackgroundColor(0xFF1C2026.toInt())
                        }
                    }
                }
            }
            modeViews[m] = chip
            modeRow.addView(chip, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                marginEnd = 8
            })
        }
        modeViews["All"]?.apply {
            setTextColor(0xFFE6E8EC.toInt())
            setBackgroundColor(0xFF285F94.toInt())
        }
        for ((k, v) in modeViews) {
            if (k != "All") {
                v.setTextColor(0xFF8E95A2.toInt())
                v.setBackgroundColor(0xFF1C2026.toInt())
            }
        }
        modeScroll.addView(modeRow)
        layout.addView(modeScroll)

        val inputRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val input = makeFilterEdit("Search symbol, string, text, or AOB (FD 7B ?? A9)...").apply {
            imeOptions = EditorInfo.IME_ACTION_SEARCH
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val goBtn = TextView(this).apply {
            text = "Search"
            setTextColor(0xFFE6E8EC.toInt())
            setBackgroundColor(0xFF285F94.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 13.5f
            setPadding(24, 16, 24, 16)
        }
        inputRow.addView(input)
        inputRow.addView(goBtn)
        layout.addView(inputRow)

        val statusTv = TextView(this).apply {
            text = "Ready — choose a scope and tap Search."
            setTextColor(0xFF8E95A2.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 12f
            setPadding(4, 10, 4, 8)
        }
        layout.addView(statusTv)

        val resultContainer = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        layout.addView(resultContainer)

        fun executeSearch() {
            val q = input.text.toString().trim()
            if (q.isEmpty()) return
            val gen = searchGeneration.incrementAndGet()
            val mode = selectedMode
            statusTv.text = "Searching ($mode) for \"$q\"..."
            resultContainer.removeAllViews()

            startBinaryTask { binary ->
                val t0 = System.currentTimeMillis()
                val hits = ArrayList<UnifiedSearchHit>(300)
                val ql = q.lowercase()
                val cancel = { searchGeneration.get() != gen }

                if (mode == "All" || mode == "Functions") {
                    for (fn in binary.functions) {
                        if (cancel()) return@startBinaryTask
                        val disp = ProjectStore.displayName(fn.addr, fn.rawName)
                        if (disp.lowercase().contains(ql) || fn.rawName.lowercase().contains(ql) || fn.addr.toString(16).contains(ql)) {
                            hits.add(
                                UnifiedSearchHit(
                                    title = "[FUNC] ${fn.addr.toString(16).uppercase().padStart(8, '0')}  ${CppDemangler.demangleShort(disp, 52)}",
                                    kind = "FUNC",
                                    vaddr = fn.addr,
                                    fileOffset = null
                                )
                            )
                            if (hits.size >= 150 && mode == "All") break
                            if (hits.size >= 300) break
                        }
                    }
                }

                if ((mode == "All" || mode == "Strings") && hits.size < 300) {
                    for (s in binary.strings) {
                        if (cancel()) return@startBinaryTask
                        if (s.value.lowercase().contains(ql)) {
                            hits.add(
                                UnifiedSearchHit(
                                    title = "[STR]  ${s.addr.toString(16).uppercase().padStart(8, '0')}  \"${s.value.take(56)}\"",
                                    kind = "STR",
                                    vaddr = s.addr,
                                    fileOffset = s.offset.toInt()
                                )
                            )
                            if (hits.size >= 240 && mode == "All") break
                            if (hits.size >= 300) break
                        }
                    }
                }

                if ((mode == "All" || mode == "Imports") && hits.size < 300) {
                    for (imp in binary.imports) {
                        if (cancel()) return@startBinaryTask
                        val dem = CppDemangler.demangle(imp.name)
                        if (dem.lowercase().contains(ql) || imp.name.lowercase().contains(ql)) {
                            val plt = binary.functions.firstOrNull { it.rawName == "${imp.name}@plt" }
                            hits.add(
                                UnifiedSearchHit(
                                    title = "[IMP]  ${imp.type.padEnd(6)} ${CppDemangler.demangleShort(dem, 52)}",
                                    kind = "IMP",
                                    vaddr = plt?.addr,
                                    fileOffset = null
                                )
                            )
                            if (hits.size >= 300) break
                        }
                    }
                }

                if ((mode == "Bytes/AOB" || mode == "Text" || (mode == "All" && hits.size < 60)) && hits.size < 300) {
                    val forceText = mode == "Text"
                    val ignoreCase = mode == "Text" || mode == "All"
                    val rawOffsets = BinaryAnalytics.searchPattern(
                        buffer = binary.buffer,
                        query = q,
                        maxHits = 300 - hits.size,
                        forceText = forceText,
                        ignoreCase = ignoreCase,
                        cancelCheck = cancel
                    )
                    for (off in rawOffsets) {
                        val va = BinaryAnalytics.fileOffsetToCodeVaddr(binary, off)
                        val isCode = va != null && binary.findRegionForAddr(va) != null
                        val vaTag = if (isCode) "  (code 0x${va!!.toString(16).uppercase()})" else ""
                        hits.add(
                            UnifiedSearchHit(
                                title = "[RAW]  +0x${off.toString(16).uppercase().padStart(8, '0')}$vaTag",
                                kind = "RAW",
                                vaddr = if (isCode) va else null,
                                fileOffset = off
                            )
                        )
                    }
                }

                val elapsed = System.currentTimeMillis() - t0
                if (cancel()) return@startBinaryTask
                postBinaryResult(binary) {
                    statusTv.text = "Found ${hits.size} match(es) in ${"%.2f".format(elapsed / 1000.0)}s"
                    val labels = if (hits.isEmpty()) listOf("No matches found for \"$q\".") else hits.map { it.title }
                    resultContainer.removeAllViews()
                    resultContainer.addView(makeSimpleListRecycler(labels) { idx ->
                        if (hits.isEmpty() || idx !in hits.indices) return@makeSimpleListRecycler
                        val h = hits[idx]
                        when (h.kind) {
                            "FUNC", "IMP" -> {
                                if (h.vaddr != null) jumpToAddress(h.vaddr, recordHistory = true, switchToDisasm = true)
                                else Toast.makeText(this@WorkspaceActivity, "No PLT address for this import", Toast.LENGTH_SHORT).show()
                            }
                            "STR" -> {
                                val strObj = h.vaddr?.let { binary.stringsByAddr[it] }
                                if (strObj != null) {
                                    openStringActions(strObj)
                                } else if (h.fileOffset != null) {
                                    hexHighlightOffset = h.fileOffset
                                    selectTab("HEX")
                                }
                            }
                            else -> {
                                if (h.vaddr != null) {
                                    AlertDialog.Builder(this@WorkspaceActivity)
                                        .setTitle("Match @ +0x${(h.fileOffset ?: 0).toString(16).uppercase()}")
                                        .setItems(arrayOf("Jump to Disassembly (0x${h.vaddr.toString(16).uppercase()})", "Jump to Hex View")) { _, w ->
                                            if (w == 0) jumpToAddress(h.vaddr, recordHistory = true, switchToDisasm = true)
                                            else {
                                                hexHighlightOffset = h.fileOffset ?: 0
                                                selectTab("HEX")
                                            }
                                        }
                                        .show()
                                } else if (h.fileOffset != null) {
                                    hexHighlightOffset = h.fileOffset
                                    selectTab("HEX")
                                }
                            }
                        }
                    })
                }
            }
        }

        goBtn.setOnClickListener { executeSearch() }
        input.setOnEditorActionListener { _, actionId, event ->
            if (actionId == EditorInfo.IME_ACTION_SEARCH ||
                (event != null && event.keyCode == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_DOWN)
            ) {
                executeSearch()
                true
            } else false
        }

        contentContainer.addView(layout)
    }

    // ==================== SEGMENTS & INFO (ASYNC ENTROPY — NEVER FREEZES UI) ====================

    private fun renderSegmentsTab() {
        val loading = TextView(this).apply {
            text = "Computing section Shannon entropy..."
            setTextColor(0xFF9EA5B1.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 13f
            setPadding(24, 24, 24, 24)
        }
        contentContainer.addView(loading)
        val gen = searchGeneration.incrementAndGet()
        startBinaryTask { binary ->
            val lines = ArrayList<String>()
            lines.add("=== Program Headers (Segments) ===")
            for (s in binary.segments) {
                lines.add("${s.type.padEnd(16)} ${s.flags}  vaddr=0x${s.vaddr.toString(16)}  size=0x${s.filesz.toString(16)}")
            }
            lines.add("")
            lines.add("=== Section Headers & Shannon Entropy ===")
            val secEnt = BinaryAnalytics.sectionEntropies(binary)
            for (sec in secEnt) {
                val hStr = if (sec.size > 0) "H=%.2f".format(sec.entropy) else "H=----"
                val warn = if (sec.entropy >= 7.2 && sec.size > 256) " [HIGH]" else ""
                lines.add("${sec.name.padEnd(16)} ${sec.flags.padEnd(4)} $hStr$warn  addr=0x${sec.addr.toString(16)} sz=0x${sec.size.toString(16)}")
            }
            if (searchGeneration.get() == gen) {
                postBinaryResult(binary) {
                    contentContainer.removeAllViews()
                    contentContainer.addView(makeSimpleListRecycler(lines) {})
                }
            }
        }
    }

    private fun renderInfoTab() {
        val scroll = ScrollView(this)
        val tv = TextView(this).apply {
            text = "Computing binary info..."
            setTextColor(0xFFDADEE5.toInt())
            typeface = Typeface.MONOSPACE
            textSize = codeTextSize()
            setPadding(24, 24, 24, 24)
            setTextIsSelectable(true)
        }
        scroll.addView(tv)
        contentContainer.addView(scroll)

        val gen = searchGeneration.incrementAndGet()
        startBinaryTask { binary ->
            val fileEntropy = BinaryAnalytics.computeEntropy(binary.buffer)
            val info = buildString {
                appendLine("File         : ${binary.fileName}")
                appendLine("Size         : ${binary.fileSize} bytes (${ApkHelper.formatSize(binary.fileSize.toLong())})")
                appendLine("Entropy      : %.3f bits/byte%s".format(fileEntropy, if (fileEntropy >= 7.2) " (HIGH / packed?)" else ""))
                appendLine("SHA-256      : ${binary.sha256}")
                appendLine("Arch         : ${binary.machineName} (64-bit ELF64)")
                appendLine("Endianness   : ${if (binary.isLittleEndian) "Little-Endian" else "Big-Endian"}")
                appendLine("Type         : ${binary.elfType}")
                appendLine("EntryPoint   : 0x${binary.entryPoint.toString(16).uppercase()}")
                appendLine("Functions    : ${binary.functions.size}")
                appendLine("C++ Classes  : ${binary.cppClassCount}")
                appendLine("Strings      : ${binary.strings.size}")
                appendLine("Imports      : ${binary.imports.size}")
                appendLine("Bookmarks    : ${ProjectStore.bookmarks.size}")
                appendLine("Active Patch : ${binary.buffer.patchCount} (${binary.buffer.patchedByteCount} bytes)")
                appendLine("Xref Mode    : ${if (binary.xrefsPrecomputed) "Precomputed" else "On-Demand (large binary mode)"}")
                appendLine("Load Mode    : ${if (binary.isZeroCopyMapped) "Zero-copy APK mmap (0 MB cache)" else "File mmap / memory"}")
                appendLine("Page Align   : ${if (binary.has16KbPageCompat) "16 KB compatible (Android 15 OK)" else "4 KB only (16 KB warning)"}")
                appendLine("RELRO Check  : ${if (binary.relroOverlapWarning) "WARNING: overlaps 16 KB code page" else "OK"}")
                appendLine("Unwind Table : ${binary.ehFrameFuncCount} .eh_frame_hdr FDEs")
                appendLine("RELR Relocs  : ${binary.relrCount}")
                if (binary.sectionHeadersStripped) appendLine("ELF Sections : STRIPPED (recovered via PT_DYNAMIC)")
                if (binary.isFlutterDartAot) appendLine("Runtime      : Flutter / Dart AOT snapshot detected")
                if (binary.goFuncCount > 0) appendLine("Runtime      : Go .gopclntab (${binary.goFuncCount} funcs)")
                appendLine("Instructions : ${binary.totalInsnCount} (zero-cap full scan)")
                appendLine("Code Regions : ${binary.codeRegions.joinToString(", ") { "${it.name} (${it.insnCount} insns)" }}")
                appendLine("Analysis     : ${binary.analysisMs} ms")
                appendLine()
                appendLine("DT_NEEDED libraries:")
                if (binary.neededLibs.isEmpty()) appendLine("  (none)") else binary.neededLibs.forEach { appendLine("  - $it") }
            }
            if (searchGeneration.get() == gen) {
                postBinaryResult(binary) { tv.text = info }
            }
        }
    }

    private fun renderNotesTab() {
        val et = EditText(this).apply {
            setText(ProjectStore.notesText)
            hint = "Write reverse engineering notes for ${binary.fileName}..."
            setTextColor(0xFFE6E8EC.toInt())
            setHintTextColor(0xFF6B7380.toInt())
            setBackgroundColor(0xFF121417.toInt())
            typeface = Typeface.MONOSPACE
            textSize = codeTextSize() + 0.5f
            gravity = Gravity.TOP or Gravity.START
            setPadding(24, 24, 24, 24)
        }
        et.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                ProjectStore.notesText = s?.toString().orEmpty()
                ProjectStore.saveAnnotationsForActive(this@WorkspaceActivity)
            }
        })
        contentContainer.addView(et)
    }

    // ==================== NAVIGATION & FOOTER ====================

    private fun jumpToAddress(addr: Long, recordHistory: Boolean, switchToDisasm: Boolean) {
        if (recordHistory && currentAddr != addr) {
            navHistory.addLast(currentAddr)
        }
        currentAddr = addr
        recordVisited(addr)
        currentFunc = binary.findContainingFunc(addr) ?: currentFunc
        updateFooterAndCursor()
        if (switchToDisasm && activeTab != "IDA VIEW-A") {
            selectTab("IDA VIEW-A")
        } else if (activeTab == "IDA VIEW-A") {
            scrollDisasmTo(addr)
            disasmAdapter?.notifyDataSetChanged()
        } else if (activeTab == "PSEUDOCODE" || activeTab == "GRAPH" || activeTab == "XREFS") {
            renderActiveTab()
        }
    }

    private fun updateFooterAndCursor() {
        minimapBar.setCursorAddr(currentAddr)
        val fn = currentFunc
        val fnName = fn?.let { ProjectStore.displayNameShort(it.addr, it.rawName, 26) } ?: "unknown"
        val relOff = if (fn != null && currentAddr > fn.addr) "+0x${(currentAddr - fn.addr).toString(16)}" else ""
        val addrHex = currentAddr.toString(16).uppercase().padStart(8, '0')
        val bm = if (ProjectStore.bookmarks.containsKey(currentAddr)) "★ " else ""
        val patchTag = if (binary.buffer.patchCount > 0) " [${binary.buffer.patchCount}P]" else ""
        statusFooter.text = "$bm$addrHex: $fnName$relOff · ${binary.fileName}$patchTag"
    }

    // ==================== CONTEXT MENU (MATCHES SCREENSHOTS 1 & 2) ====================

    private fun showContextMenuForAddr(addr: Long) {
        val func = binary.findContainingFunc(addr) ?: currentFunc
        val targetFuncAddr = func?.addr ?: addr
        val funcLabel = func?.let { ProjectStore.displayNameShort(it.addr, it.rawName, 24) } ?: "0x${addr.toString(16).uppercase()}"
        val fileOff = BinaryAnalytics.vaddrToFileOffset(binary, addr)
        val isMarked = ProjectStore.bookmarks.containsKey(addr)

        val actions = ArrayList<Pair<String, () -> Unit>>().apply {
            add("Xrefs" to {
                currentAddr = addr
                selectTab("XREFS")
            })
            add("Rename $funcLabel" to { promptRenameFunction(targetFuncAddr, func?.rawName ?: "") })
            add("Comment..." to { promptEditComment(addr) })
            add((if (isMarked) "Remove bookmark" else "Add bookmark") to {
                if (isMarked) {
                    ProjectStore.recordBookmark(addr, null)
                    ProjectStore.saveAnnotationsForActive(this@WorkspaceActivity)
                    updateFooterAndCursor()
                    disasmAdapter?.notifyDataSetChanged()
                    Toast.makeText(this@WorkspaceActivity, "Bookmark removed", Toast.LENGTH_SHORT).show()
                } else {
                    promptAddBookmark(addr)
                }
            })
            add("Patch..." to { showPatchDialog(addr) })
            if (ProjectStore.canUndo) {
                val lbl = ProjectStore.peekUndoLabel() ?: "last edit"
                add("Undo: $lbl" to {
                    val undone = ProjectStore.undoEdit()
                    if (undone != null) {
                        ProjectStore.saveAnnotationsForActive(this@WorkspaceActivity)
                        updateFooterAndCursor()
                        renderActiveTab()
                        Toast.makeText(this@WorkspaceActivity, "Undid: ${undone.label}", Toast.LENGTH_SHORT).show()
                    }
                })
            }
            if (ProjectStore.canRedo) {
                val lbl = ProjectStore.peekRedoLabel() ?: "edit"
                add("Redo: $lbl" to {
                    val redone = ProjectStore.redoEdit()
                    if (redone != null) {
                        ProjectStore.saveAnnotationsForActive(this@WorkspaceActivity)
                        updateFooterAndCursor()
                        renderActiveTab()
                        Toast.makeText(this@WorkspaceActivity, "Redid: ${redone.label}", Toast.LENGTH_SHORT).show()
                    }
                })
            }
            add("Copy address" to { copyToClipboard("Address", "0x${addr.toString(16).uppercase()}") })
            add("Copy file offset" to {
                if (fileOff != null) {
                    copyToClipboard("File offset", "0x${fileOff.toString(16).uppercase()}")
                } else {
                    Toast.makeText(this@WorkspaceActivity, "Address has no file offset mapping", Toast.LENGTH_SHORT).show()
                }
            })
            add("Copy line" to {
                val insn = binary.decodeInsnAtAddr(addr)
                val line = if (insn != null) {
                    "${addr.toString(16).uppercase().padStart(8, '0')}  ${insn.mnemonic} ${insn.operands}"
                } else {
                    "0x${addr.toString(16).uppercase()} $funcLabel"
                }
                copyToClipboard("Disasm line", line)
            })
            add("Copy unique AOB signature" to {
                Toast.makeText(this@WorkspaceActivity, "Generating self-verified AOB...", Toast.LENGTH_SHORT).show()
                startBinaryTask { binary ->
                    val (sig, count) = Arm64Patcher.generateUniqueByteSignature(binary, addr)
                    postBinaryResult(binary) {
                        if (sig.isNotEmpty()) {
                            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("Unique AOB", sig))
                            val tag = if (count == 1) "unique (1/1 match)" else "$count+ matches"
                            Toast.makeText(this@WorkspaceActivity, "Copied AOB ($tag): ${sig.take(36)}", Toast.LENGTH_LONG).show()
                        } else {
                            Toast.makeText(this@WorkspaceActivity, "Could not generate byte signature", Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            })
            add("Explain instruction (REF)" to { explainInstructionAt(addr) })
            add("Jump to Hex View" to {
                if (fileOff != null) {
                    hexHighlightOffset = fileOff
                    selectTab("HEX")
                } else {
                    Toast.makeText(this@WorkspaceActivity, "Cannot map 0x${addr.toString(16).uppercase()} to file offset", Toast.LENGTH_SHORT).show()
                }
            })
            add("Strings in current function" to { showStringsInCurrentFunction() })
        }

        AlertDialog.Builder(this)
            .setTitle("0x${addr.toString(16).uppercase()} · $funcLabel")
            .setItems(actions.map { it.first }.toTypedArray()) { _, which ->
                actions[which].second.invoke()
            }
            .show()
    }

    // ==================== PATCH DIALOG (MATCHES SCREENSHOT 3 + v1.4.0 ASSEMBLER & BRANCH INVERTER) ====================

    private fun showPatchDialog(addr: Long) {
        val func = binary.findContainingFunc(addr) ?: currentFunc
        val funcAddr = func?.addr ?: addr
        val funcLabel = func?.let { ProjectStore.displayNameShort(it.addr, it.rawName, 26) } ?: "0x${addr.toString(16).uppercase()}"
        val fileOff = BinaryAnalytics.vaddrToFileOffset(binary, addr)
        val invertPair = if (fileOff != null && fileOff + 4 <= binary.fileSize) {
            Arm64Patcher.invertBranchBytes(binary.buffer.getU32(fileOff, binary.isLittleEndian))
        } else null

        val actions = ArrayList<Pair<String, () -> Unit>>().apply {
            add("NOP (this instruction does nothing)" to {
                applyCodePatch(addr, Arm64Patcher.nopBytes(), "NOP @ 0x${addr.toString(16).uppercase()}")
            })
            if (invertPair != null) {
                add(invertPair.second to {
                    applyCodePatch(addr, invertPair.first, "${invertPair.second} @ 0x${addr.toString(16).uppercase()}")
                })
            }
            add("Assemble ARM64 instruction..." to { promptAssembleInstruction(addr) })
            add("Write bytes (hex)..." to {
                if (fileOff != null) promptWriteHexBytesAtOffset(fileOff, addr)
                else Toast.makeText(this@WorkspaceActivity, "No file offset for 0x${addr.toString(16).uppercase()}", Toast.LENGTH_SHORT).show()
            })
            add("Function: return immediately" to {
                applyCodePatch(funcAddr, Arm64Patcher.returnImmediatelyBytes(), "$funcLabel -> return void")
            })
            add("Function: return true" to {
                applyCodePatch(funcAddr, Arm64Patcher.returnBoolBytes(true), "$funcLabel -> return true")
            })
            add("Function: return false" to {
                applyCodePatch(funcAddr, Arm64Patcher.returnBoolBytes(false), "$funcLabel -> return false")
            })
            add("Function: return a whole number..." to { promptReturnIntPatch(funcAddr, funcLabel) })
            add("Function: return a float..." to { promptReturnFloatPatch(funcAddr, funcLabel) })
            if (func != null) {
                add("Inspect prologue safety" to {
                    val report = Arm64Patcher.inspectPrologueSafety(binary, func)
                    AlertDialog.Builder(this@WorkspaceActivity)
                        .setTitle("Prologue Safety: $funcLabel")
                        .setMessage(report)
                        .setPositiveButton("OK", null)
                        .show()
                })
            }
            if (binary.buffer.patchCount > 0) {
                add("Undo last patch (${binary.buffer.patchCount} active)" to { undoLastPatch() })
                add("Save patched .so..." to { launchSavePatchedSo() })
            }
        }

        AlertDialog.Builder(this)
            .setTitle("Patch $funcLabel")
            .setItems(actions.map { it.first }.toTypedArray()) { _, which ->
                actions[which].second.invoke()
            }
            .setNegativeButton("CANCEL", null)
            .show()
    }

    private fun applyCodePatch(vaddr: Long, newBytes: ByteArray, desc: String) {
        val off = BinaryAnalytics.vaddrToFileOffset(binary, vaddr)
        if (off == null) {
            Toast.makeText(this, "Cannot map 0x${vaddr.toString(16).uppercase()} to file offset", Toast.LENGTH_SHORT).show()
            return
        }
        applyOffsetPatch(off, vaddr, newBytes, desc)
    }

    private fun applyOffsetPatch(fileOffset: Int, vaddr: Long, newBytes: ByteArray, desc: String) {
        val ok = binary.buffer.applyPatch(fileOffset, vaddr, newBytes, desc)
        if (!ok) {
            Toast.makeText(this, "Patch out of bounds", Toast.LENGTH_SHORT).show()
            return
        }
        ProjectStore.saveAnnotationsForActive(this)
        val hex = Arm64Patcher.formatHexBytes(newBytes)
        appendLog("Patched $desc [$hex]")
        updateFooterAndCursor()
        renderActiveTab()
        Toast.makeText(this, "Patched: $desc ($hex)", Toast.LENGTH_SHORT).show()
    }

    private fun promptWriteHexBytesAtOffset(fileOffset: Int, vaddr: Long) {
        val currentHex = Arm64Patcher.formatHexBytes(binary.buffer.copyBytes(fileOffset, 4))
        val et = EditText(this).apply {
            setText(currentHex)
            hint = "e.g. 1F 20 03 D5"
            setTextColor(0xFFE6E8EC.toInt())
            setHintTextColor(0xFF7D8590.toInt())
            typeface = Typeface.MONOSPACE
            setSelection(text.length)
        }
        AlertDialog.Builder(this)
            .setTitle("Write hex bytes @ +0x${fileOffset.toString(16).uppercase()}")
            .setView(et)
            .setPositiveButton("Apply") { _, _ ->
                try {
                    val bytes = Arm64Patcher.parseHexBytes(et.text.toString())
                    applyOffsetPatch(fileOffset, vaddr, bytes, "Hex patch @ +0x${fileOffset.toString(16).uppercase()}")
                } catch (e: Exception) {
                    Toast.makeText(this, "Invalid hex: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptReturnIntPatch(funcAddr: Long, funcLabel: String) {
        val et = EditText(this).apply {
            hint = "Whole number e.g. 99999 or 0x100"
            setTextColor(0xFFE6E8EC.toInt())
            setHintTextColor(0xFF7D8590.toInt())
            typeface = Typeface.MONOSPACE
        }
        AlertDialog.Builder(this)
            .setTitle("$funcLabel: return integer")
            .setView(et)
            .setPositiveButton("Apply") { _, _ ->
                val raw = et.text.toString().trim()
                val v = if (raw.startsWith("0x", ignoreCase = true)) {
                    raw.substring(2).toLongOrNull(16)
                } else {
                    raw.toLongOrNull()
                }
                if (v == null) {
                    Toast.makeText(this, "Invalid integer", Toast.LENGTH_SHORT).show()
                } else {
                    applyCodePatch(funcAddr, Arm64Patcher.returnIntBytes(v), "$funcLabel -> return $v")
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptReturnFloatPatch(funcAddr: Long, funcLabel: String) {
        val et = EditText(this).apply {
            hint = "Float value e.g. 999.5"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL or InputType.TYPE_NUMBER_FLAG_SIGNED
            setTextColor(0xFFE6E8EC.toInt())
            setHintTextColor(0xFF7D8590.toInt())
            typeface = Typeface.MONOSPACE
        }
        AlertDialog.Builder(this)
            .setTitle("$funcLabel: return float")
            .setView(et)
            .setPositiveButton("Apply") { _, _ ->
                val v = et.text.toString().trim().toFloatOrNull()
                if (v == null) {
                    Toast.makeText(this, "Invalid float value", Toast.LENGTH_SHORT).show()
                } else {
                    applyCodePatch(funcAddr, Arm64Patcher.returnFloatBytes(v), "$funcLabel -> return ${v}f")
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun undoLastPatch() {
        val undone = binary.buffer.undoLastPatch()
        if (undone == null) {
            Toast.makeText(this, "No active patches to undo", Toast.LENGTH_SHORT).show()
            return
        }
        ProjectStore.saveAnnotationsForActive(this)
        appendLog("Undid patch: ${undone.description}")
        updateFooterAndCursor()
        renderActiveTab()
        Toast.makeText(this, "Undid: ${undone.description}", Toast.LENGTH_SHORT).show()
    }

    private fun showPatchListDialog() {
        val list = binary.buffer.getPatchHistory()
        if (list.isEmpty()) {
            Toast.makeText(this, "No patches applied yet", Toast.LENGTH_SHORT).show()
            return
        }
        val items = list.mapIndexed { idx, p ->
            "${idx + 1}. ${p.description}\n   +0x${p.fileOffset.toString(16).uppercase()} [${Arm64Patcher.formatHexBytes(p.newBytes)}]"
        }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Active Patches (${list.size})")
            .setItems(items) { _, i ->
                val p = list[i]
                if (p.vaddr != 0L) jumpToAddress(p.vaddr, recordHistory = true, switchToDisasm = true)
                else {
                    hexHighlightOffset = p.fileOffset
                    selectTab("HEX")
                }
            }
            .setPositiveButton("Save patched .so") { _, _ -> launchSavePatchedSo() }
            .setNeutralButton("Clear all") { _, _ ->
                binary.buffer.clearAllPatches()
                ProjectStore.saveAnnotationsForActive(this)
                updateFooterAndCursor()
                renderActiveTab()
                Toast.makeText(this, "All patches cleared", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun launchSavePatchedSo() {
        pendingExportKind = ExportKind.PATCHED_SO
        val outName = if (binary.fileName.endsWith(".so")) {
            binary.fileName.removeSuffix(".so") + "_patched.so"
        } else {
            "${binary.fileName}_patched"
        }
        exportDocLauncher.launch(outName)
    }

    // ==================== HELPERS & DIALOGS ====================

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "Copied $label: ${text.take(48)}", Toast.LENGTH_SHORT).show()
    }

    private fun promptRenameFunction(targetAddr: Long, rawName: String) {
        val et = EditText(this).apply {
            setText(ProjectStore.renames[targetAddr] ?: rawName)
            setTextColor(0xFFE6E8EC.toInt())
            typeface = Typeface.MONOSPACE
        }
        AlertDialog.Builder(this)
            .setTitle("Rename Function")
            .setView(et)
            .setPositiveButton("Save") { _, _ ->
                val newName = et.text.toString().trim()
                if (newName.isNotEmpty()) {
                    ProjectStore.recordRename(targetAddr, newName)
                    ProjectStore.saveAnnotationsForActive(this)
                    updateFooterAndCursor()
                    renderActiveTab()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptEditComment(addr: Long) {
        val et = EditText(this).apply {
            setText(ProjectStore.comments[addr] ?: "")
            setTextColor(0xFFE6E8EC.toInt())
            typeface = Typeface.MONOSPACE
        }
        AlertDialog.Builder(this)
            .setTitle("Comment @ 0x${addr.toString(16).uppercase()}")
            .setView(et)
            .setPositiveButton("Save") { _, _ ->
                val cleaned = et.text.toString().trim().ifEmpty { null }
                ProjectStore.recordComment(addr, cleaned)
                ProjectStore.saveAnnotationsForActive(this)
                renderActiveTab()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun explainInstructionAt(addr: Long) {
        val insn = binary.decodeInsnAtAddr(addr)
        if (insn == null) {
            Toast.makeText(this, "No instruction at 0x${addr.toString(16).uppercase()}", Toast.LENGTH_SHORT).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("ARM64 Reference: ${insn.mnemonic.uppercase()}")
            .setMessage(Arm64Reference.explain(insn))
            .setPositiveButton("OK", null)
            .show()
    }

    private fun showStringsInCurrentFunction() {
        val fn = currentFunc ?: binary.functions.firstOrNull()
        if (fn == null) {
            Toast.makeText(this, "No active function", Toast.LENGTH_SHORT).show()
            return
        }
        val insns = binary.decodeFunctionInsns(fn, maxInsns = 4096)
        val hits = insns.filter { it.autoComment.startsWith("\"") }
        if (hits.isEmpty()) {
            Toast.makeText(this, "No string references detected in ${ProjectStore.displayNameShort(fn.addr, fn.rawName, 32)}", Toast.LENGTH_SHORT).show()
            return
        }
        val items = hits.map { "0x${it.addr.toString(16).uppercase()}: ${it.autoComment}" }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Strings in ${ProjectStore.displayNameShort(fn.addr, fn.rawName, 32)} (${hits.size})")
            .setItems(items) { _, idx ->
                jumpToAddress(hits[idx].addr, recordHistory = true, switchToDisasm = true)
            }
            .show()
    }

    private fun showBookmarksDialog() {
        val entries = ProjectStore.bookmarks.entries.toList()
        val items = ArrayList<String>()
        val isCurrentMarked = ProjectStore.bookmarks.containsKey(currentAddr)
        items.add(if (isCurrentMarked) "✕ Remove bookmark @ 0x${currentAddr.toString(16).uppercase()}" else "★ Add bookmark @ 0x${currentAddr.toString(16).uppercase()}")
        for ((addr, label) in entries) {
            items.add("★ 0x${addr.toString(16).uppercase().padStart(8, '0')}  $label")
        }
        AlertDialog.Builder(this)
            .setTitle("Bookmarks (${entries.size})")
            .setItems(items.toTypedArray()) { _, idx ->
                if (idx == 0) {
                    if (isCurrentMarked) {
                        ProjectStore.recordBookmark(currentAddr, null)
                        ProjectStore.saveAnnotationsForActive(this)
                        updateFooterAndCursor()
                        disasmAdapter?.notifyDataSetChanged()
                        Toast.makeText(this, "Bookmark removed", Toast.LENGTH_SHORT).show()
                    } else {
                        promptAddBookmark(currentAddr)
                    }
                } else {
                    val target = entries[idx - 1].key
                    jumpToAddress(target, recordHistory = true, switchToDisasm = true)
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun promptAddBookmark(addr: Long) {
        val defaultLabel = ProjectStore.bookmarks[addr]
            ?: binary.findContainingFunc(addr)?.let { ProjectStore.displayNameShort(it.addr, it.rawName, 32) }
            ?: "loc_${addr.toString(16).uppercase()}"
        val et = EditText(this).apply {
            setText(defaultLabel)
            setTextColor(0xFFE6E8EC.toInt())
            typeface = Typeface.MONOSPACE
        }
        AlertDialog.Builder(this)
            .setTitle("Bookmark @ 0x${addr.toString(16).uppercase()}")
            .setView(et)
            .setPositiveButton("Save") { _, _ ->
                val lbl = et.text.toString().trim().ifEmpty { defaultLabel }
                ProjectStore.recordBookmark(addr, lbl)
                ProjectStore.saveAnnotationsForActive(this)
                updateFooterAndCursor()
                disasmAdapter?.notifyDataSetChanged()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showHistoryDialog() {
        if (visitedLog.isEmpty()) {
            Toast.makeText(this, "Jump history is empty", Toast.LENGTH_SHORT).show()
            return
        }
        val reversed = visitedLog.asReversed()
        val items = reversed.map { a ->
            val fn = binary.findContainingFunc(a)?.let { ProjectStore.displayNameShort(it.addr, it.rawName, 32) } ?: ""
            "0x${a.toString(16).uppercase().padStart(8, '0')}  $fn"
        }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Jump History (${reversed.size})")
            .setItems(items) { _, idx ->
                jumpToAddress(reversed[idx], recordHistory = true, switchToDisasm = true)
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun showDisplaySettingsDialog() {
        val options = arrayOf(
            "Font Size: ${ProjectStore.codeFontSizeSp.toInt()}sp  (Tap to increase +1)",
            "Font Size: ${ProjectStore.codeFontSizeSp.toInt()}sp  (Tap to decrease -1)",
            "Row Density: ${if (ProjectStore.compactMode) "Compact" else "Comfortable"}  (Toggle)",
            "Demangle C++ Symbols: ${if (ProjectStore.demangleSymbols) "ON" else "OFF"}  (Toggle)"
        )
        AlertDialog.Builder(this)
            .setTitle("Display & Ergonomics")
            .setItems(options) { _, which ->
                when (which) {
                    0 -> ProjectStore.codeFontSizeSp = (ProjectStore.codeFontSizeSp + 1f).coerceAtMost(18f)
                    1 -> ProjectStore.codeFontSizeSp = (ProjectStore.codeFontSizeSp - 1f).coerceAtLeast(10f)
                    2 -> ProjectStore.compactMode = !ProjectStore.compactMode
                    3 -> ProjectStore.demangleSymbols = !ProjectStore.demangleSymbols
                }
                ProjectStore.saveUiPrefs(this)
                updateFooterAndCursor()
                renderActiveTab()
            }
            .setNegativeButton("Done", null)
            .show()
    }

    private fun showJumpDialog() {
        val input = EditText(this).apply {
            hint = "0x3AD878, base+0x28, loc_..., or symbol"
            setTextColor(0xFFE6E8EC.toInt())
            setHintTextColor(0xFF8E95A2.toInt())
            typeface = Typeface.MONOSPACE
        }
        AlertDialog.Builder(this)
            .setTitle("Jump to Address or Symbol")
            .setView(input)
            .setPositiveButton("Go") { _, _ ->
                val raw = input.text.toString().trim()
                val parsedAddr = parseJumpExpression(raw)
                if (parsedAddr != null) {
                    val clean = BinaryAnalytics.untagArm64Pointer(parsedAddr)
                    jumpToAddress(clean, recordHistory = true, switchToDisasm = true)
                } else {
                    val fn = binary.functions.firstOrNull {
                        val disp = ProjectStore.displayName(it.addr, it.rawName)
                        disp.equals(raw, ignoreCase = true) ||
                            it.rawName.equals(raw, ignoreCase = true) ||
                            disp.contains(raw, ignoreCase = true)
                    }
                    if (fn != null) {
                        jumpToAddress(fn.addr, recordHistory = true, switchToDisasm = true)
                    } else {
                        Toast.makeText(this, "Address or symbol not found", Toast.LENGTH_SHORT).show()
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun parseJumpExpression(raw: String): Long? {
        fun parseHexTok(tok: String): Long? {
            val s = tok.trim()
                .removePrefix("0x").removePrefix("0X")
                .removePrefix("loc_").removePrefix("LOC_")
                .removePrefix("sub_").removePrefix("SUB_")
            return s.toLongOrNull(16)
        }
        if (raw.contains("+")) {
            val parts = raw.split("+", limit = 2)
            val a = parseHexTok(parts[0]) ?: return null
            val b = parseHexTok(parts[1]) ?: return null
            return a + b
        }
        return parseHexTok(raw)
    }

    private fun promptAssembleInstruction(addr: Long) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 20, 36, 8)
        }
        val et = EditText(this).apply {
            hint = "e.g. mov x0, #1 | b 0x1234 | nop | ret"
            setTextColor(0xFFE6E8EC.toInt())
            setHintTextColor(0xFF7D8590.toInt())
            typeface = Typeface.MONOSPACE
            isSingleLine = true
        }
        val preview = TextView(this).apply {
            text = "Supported: nop, ret, brk, b, bl, b.<cond>, cbz/cbnz, mov, add, sub"
            setTextColor(0xFF98C379.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setPadding(0, 12, 0, 4)
        }
        val resolveSym: (String) -> Long? = { sym ->
            binary.functions.firstOrNull {
                it.rawName.equals(sym, ignoreCase = true) ||
                    ProjectStore.displayName(it.addr, it.rawName).equals(sym, ignoreCase = true)
            }?.addr
        }
        et.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val txt = s?.toString()?.trim().orEmpty()
                if (txt.isEmpty()) {
                    preview.setTextColor(0xFF8E95A2.toInt())
                    preview.text = "Enter an ARM64 instruction..."
                    return
                }
                try {
                    val (bytes, _) = Arm64Patcher.assembleInstruction(txt, addr, resolveSym)
                    preview.setTextColor(0xFF98C379.toInt())
                    preview.text = "Hex: ${Arm64Patcher.formatHexBytes(bytes)}"
                } catch (e: Exception) {
                    preview.setTextColor(0xFFE06C75.toInt())
                    preview.text = e.message ?: "Invalid syntax"
                }
            }
        })
        box.addView(et)
        box.addView(preview)
        AlertDialog.Builder(this)
            .setTitle("Assemble ARM64 @ 0x${addr.toString(16).uppercase()}")
            .setView(box)
            .setPositiveButton("Apply") { _, _ ->
                try {
                    val (bytes, desc) = Arm64Patcher.assembleInstruction(et.text.toString(), addr, resolveSym)
                    applyCodePatch(addr, bytes, "$desc @ 0x${addr.toString(16).uppercase()}")
                } catch (e: Exception) {
                    Toast.makeText(this, "Assemble error: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun loadBundledIl2CppMetadata(apkPath: String, entryName: String) {
        val dlg = AlertDialog.Builder(this)
            .setTitle("Loading Bundled Metadata")
            .setMessage("Extracting $entryName...")
            .setCancelable(false)
            .show()
        startBinaryTask { binary ->
            try {
                val outFile = ProjectStore.makeCacheFile(this, "bundled_global_metadata.dat")
                ApkHelper.extractSoFromApkPathToFile(apkPath, entryName, outFile)
                ProjectStore.activeIl2Cpp = Il2CppParser.parseFile(outFile)
                postBinaryResult(binary) {
                    dlg.dismiss()
                    val data = ProjectStore.activeIl2Cpp
                    appendLog("Loaded bundled IL2CPP v${data?.version}: ${data?.classes?.size} classes, ${data?.methods?.size} methods")
                    if (activeTab == "IL2CPP") renderActiveTab()
                }
            } catch (e: Throwable) {
                postBinaryResult(binary) {
                    dlg.dismiss()
                    Toast.makeText(this, "Bundled metadata error: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun linkIl2CppCodeGenModules(data: Il2CppData) {
        val dlg = AlertDialog.Builder(this)
            .setTitle("Linking IL2CPP Modules")
            .setMessage("Scanning .data.rel.ro for CodeGenModule pointers...")
            .setCancelable(false)
            .show()
        startBinaryTask { binary ->
            try {
                val (modulesFound, mapped) = Il2CppParser.linkCodeGenModules(binary, data)
                var applied = 0
                for ((rva, label) in mapped) {
                    if (!ProjectStore.renames.containsKey(rva)) {
                        ProjectStore.renames[rva] = label
                        applied++
                    }
                }
                if (applied > 0) ProjectStore.saveAnnotationsForActive(this)
                postBinaryResult(binary) {
                    dlg.dismiss()
                    val msg = if (modulesFound > 0) {
                        "Linked $modulesFound CodeGenModule(s): applied $applied method symbol(s)."
                    } else {
                        "No unencrypted CodeGenModule tables matched in .data.rel.ro."
                    }
                    appendLog(msg)
                    updateFooterAndCursor()
                    disasmAdapter?.notifyDataSetChanged()
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }
            } catch (e: Throwable) {
                postBinaryResult(binary) {
                    dlg.dismiss()
                    Toast.makeText(this, "Link error: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun showAuditDialog() {
        val dlg = AlertDialog.Builder(this)
            .setTitle("Running Static Audit")
            .setMessage("Auditing 16 KB alignment, crypto primitives, JNI tables, and runtime signals...")
            .setCancelable(false)
            .show()
        startBinaryTask { binary ->
            val secHits = BinaryAnalytics.scanSecurityAndDebugSignals(binary)
            val cryptoHits = BinaryAnalytics.scanCryptoPrimitives(binary, maxHits = 40)
            val jniHits = BinaryAnalytics.findJniMethods(binary, ProjectStore.renames).take(40)
            val rttiHits = BinaryAnalytics.scanItaniumRttiVtables(binary, maxHits = 40)
            val rows = ArrayList<Pair<String, Long>>()
            currentFunc?.let { fn ->
                val safety = Arm64Patcher.inspectPrologueSafety(binary, fn)
                rows.add("[PROLOGUE] ${ProjectStore.displayNameShort(fn.addr, fn.rawName, 24)}\n  $safety" to fn.addr)
            }
            for (h in secHits) {
                rows.add("[${h.category}] ${h.title}\n  ${h.detail}" to h.addr)
            }
            for (h in cryptoHits) {
                rows.add("[CRYPTO] ${h.title}\n  ${h.detail}" to h.addr)
            }
            for (j in jniHits) {
                rows.add("[JNI:${j.kind}] ${j.javaClass}.${j.javaMethod}\n  0x${j.addr.toString(16).uppercase()}" to j.addr)
            }
            for (v in rttiHits) {
                rows.add("[RTTI] ${v.className} (${v.slotCount} virtual slots)\n  vtable @ 0x${v.vtableAddr.toString(16).uppercase()} -> fn0 0x${v.firstVirtualFn.toString(16).uppercase()}" to v.firstVirtualFn)
            }
            postBinaryResult(binary) {
                dlg.dismiss()
                if (rows.isEmpty()) {
                    Toast.makeText(this, "Audit finished with 0 findings.", Toast.LENGTH_SHORT).show()
                    return@postBinaryResult
                }
                AlertDialog.Builder(this)
                    .setTitle("Binary Audit (${rows.size} findings)")
                    .setItems(rows.map { it.first }.toTypedArray()) { _, idx ->
                        val target = rows[idx].second
                        if (target > 0L) {
                            jumpToAddress(target, recordHistory = true, switchToDisasm = true)
                        }
                    }
                    .setNegativeButton("Close", null)
                    .show()
            }
        }
    }

    private fun showExportMenu(anchor: View) {
        val popup = PopupMenu(this, anchor)
        popup.menu.add(0, 1, 0, "Save patched .so (${binary.buffer.patchCount} patches)")
        popup.menu.add(0, 2, 1, "View / Undo patches (${binary.buffer.patchCount})")
        popup.menu.add(0, 3, 2, "Compare Versions (port names from old .so)...")
        popup.menu.add(0, 4, 3, "Save .lst (full disassembly)")
        popup.menu.add(0, 5, 4, "Save .c (pseudocode, whole library)")
        popup.menu.add(0, 6, 5, "Save .c (current function only)")
        popup.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                1 -> launchSavePatchedSo()
                2 -> showPatchListDialog()
                3 -> compareOldBinaryLauncher.launch(arrayOf("*/*"))
                4 -> {
                    pendingExportKind = ExportKind.FULL_LST
                    exportDocLauncher.launch("${binary.fileName}.lst")
                }
                5 -> {
                    pendingExportKind = ExportKind.ALL_C
                    exportDocLauncher.launch("${binary.fileName}.c")
                }
                6 -> {
                    val fn = currentFunc ?: binary.functions.firstOrNull()
                    if (fn != null) {
                        pendingExportKind = ExportKind.FUNC_C
                        val fnName = ProjectStore.renames[fn.addr] ?: fn.rawName
                        exportDocLauncher.launch("${fnName}.c")
                    }
                }
            }
            true
        }
        popup.show()
    }

    private fun showHelpDialog() {
        AlertDialog.Builder(this)
            .setTitle("DroidLens v1.4.2 Quick Guide")
            .setMessage(
                "• Ultra-fast zero-alloc .lst streaming export (256 KB direct-byte pipeline) with non-blocking bottom % / MB/s / ETA progress bar and Cancel button.\n" +
                    "• Fixed ARM64 MOV/ORR vs STNP decoding, added section-prefixed big-endian .lst output with ADRP off_/[off_] comments, and full multi-section il2cpp function discovery.\n" +
                    "• Crash-safe SQLite WAL project database for renames, comments, bookmarks, notes, and patches, plus Diaphora-style Small Primes Product (SPP) version diffing.\n" +
                    "• Tap Audit for Android 15 16 KB alignment, RELRO overlap, ARMv8 crypto/S-Box, JNI tables, and Itanium C++ RTTI vtables.\n" +
                    "• Long-press any instruction for Xrefs, Rename, Comment, Bookmark, Undo/Redo, Branch Invert, ARM64 Mini-Assembler (including 12B PIE 'trampoline <addr>'), and self-verified unique AOB signatures."
            )
            .setPositiveButton("OK", null)
            .show()
    }

    private fun appendLog(msg: String) {
        ProjectStore.scriptOutputLog = if (ProjectStore.scriptOutputLog.isEmpty()) msg else "${ProjectStore.scriptOutputLog}\n$msg"
        outputConsole.text = ProjectStore.scriptOutputLog
    }

    private fun makeMiniBtn(label: String, color: Int = 0xFF9EA5B1.toInt(), onClick: () -> Unit): TextView {
        return TextView(this).apply {
            text = label
            setTextColor(color)
            typeface = Typeface.MONOSPACE
            textSize = 13f
            setPadding(12, 8, 12, 8)
            setOnClickListener { onClick() }
        }
    }

    private fun makeFilterEdit(hintText: String): EditText {
        return EditText(this).apply {
            hint = hintText
            setTextColor(0xFFE6E8EC.toInt())
            setHintTextColor(0xFF6B7380.toInt())
            setBackgroundColor(0xFF1B1E23.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 13.5f
            setPadding(22, 16, 22, 16)
            isSingleLine = true
        }
    }

    private fun makeSimpleListRecycler(lines: List<String>, onClickIdx: (Int) -> Unit): RecyclerView {
        return RecyclerView(this).apply {
            layoutManager = LinearLayoutManager(this@WorkspaceActivity)
            setBackgroundColor(0xFF121417.toInt())
            itemAnimator = null
            adapter = object : RecyclerView.Adapter<RecyclerView.ViewHolder>() {
                override fun getItemCount(): Int = lines.size
                override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
                    val tv = TextView(parent.context).apply {
                        setTextColor(0xFFDADEE5.toInt())
                        typeface = Typeface.MONOSPACE
                        textSize = codeTextSize()
                        setPadding(22, listPadV(), 22, listPadV())
                    }
                    return object : RecyclerView.ViewHolder(tv) {}
                }

                override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
                    val tv = holder.itemView as TextView
                    tv.text = lines[position]
                    tv.setOnClickListener { onClickIdx(position) }
                }
            }
        }
    }
}
