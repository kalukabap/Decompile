package com.droidlens.app

import android.app.AlertDialog
import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var backToOpenBtn: TextView
    private lateinit var recentListContainer: LinearLayout

    private val filePickerLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@registerForActivityResult
        handlePickedBinaryUri(uri)
    }

    private val metadataPickerLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@registerForActivityResult
        handlePickedMetadataUri(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProjectStore.loadUiPrefs(this)

        val root = ScrollView(this).apply {
            setBackgroundColor(0xFF121417.toInt())
            fitsSystemWindows = true
        }
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 44, 36, 48)
        }

        val title = TextView(this).apply {
            text = "DroidLens"
            setTextColor(0xFF2997FF.toInt())
            textSize = 30f
            typeface = Typeface.MONOSPACE
        }
        val subtitle = TextView(this).apply {
            text = "v1.4.2 · 64-bit ARM64 disassembler, decompiler & IL2CPP studio"
            setTextColor(0xFF8E95A2.toInt())
            textSize = 13.5f
            typeface = Typeface.MONOSPACE
            setPadding(0, 8, 0, 28)
        }
        col.addView(title)
        col.addView(subtitle)

        backToOpenBtn = makeMenuButton("‹  Back to the open library") {
            startActivity(Intent(this, WorkspaceActivity::class.java))
        }.also { col.addView(it) }

        col.addView(makeMenuButton("▶  Installed apps...") { showInstalledAppsPicker() })
        col.addView(makeMenuButton("▶  File (.so / ELF / APK)...") {
            filePickerLauncher.launch(arrayOf("*/*"))
        })
        col.addView(makeMenuButton("▶  Load global-metadata.dat...") {
            metadataPickerLauncher.launch(arrayOf("*/*"))
        })
        col.addView(makeMenuButton("▶  Python script...") {
            if (ProjectStore.activeBinary == null) {
                loadSampleBinary(openWorkspace = false)
            }
            startActivity(Intent(this, ScriptActivity::class.java))
        })
        col.addView(makeMenuButton("▶  Sample library (libmain.so)") {
            loadSampleBinary(openWorkspace = true)
        })

        // Recent section
        val recentHdrRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, 32, 0, 12)
        }
        val recentTitle = TextView(this).apply {
            text = "Recent"
            setTextColor(0xFFE6E8EC.toInt())
            textSize = 15f
            typeface = Typeface.MONOSPACE
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val clearBtn = TextView(this).apply {
            text = "Clear"
            setTextColor(0xFF2997FF.toInt())
            textSize = 14f
            typeface = Typeface.MONOSPACE
            setPadding(16, 4, 8, 4)
            setOnClickListener {
                ProjectStore.clearRecents(this@MainActivity)
                refreshRecents()
            }
        }
        recentHdrRow.addView(recentTitle)
        recentHdrRow.addView(clearBtn)
        col.addView(recentHdrRow)

        val divider = View(this).apply {
            setBackgroundColor(0xFF2E333B.toInt())
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 2)
        }
        col.addView(divider)

        recentListContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, 14, 0, 16)
        }
        col.addView(recentListContainer)

        root.addView(col)
        setContentView(root)
    }

    override fun onResume() {
        super.onResume()
        backToOpenBtn.visibility = if (ProjectStore.activeBinary != null) View.VISIBLE else View.GONE
        refreshRecents()
    }

    private fun makeMenuButton(label: String, onClick: () -> Unit): TextView {
        return TextView(this).apply {
            text = label
            setTextColor(0xFFE6E8EC.toInt())
            setBackgroundColor(0xFF1E2228.toInt())
            textSize = 15f
            typeface = Typeface.MONOSPACE
            setPadding(28, 28, 28, 28)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = 14
            }
            setOnClickListener { onClick() }
        }
    }

    private fun refreshRecents() {
        recentListContainer.removeAllViews()
        val recents = ProjectStore.getRecents(this)
        if (recents.isEmpty()) {
            val empty = TextView(this).apply {
                text = "No recent binaries yet. Open a .so / ELF / APK or try the sample library."
                setTextColor(0xFF8E95A2.toInt())
                textSize = 13f
                typeface = Typeface.MONOSPACE
                setPadding(0, 16, 0, 16)
            }
            recentListContainer.addView(empty)
            return
        }

        val fmt = SimpleDateFormat("MMM dd, yyyy h:mm a", Locale.US)
        for (item in recents) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(8, 16, 8, 16)
                setOnClickListener { openRecent(item) }
            }
            val nameTv = TextView(this).apply {
                text = item.name
                setTextColor(0xFFE5C07B.toInt())
                textSize = 15f
                typeface = Typeface.MONOSPACE
            }
            val metaTv = TextView(this).apply {
                val f = File(item.pathOrUri)
                val sz = if (f.exists()) "  ·  ${ApkHelper.formatSize(f.length())}" else ""
                text = "${item.sourceKind}$sz  ·  ${fmt.format(Date(item.timestampMs))}"
                setTextColor(0xFF8E95A2.toInt())
                textSize = 12.5f
                typeface = Typeface.MONOSPACE
                setPadding(0, 4, 0, 0)
            }
            row.addView(nameTv)
            row.addView(metaTv)
            recentListContainer.addView(row)
        }
    }

    private fun openRecent(item: RecentItem) {
        if (item.sourceKind == "sample") {
            loadSampleBinary(openWorkspace = true)
            return
        }
        val f = File(item.pathOrUri)
        if (!f.exists()) {
            Toast.makeText(this, "Cached file no longer exists", Toast.LENGTH_SHORT).show()
            return
        }
        if (item.sourceKind == "apk-mmap" && item.entryPath.isNotEmpty()) {
            val slice = ApkHelper.findStoredEntryDataOffset(item.pathOrUri, item.entryPath)
            if (slice != null) {
                val msgTv = makeProgressTextView("Zero-copy mapping ${item.name}...")
                val progress = AlertDialog.Builder(this)
                    .setTitle("Analyzing ${item.name}")
                    .setView(msgTv)
                    .setCancelable(false)
                    .show()
                Thread {
                    try {
                        val parsed = ElfParser.parseFileSlice(item.name, f, slice.dataOffset, slice.sizeBytes) { stage ->
                            runOnUiThread { msgTv.text = stage }
                        }
                        ProjectStore.bundledMetadataApkHint = ApkHelper.findBundledMetadataEntry(listOf(item.pathOrUri))
                        ProjectStore.setActiveBinary(parsed)
                        ProjectStore.loadAnnotationsForActive(this)
                        ProjectStore.scriptOutputLog = buildAnalysisLog(parsed)
                        runOnUiThread {
                            progress.dismiss()
                            startActivity(Intent(this, WorkspaceActivity::class.java))
                        }
                    } catch (e: Throwable) {
                        runOnUiThread {
                            progress.dismiss()
                            Toast.makeText(this, "ELF parse failed: ${e.message}", Toast.LENGTH_LONG).show()
                        }
                    }
                }.start()
                return
            }
        }
        loadElfFile(item.name, f, item.sourceKind, item.entryPath)
    }

    private fun loadSampleBinary(openWorkspace: Boolean) {
        val bytes = SampleBinary.buildSampleSo()
        val parsed = ElfParser.parse("libmain.so", bytes)
        ProjectStore.setActiveBinary(parsed)
        ProjectStore.loadAnnotationsForActive(this)
        ProjectStore.addRecent(
            this,
            RecentItem("libmain.so", "sample", "", "", System.currentTimeMillis())
        )
        ProjectStore.scriptOutputLog = buildAnalysisLog(parsed)
        if (openWorkspace) {
            startActivity(Intent(this, WorkspaceActivity::class.java))
        }
    }

    private fun handlePickedBinaryUri(uri: Uri) {
        val displayName = queryFileName(uri) ?: "library.so"
        if (displayName.endsWith(".apk", ignoreCase = true) || displayName.endsWith(".zip", ignoreCase = true)) {
            val scanDlg = AlertDialog.Builder(this)
                .setTitle("Scanning $displayName")
                .setMessage("Listing 64-bit arm64-v8a .so libraries...")
                .setCancelable(false)
                .show()
            Thread {
                try {
                    val entries = contentResolver.openInputStream(uri)?.use { ApkHelper.listSoEntriesInApkStream(it) }.orEmpty()
                    runOnUiThread {
                        scanDlg.dismiss()
                        if (entries.isEmpty()) {
                            Toast.makeText(this, "No .so libraries found inside $displayName", Toast.LENGTH_LONG).show()
                        } else {
                            AlertDialog.Builder(this)
                                .setTitle("Select native library in $displayName")
                                .setItems(entries.toTypedArray()) { _, idx ->
                                    val chosen = entries[idx]
                                    val libName = chosen.substringAfterLast('/')
                                    val msgTv = makeProgressTextView("Extracting $libName from APK...")
                                    val dlg = AlertDialog.Builder(this)
                                        .setTitle("Opening $libName")
                                        .setView(msgTv)
                                        .setCancelable(false)
                                        .show()
                                    Thread {
                                        try {
                                            val cacheFile = ProjectStore.makeCacheFile(this, libName)
                                            contentResolver.openInputStream(uri)?.use { ins ->
                                                ApkHelper.extractSoFromApkStreamToFile(ins, chosen, cacheFile) { mb ->
                                                    runOnUiThread { msgTv.text = "Extracting $libName... ${mb} MB copied" }
                                                }
                                            } ?: error("Cannot open APK stream")
                                            runOnUiThread { dlg.dismiss(); loadElfFile(libName, cacheFile, "apk", chosen) }
                                        } catch (e: Throwable) {
                                            runOnUiThread {
                                                dlg.dismiss()
                                                Toast.makeText(this, "Extract failed: ${e.message}", Toast.LENGTH_LONG).show()
                                            }
                                        }
                                    }.start()
                                }
                                .show()
                        }
                    }
                } catch (e: Throwable) {
                    runOnUiThread {
                        scanDlg.dismiss()
                        Toast.makeText(this, "APK error: ${e.message}", Toast.LENGTH_LONG).show()
                    }
                }
            }.start()
            return
        }

        // Stream picked .so directly to cache file in 64 KB chunks (never readBytes() on Java heap!)
        val msgTv = makeProgressTextView("Streaming $displayName to local cache...")
        val copyDlg = AlertDialog.Builder(this)
            .setTitle("Importing $displayName")
            .setView(msgTv)
            .setCancelable(false)
            .show()

        Thread {
            try {
                val cacheFile = contentResolver.openInputStream(uri)?.use { ins ->
                    ProjectStore.streamToCacheFile(this, displayName, ins) { mb ->
                        runOnUiThread { msgTv.text = "Importing $displayName... ${mb} MB copied" }
                    }
                } ?: error("Could not open selected file")
                runOnUiThread {
                    copyDlg.dismiss()
                    loadElfFile(displayName, cacheFile, "file", "")
                }
            } catch (e: Throwable) {
                runOnUiThread {
                    copyDlg.dismiss()
                    Toast.makeText(this, "Import error: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }.start()
    }

    private fun handlePickedMetadataUri(uri: Uri) {
        val displayName = queryFileName(uri) ?: "global-metadata.dat"
        val msgTv = makeProgressTextView("Streaming $displayName...")
        val dlg = AlertDialog.Builder(this)
            .setTitle("Loading IL2CPP Metadata")
            .setView(msgTv)
            .setCancelable(false)
            .show()

        Thread {
            try {
                val cacheFile = contentResolver.openInputStream(uri)?.use { ins ->
                    ProjectStore.streamToCacheFile(this, "il2cpp_$displayName", ins) { mb ->
                        runOnUiThread { msgTv.text = "Copying metadata... ${mb} MB" }
                    }
                } ?: error("Could not read metadata file")
                runOnUiThread { msgTv.text = "Parsing IL2CPP classes & methods..." }
                val parsed = Il2CppParser.parseFile(cacheFile)
                ProjectStore.activeIl2Cpp = parsed
                runOnUiThread {
                    dlg.dismiss()
                    Toast.makeText(
                        this,
                        "Loaded IL2CPP v${parsed.version}: ${parsed.classes.size} classes, ${parsed.methods.size} methods",
                        Toast.LENGTH_LONG
                    ).show()
                }
            } catch (e: Throwable) {
                runOnUiThread {
                    dlg.dismiss()
                    Toast.makeText(this, "Metadata error: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }.start()
    }

    private fun showInstalledAppsPicker() {
        startActivity(Intent(this, InstalledAppsActivity::class.java))
    }

    private fun loadElfFile(
        fileName: String,
        file: File,
        sourceKind: String,
        entryPath: String,
        openWorkspace: Boolean = true
    ) {
        val msgTv = makeProgressTextView("Opening $fileName (${ApkHelper.formatSize(file.length())})...")
        val progress = AlertDialog.Builder(this)
            .setTitle("Analyzing $fileName")
            .setView(msgTv)
            .setCancelable(false)
            .show()

        Thread {
            try {
                val parsed = ElfParser.parseFile(fileName, file) { stage ->
                    runOnUiThread { msgTv.text = stage }
                }
                ProjectStore.bundledMetadataApkHint = null
                ProjectStore.setActiveBinary(parsed)
                ProjectStore.loadAnnotationsForActive(this)
                ProjectStore.addRecent(
                    this,
                    RecentItem(
                        name = fileName,
                        sourceKind = sourceKind,
                        pathOrUri = file.absolutePath,
                        entryPath = entryPath,
                        timestampMs = System.currentTimeMillis()
                    )
                )
                ProjectStore.scriptOutputLog = buildAnalysisLog(parsed)
                runOnUiThread {
                    progress.dismiss()
                    if (openWorkspace) {
                        startActivity(Intent(this, WorkspaceActivity::class.java))
                    }
                }
            } catch (e: Throwable) {
                runOnUiThread {
                    progress.dismiss()
                    Toast.makeText(this, "ELF parse failed: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }.start()
    }

    private fun buildAnalysisLog(parsed: LoadedBinary): String {
        val secStr = "%.3f".format(parsed.analysisMs / 1000.0)
        val extras = ArrayList<String>()
        if (parsed.isZeroCopyMapped) extras.add("zero-copy mmap")
        if (parsed.ehFrameFuncCount > 0) extras.add("EH_FRAME: ${parsed.ehFrameFuncCount}")
        if (parsed.relrCount > 0) extras.add("RELR: ${parsed.relrCount}")
        if (parsed.isFlutterDartAot) extras.add("Flutter/Dart AOT")
        if (parsed.goFuncCount > 0) extras.add("Go funcs: ${parsed.goFuncCount}")
        val extraLine = if (extras.isNotEmpty()) "\n" + extras.joinToString("  |  ") else ""
        return "Strings: ${parsed.strings.size}  |  C++ classes: ${parsed.cppClassCount}  |  Functions: ${parsed.functions.size}" +
            extraLine +
            "\nThe initial autoanalysis has been finished (${secStr}s)"
    }

    private fun makeProgressTextView(initialText: String): TextView = TextView(this).apply {
        text = initialText
        setTextColor(0xFFDADEE5.toInt())
        typeface = Typeface.MONOSPACE
        textSize = 13f
        setPadding(48, 32, 48, 32)
    }

    private fun queryFileName(uri: Uri): String? {
        contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) {
                return cursor.getString(idx)
            }
        }
        return uri.lastPathSegment
    }
}
