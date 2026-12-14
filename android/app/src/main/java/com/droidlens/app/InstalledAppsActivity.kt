package com.droidlens.app

import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView

class InstalledAppsActivity : AppCompatActivity() {

    private var allApps: List<InstalledAppEntry> = emptyList()
    private var filteredApps: List<InstalledAppEntry> = emptyList()

    private lateinit var statusView: TextView
    private lateinit var searchInput: EditText
    private lateinit var recyclerView: RecyclerView
    private lateinit var layoutManager: LinearLayoutManager
    private lateinit var adapter: AppsAdapter
    private lateinit var refreshBtn: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFF121417.toInt())
            fitsSystemWindows = true
        }

        // Top bar: "< Back   Installed apps     ↻ Refresh"
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(0xFF1C2026.toInt())
            setPadding(20, 24, 20, 20)
            gravity = Gravity.CENTER_VERTICAL
        }
        val backBtn = TextView(this).apply {
            text = "‹  Back"
            setTextColor(0xFFE6E8EC.toInt())
            textSize = 15.5f
            typeface = Typeface.MONOSPACE
            setPadding(8, 8, 24, 8)
            setOnClickListener { finish() }
        }
        val titleTv = TextView(this).apply {
            text = "Installed apps"
            setTextColor(0xFFE5C07B.toInt())
            textSize = 18f
            typeface = Typeface.MONOSPACE
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        refreshBtn = TextView(this).apply {
            text = "↻ Refresh"
            setTextColor(0xFF2997FF.toInt())
            textSize = 13.5f
            typeface = Typeface.MONOSPACE
            setPadding(16, 10, 8, 10)
            setOnClickListener { loadApps(forceRefresh = true) }
        }
        topBar.addView(backBtn)
        topBar.addView(titleTv)
        topBar.addView(refreshBtn)
        root.addView(topBar)

        // Live search box (preserves query across returns!)
        searchInput = EditText(this).apply {
            hint = "search apps or package..."
            setText(ApkHelper.lastSearchQuery)
            setTextColor(0xFFE6E8EC.toInt())
            setHintTextColor(0xFF7D8590.toInt())
            setBackgroundColor(0xFF1A1D22.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 15f
            setPadding(28, 20, 28, 20)
            isSingleLine = true
        }
        searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                ApkHelper.lastSearchQuery = s?.toString().orEmpty()
                applyFilter()
            }
        })
        root.addView(searchInput)

        statusView = TextView(this).apply {
            setTextColor(0xFF8E95A2.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 13f
            setPadding(28, 16, 28, 16)
        }
        root.addView(statusView)

        layoutManager = LinearLayoutManager(this)
        recyclerView = RecyclerView(this).apply {
            layoutManager = this@InstalledAppsActivity.layoutManager
            itemAnimator = null
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        }
        adapter = AppsAdapter()
        recyclerView.adapter = adapter
        root.addView(recyclerView)

        setContentView(root)
        loadApps(forceRefresh = false)
    }

    override fun onPause() {
        super.onPause()
        ApkHelper.lastScrollPosition = layoutManager.findFirstVisibleItemPosition().coerceAtLeast(0)
    }

    private fun loadApps(forceRefresh: Boolean) {
        val cached = if (!forceRefresh) ApkHelper.cachedInstalledApps else null
        if (cached != null) {
            allApps = cached
            applyFilter()
            statusView.visibility = if (cached.isEmpty()) View.VISIBLE else View.GONE
            if (ApkHelper.lastScrollPosition in filteredApps.indices) {
                layoutManager.scrollToPositionWithOffset(ApkHelper.lastScrollPosition, 0)
            }
            return
        }

        statusView.visibility = View.VISIBLE
        statusView.text = "Scanning installed apps for 64-bit arm64-v8a .so libraries..."
        refreshBtn.isEnabled = false
        Thread {
            val scanned = ApkHelper.listInstalledAppsWithNativeLibs(this, forceRefresh = forceRefresh)
            runOnUiThread {
                refreshBtn.isEnabled = true
                allApps = scanned
                applyFilter()
                statusView.visibility = if (scanned.isEmpty()) View.VISIBLE else View.GONE
                if (scanned.isEmpty()) {
                    statusView.text = "No readable apps with 64-bit arm64-v8a .so libraries found."
                }
            }
        }.start()
    }

    private fun applyFilter() {
        val q = ApkHelper.lastSearchQuery.trim().lowercase()
        filteredApps = if (q.isEmpty()) {
            allApps
        } else {
            allApps.filter {
                it.appName.lowercase().contains(q) || it.packageName.lowercase().contains(q)
            }
        }
        adapter.notifyDataSetChanged()
    }

    private fun openAppLibraries(entry: InstalledAppEntry) {
        val entries = ApkHelper.listSoEntriesInApkFiles(entry.apkPaths)
        if (entries.isEmpty()) {
            Toast.makeText(this, "No readable .so files in ${entry.appName}", Toast.LENGTH_SHORT).show()
            return
        }
        val labels = entries.map { info ->
            val shortName = info.entryName.substringAfterLast('/')
            val sz = ApkHelper.formatSize(info.sizeBytes)
            if (sz.isNotEmpty()) "$shortName  ($sz)\n${info.entryName}" else info.entryName
        }.toTypedArray()

        AlertDialog.Builder(this)
            .setTitle("${entry.appName} (${entries.size} libs)")
            .setItems(labels) { _, idx ->
                val chosen = entries[idx]
                val soName = chosen.entryName.substringAfterLast('/')
                val loadingMsg = TextView(this).apply {
                    text = "Extracting $soName (${ApkHelper.formatSize(chosen.sizeBytes)})..."
                    setTextColor(0xFFDADEE5.toInt())
                    typeface = Typeface.MONOSPACE
                    textSize = 13f
                    setPadding(48, 32, 48, 32)
                }
                val loading = AlertDialog.Builder(this)
                    .setTitle("Opening $soName")
                    .setView(loadingMsg)
                    .setCancelable(false)
                    .show()

                Thread {
                    try {
                        val storedSlice = ApkHelper.findStoredEntryDataOffset(chosen.apkPath, chosen.entryName)
                        val recentPath: String
                        val parsed: LoadedBinary
                        if (storedSlice != null) {
                            runOnUiThread { loadingMsg.text = "Zero-copy mapping $soName directly from APK..." }
                            parsed = ElfParser.parseFileSlice(
                                fileName = soName,
                                file = java.io.File(storedSlice.apkPath),
                                sliceOffset = storedSlice.dataOffset,
                                sliceLength = storedSlice.sizeBytes
                            ) { stage ->
                                runOnUiThread { loadingMsg.text = stage }
                            }
                            recentPath = storedSlice.apkPath
                        } else {
                            val cacheFile = ProjectStore.makeCacheFile(this, "${entry.packageName}_$soName")
                            ApkHelper.extractSoFromApkPathToFile(chosen.apkPath, chosen.entryName, cacheFile) { mb ->
                                runOnUiThread { loadingMsg.text = "Extracting $soName... ${mb} MB copied" }
                            }
                            parsed = ElfParser.parseFile(soName, cacheFile) { stage ->
                                runOnUiThread { loadingMsg.text = stage }
                            }
                            recentPath = cacheFile.absolutePath
                        }
                        ProjectStore.bundledMetadataApkHint = ApkHelper.findBundledMetadataEntry(entry.apkPaths)
                        ProjectStore.setActiveBinary(parsed)
                        ProjectStore.loadAnnotationsForActive(this)
                        ProjectStore.addRecent(
                            this,
                            RecentItem(
                                name = soName,
                                sourceKind = if (storedSlice != null) "apk-mmap" else "apk",
                                pathOrUri = recentPath,
                                entryPath = chosen.entryName,
                                timestampMs = System.currentTimeMillis()
                            )
                        )
                        ProjectStore.scriptOutputLog = buildAnalysisLog(parsed)
                        runOnUiThread {
                            loading.dismiss()
                            // Keep InstalledAppsActivity in back stack so Back returns instantly with 0ms reload!
                            startActivity(Intent(this, WorkspaceActivity::class.java))
                        }
                    } catch (e: Throwable) {
                        runOnUiThread {
                            loading.dismiss()
                            Toast.makeText(this, "Failed: ${e.message}", Toast.LENGTH_LONG).show()
                        }
                    }
                }.start()
            }
            .show()
    }

    private fun buildAnalysisLog(parsed: LoadedBinary): String {
        val secStr = "%.3f".format(parsed.analysisMs / 1000.0)
        val extras = ArrayList<String>()
        if (parsed.isZeroCopyMapped) extras.add("zero-copy mmap")
        if (parsed.ehFrameFuncCount > 0) extras.add("EH_FRAME: ${parsed.ehFrameFuncCount}")
        if (parsed.relrCount > 0) extras.add("RELR: ${parsed.relrCount}")
        if (parsed.isFlutterDartAot) extras.add("Flutter/Dart AOT")
        if (parsed.goFuncCount > 0) extras.add("Go funcs: ${parsed.goFuncCount}")
        if (!parsed.has16KbPageCompat) extras.add("4KB-aligned")
        val extraLine = if (extras.isNotEmpty()) "\n" + extras.joinToString("  |  ") else ""
        return "Strings: ${parsed.strings.size}  |  C++ classes: ${parsed.cppClassCount}  |  Functions: ${parsed.functions.size}" +
            extraLine +
            "\nThe initial autoanalysis has been finished (${secStr}s)"
    }

    private inner class AppsAdapter : RecyclerView.Adapter<AppsAdapter.VH>() {

        inner class VH(
            val container: LinearLayout,
            val icon: ImageView,
            val nameTv: TextView,
            val pkgTv: TextView,
            val libsTv: TextView
        ) : RecyclerView.ViewHolder(container)

        override fun getItemCount(): Int = filteredApps.size

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val row = LinearLayout(parent.context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(24, 18, 24, 18)
                setBackgroundColor(0xFF15181C.toInt())
                layoutParams = RecyclerView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    bottomMargin = 2
                }
            }
            val icon = ImageView(parent.context).apply {
                layoutParams = LinearLayout.LayoutParams(92, 92).apply {
                    marginEnd = 22
                }
                scaleType = ImageView.ScaleType.FIT_CENTER
            }
            val textCol = LinearLayout(parent.context).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val nameTv = TextView(parent.context).apply {
                setTextColor(0xFFE6E8EC.toInt())
                textSize = 15.5f
                typeface = Typeface.MONOSPACE
            }
            val pkgTv = TextView(parent.context).apply {
                setTextColor(0xFF8E95A2.toInt())
                textSize = 12f
                typeface = Typeface.MONOSPACE
            }
            val libsTv = TextView(parent.context).apply {
                setTextColor(0xFF8E95A2.toInt())
                textSize = 12f
                typeface = Typeface.MONOSPACE
            }
            textCol.addView(nameTv)
            textCol.addView(pkgTv)
            textCol.addView(libsTv)

            row.addView(icon)
            row.addView(textCol)
            return VH(row, icon, nameTv, pkgTv, libsTv)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = filteredApps[position]
            holder.nameTv.text = item.appName
            holder.pkgTv.text = item.packageName
            holder.libsTv.text = "ARM64 libraries: ${item.nativeLibCount}"

            val cachedIcon = ApkHelper.cachedIcons[item.packageName]
            if (cachedIcon != null) {
                holder.icon.setImageDrawable(cachedIcon)
            } else {
                try {
                    val d = packageManager.getApplicationIcon(item.packageName)
                    ApkHelper.cachedIcons[item.packageName] = d
                    holder.icon.setImageDrawable(d)
                } catch (_: Exception) {
                    holder.icon.setImageDrawable(null)
                    holder.icon.setBackgroundColor(Color.DKGRAY)
                }
            }

            holder.container.setOnClickListener { openAppLibraries(item) }
        }
    }
}
