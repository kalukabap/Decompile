package com.droidlens.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream

data class RecentItem(
    val name: String,
    val sourceKind: String, // "sample", "file", "apk"
    val pathOrUri: String,
    val entryPath: String,
    val timestampMs: Long
)

object ProjectStore {

    private const val PREFS_NAME = "droidlens_ui_prefs"

    @Volatile var activeBinary: LoadedBinary? = null
        private set
    var activeIl2Cpp: Il2CppData? = null
    var bundledMetadataApkHint: Pair<String, String>? = null
    val renames: MutableMap<Long, String> = HashMap()
    val comments: MutableMap<Long, String> = HashMap()
    val bookmarks: MutableMap<Long, String> = LinkedHashMap()
    var notesText: String = ""
    var scriptOutputLog: String = ""

    data class EditAction(
        val kind: String, // "RENAME", "COMMENT", "BOOKMARK"
        val addr: Long,
        val oldVal: String?,
        val newVal: String?,
        val label: String
    )

    private val undoStack = ArrayDeque<EditAction>()
    private val redoStack = ArrayDeque<EditAction>()

    val canUndo: Boolean get() = undoStack.isNotEmpty()
    val canRedo: Boolean get() = redoStack.isNotEmpty()
    fun peekUndoLabel(): String? = undoStack.lastOrNull()?.label
    fun peekRedoLabel(): String? = redoStack.lastOrNull()?.label

    fun recordRename(addr: Long, newVal: String?) {
        val oldVal = renames[addr]
        if (oldVal == newVal) return
        if (newVal.isNullOrEmpty()) renames.remove(addr) else renames[addr] = newVal
        pushUndo(EditAction("RENAME", addr, oldVal, newVal, "Rename @ 0x${addr.toString(16).uppercase()}"))
    }

    fun recordComment(addr: Long, newVal: String?) {
        val oldVal = comments[addr]
        if (oldVal == newVal) return
        if (newVal.isNullOrEmpty()) comments.remove(addr) else comments[addr] = newVal
        pushUndo(EditAction("COMMENT", addr, oldVal, newVal, "Comment @ 0x${addr.toString(16).uppercase()}"))
    }

    fun recordBookmark(addr: Long, newVal: String?) {
        val oldVal = bookmarks[addr]
        if (oldVal == newVal) return
        if (newVal.isNullOrEmpty()) bookmarks.remove(addr) else bookmarks[addr] = newVal
        pushUndo(EditAction("BOOKMARK", addr, oldVal, newVal, "Bookmark @ 0x${addr.toString(16).uppercase()}"))
    }

    private fun pushUndo(action: EditAction) {
        undoStack.addLast(action)
        if (undoStack.size > 200) undoStack.removeFirst()
        redoStack.clear()
    }

    fun undoEdit(): EditAction? {
        if (undoStack.isEmpty()) return null
        val act = undoStack.removeLast()
        applyActionValue(act.kind, act.addr, act.oldVal)
        redoStack.addLast(act)
        return act
    }

    fun redoEdit(): EditAction? {
        if (redoStack.isEmpty()) return null
        val act = redoStack.removeLast()
        applyActionValue(act.kind, act.addr, act.newVal)
        undoStack.addLast(act)
        return act
    }

    private fun applyActionValue(kind: String, addr: Long, value: String?) {
        val map = when (kind) {
            "RENAME" -> renames
            "COMMENT" -> comments
            else -> bookmarks
        }
        if (value.isNullOrEmpty()) map.remove(addr) else map[addr] = value
    }

    // Persisted UI ergonomics preferences
    var codeFontSizeSp: Float = 13f
    var compactMode: Boolean = false
    var demangleSymbols: Boolean = true

    @Synchronized
    fun acquireActiveBinary(): Pair<LoadedBinary, BinaryBuffer.ReadLease>? {
        val bin = activeBinary ?: return null
        return bin to bin.buffer.retain()
    }

    @Synchronized
    fun setActiveBinary(bin: LoadedBinary) {
        val old = activeBinary
        if (old != null && old !== bin) {
            old.buffer.closeQuietly()
        }
        undoStack.clear()
        redoStack.clear()
        activeBinary = bin
    }

    fun loadUiPrefs(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        codeFontSizeSp = prefs.getFloat("code_font_sp", 13f).coerceIn(10f, 18f)
        compactMode = prefs.getBoolean("compact_mode", false)
        demangleSymbols = prefs.getBoolean("demangle_symbols", true)
    }

    fun saveUiPrefs(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putFloat("code_font_sp", codeFontSizeSp.coerceIn(10f, 18f))
            .putBoolean("compact_mode", compactMode)
            .putBoolean("demangle_symbols", demangleSymbols)
            .apply()
    }

    fun displayName(addr: Long, rawName: String): String {
        renames[addr]?.let { return it }
        return if (demangleSymbols) CppDemangler.demangle(rawName) else rawName
    }

    fun displayNameShort(addr: Long, rawName: String, maxLen: Int = 56): String {
        renames[addr]?.let { return it }
        return if (demangleSymbols) CppDemangler.demangleShort(rawName, maxLen) else rawName
    }

    fun loadAnnotationsForActive(context: Context) {
        renames.clear()
        comments.clear()
        bookmarks.clear()
        notesText = ""
        val bin = activeBinary ?: return
        val key = bin.sha256.take(32)
        try {
            val state = ProjectDatabase.getInstance(context).loadProject(key)
            if (state.hasRows) {
                renames.putAll(state.renames)
                comments.putAll(state.comments)
                bookmarks.putAll(state.bookmarks)
                notesText = state.notes
                if (state.patches.isNotEmpty()) {
                    bin.buffer.restorePatches(state.patches)
                }
                return
            }
        } catch (_: Throwable) {
        }

        // One-time migration from legacy JSON sidecar if present
        val f = File(context.filesDir, "meta_${bin.sha256.take(16)}.json")
        if (!f.exists()) return
        try {
            val obj = JSONObject(f.readText())
            notesText = obj.optString("notes", "")
            val rObj = obj.optJSONObject("renames")
            if (rObj != null) {
                for (k in rObj.keys()) {
                    k.toLongOrNull()?.let { renames[it] = rObj.getString(k) }
                }
            }
            val cObj = obj.optJSONObject("comments")
            if (cObj != null) {
                for (k in cObj.keys()) {
                    k.toLongOrNull()?.let { comments[it] = cObj.getString(k) }
                }
            }
            val bObj = obj.optJSONObject("bookmarks")
            if (bObj != null) {
                for (k in bObj.keys()) {
                    k.toLongOrNull()?.let { bookmarks[it] = bObj.getString(k) }
                }
            }
            val pArr = obj.optJSONArray("patches")
            if (pArr != null && pArr.length() > 0) {
                val restored = ArrayList<BinaryBuffer.PatchRecord>(pArr.length())
                for (i in 0 until pArr.length()) {
                    val po = pArr.getJSONObject(i)
                    val off = po.optInt("off", -1)
                    val va = po.optLong("va", 0L)
                    val oldHex = po.optString("old", "")
                    val newHex = po.optString("new", "")
                    val desc = po.optString("desc", "patch")
                    if (off >= 0 && newHex.isNotEmpty()) {
                        val oldB = if (oldHex.isNotEmpty()) Arm64Patcher.parseHexBytes(oldHex) else ByteArray(0)
                        val newB = Arm64Patcher.parseHexBytes(newHex)
                        restored.add(BinaryBuffer.PatchRecord(off, va, oldB, newB, desc))
                    }
                }
                bin.buffer.restorePatches(restored)
            }
            // Persist migrated state into SQLite WAL
            saveAnnotationsForActive(context)
        } catch (_: Exception) {
        }
    }

    fun saveAnnotationsForActive(context: Context) {
        val bin = activeBinary ?: return
        val key = bin.sha256.take(32)
        try {
            ProjectDatabase.getInstance(context).saveProject(
                sha256 = key,
                renames = renames,
                comments = comments,
                bookmarks = bookmarks,
                notes = notesText,
                patches = bin.buffer.getPatchHistory()
            )
            return
        } catch (_: Throwable) {
        }
        // Fallback JSON write if SQLite is unavailable
        val obj = JSONObject()
        obj.put("notes", notesText)
        val rObj = JSONObject()
        for ((k, v) in renames) rObj.put(k.toString(), v)
        val cObj = JSONObject()
        for ((k, v) in comments) cObj.put(k.toString(), v)
        val bObj = JSONObject()
        for ((k, v) in bookmarks) bObj.put(k.toString(), v)
        val pArr = JSONArray()
        for (p in bin.buffer.getPatchHistory()) {
            pArr.put(
                JSONObject().apply {
                    put("off", p.fileOffset)
                    put("va", p.vaddr)
                    put("old", Arm64Patcher.formatHexBytes(p.oldBytes))
                    put("new", Arm64Patcher.formatHexBytes(p.newBytes))
                    put("desc", p.description)
                }
            )
        }
        obj.put("renames", rObj)
        obj.put("comments", cObj)
        obj.put("bookmarks", bObj)
        obj.put("patches", pArr)
        File(context.filesDir, "meta_${bin.sha256.take(16)}.json").writeText(obj.toString())
    }

    fun readAnnotationsForHash(context: Context, sha256: String): Pair<Map<Long, String>, Map<Long, String>> {
        try {
            val state = ProjectDatabase.getInstance(context).loadProject(sha256.take(32))
            if (state.hasRows) return state.renames to state.comments
        } catch (_: Throwable) {
        }
        val f = File(context.filesDir, "meta_${sha256.take(16)}.json")
        if (!f.exists()) return emptyMap<Long, String>() to emptyMap()
        return try {
            val obj = JSONObject(f.readText())
            val r = HashMap<Long, String>()
            val c = HashMap<Long, String>()
            obj.optJSONObject("renames")?.let { ro ->
                for (k in ro.keys()) k.toLongOrNull()?.let { r[it] = ro.getString(k) }
            }
            obj.optJSONObject("comments")?.let { co ->
                for (k in co.keys()) k.toLongOrNull()?.let { c[it] = co.getString(k) }
            }
            r to c
        } catch (_: Exception) {
            emptyMap<Long, String>() to emptyMap()
        }
    }

    fun makeCacheFile(context: Context, name: String): File {
        val dir = File(context.cacheDir, "recent_bins")
        if (!dir.exists()) dir.mkdirs()
        val safeName = name.replace(Regex("[^A-Za-z0-9._-]"), "_")
        return File(dir, safeName)
    }

    /**
     * Streams an InputStream directly to a local cache file in 64 KB chunks so 100+ MB .so
     * and global-metadata.dat files never touch Java heap during import.
     */
    fun streamToCacheFile(
        context: Context,
        name: String,
        inputStream: InputStream,
        onProgressMb: ((Long) -> Unit)? = null
    ): File {
        val out = makeCacheFile(context, name)
        FileOutputStream(out).use { fos ->
            val buf = ByteArray(65536)
            var copied = 0L
            var lastMb = -1L
            var n: Int
            while (inputStream.read(buf).also { n = it } != -1) {
                fos.write(buf, 0, n)
                copied += n
                val mb = copied / (1024 * 1024)
                if (mb != lastMb && mb > 0 && mb % 8 == 0L) {
                    lastMb = mb
                    onProgressMb?.invoke(mb)
                }
            }
            fos.flush()
        }
        return out
    }

    fun addRecent(context: Context, item: RecentItem) {
        val list = getRecents(context).filterNot { it.name == item.name && it.pathOrUri == item.pathOrUri }.toMutableList()
        list.add(0, item)
        val trimmed = list.take(12)
        val arr = JSONArray()
        for (r in trimmed) {
            arr.put(
                JSONObject().apply {
                    put("name", r.name)
                    put("sourceKind", r.sourceKind)
                    put("pathOrUri", r.pathOrUri)
                    put("entryPath", r.entryPath)
                    put("timestampMs", r.timestampMs)
                }
            )
        }
        File(context.filesDir, "recents.json").writeText(arr.toString())
    }

    fun getRecents(context: Context): List<RecentItem> {
        val f = File(context.filesDir, "recents.json")
        if (!f.exists()) return emptyList()
        return try {
            val arr = JSONArray(f.readText())
            val out = ArrayList<RecentItem>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out.add(
                    RecentItem(
                        name = o.getString("name"),
                        sourceKind = o.optString("sourceKind", "file"),
                        pathOrUri = o.optString("pathOrUri", ""),
                        entryPath = o.optString("entryPath", ""),
                        timestampMs = o.optLong("timestampMs", System.currentTimeMillis())
                    )
                )
            }
            out
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun clearRecents(context: Context) {
        File(context.filesDir, "recents.json").delete()
    }
}
