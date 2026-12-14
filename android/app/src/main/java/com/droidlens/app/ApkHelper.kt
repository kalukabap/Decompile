package com.droidlens.app

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

data class InstalledAppEntry(
    val appName: String,
    val packageName: String,
    val apkPaths: List<String>,
    val nativeLibCount: Int
)

data class SoEntryInfo(
    val apkPath: String,
    val entryName: String,
    val sizeBytes: Long
)

data class StoredEntrySlice(
    val apkPath: String,
    val entryName: String,
    val dataOffset: Long,
    val sizeBytes: Long
)

object ApkHelper {

    // In-memory session cache so navigating back to Installed Apps is instantaneous (0ms)
    @Volatile
    var cachedInstalledApps: List<InstalledAppEntry>? = null
    val cachedIcons = HashMap<String, Drawable?>()
    var lastSearchQuery: String = ""
    var lastScrollPosition: Int = 0

    fun invalidateCache() {
        cachedInstalledApps = null
    }

    private fun isArm64SoPath(name: String): Boolean {
        if (!name.endsWith(".so")) return false
        return name.startsWith("lib/arm64-v8a/") || !name.startsWith("lib/")
    }

    fun listInstalledAppsWithNativeLibs(context: Context, forceRefresh: Boolean = false): List<InstalledAppEntry> {
        if (!forceRefresh) {
            cachedInstalledApps?.let { return it }
        }
        val pm = context.packageManager
        val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        val results = ArrayList<InstalledAppEntry>()
        for (app in apps) {
            val paths = ArrayList<String>()
            app.sourceDir?.let { paths.add(it) }
            app.splitSourceDirs?.let { paths.addAll(it) }
            val readablePaths = paths.filter { File(it).canRead() }
            if (readablePaths.isEmpty()) continue

            var arm64SoCount = 0
            for (p in readablePaths) {
                try {
                    ZipFile(p).use { zf ->
                        val en = zf.entries()
                        while (en.hasMoreElements()) {
                            val entry = en.nextElement()
                            if (!entry.isDirectory && entry.name.startsWith("lib/arm64-v8a/") && entry.name.endsWith(".so")) {
                                arm64SoCount++
                            }
                        }
                    }
                } catch (_: Exception) {
                }
            }
            if (arm64SoCount > 0) {
                val label = pm.getApplicationLabel(app).toString()
                results.add(
                    InstalledAppEntry(
                        appName = label,
                        packageName = app.packageName,
                        apkPaths = readablePaths,
                        nativeLibCount = arm64SoCount
                    )
                )
            }
        }
        val sorted = results.sortedBy { it.appName.lowercase() }
        cachedInstalledApps = sorted
        return sorted
    }

    fun listSoEntriesInApkFiles(apkPaths: List<String>): List<SoEntryInfo> {
        val arm64 = ArrayList<SoEntryInfo>()
        val other = ArrayList<SoEntryInfo>()
        for (p in apkPaths) {
            try {
                ZipFile(p).use { zf ->
                    val en = zf.entries()
                    while (en.hasMoreElements()) {
                        val e = en.nextElement()
                        if (e.name.endsWith(".so") && !e.isDirectory) {
                            val info = SoEntryInfo(p, e.name, e.size)
                            if (isArm64SoPath(e.name)) arm64.add(info) else other.add(info)
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }
        return (if (arm64.isNotEmpty()) arm64 else other).sortedByDescending { it.sizeBytes }
    }

    /**
     * If [entryName] is stored uncompressed (ZipEntry.STORED, standard on Android 6+ extractNativeLibs=false),
     * resolves its exact raw byte offset inside [apkPath] so DroidLens can memory-map it directly with
     * ZERO file copying and 0 MB cache storage (instant 0 ms open for 150 MB libil2cpp.so!).
     */
    fun findStoredEntryDataOffset(apkPath: String, entryName: String): StoredEntrySlice? {
        return try {
            var isStored = false
            var size = 0L
            ZipFile(apkPath).use { zf ->
                val e = zf.getEntry(entryName) ?: return null
                if (e.method == ZipEntry.STORED && e.size > 0L) {
                    isStored = true
                    size = e.size
                }
            }
            if (!isStored) return null
            // Locate exact Central Directory -> Local File Header offset via RandomAccessFile
            java.io.RandomAccessFile(apkPath, "r").use { raf ->
                val fileLen = raf.length()
                val searchLen = minOf(fileLen, 65557L).toInt()
                val tail = ByteArray(searchLen)
                raf.seek(fileLen - searchLen)
                raf.readFully(tail)
                var eocdIdx = -1
                for (i in searchLen - 22 downTo 0) {
                    if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4B.toByte() &&
                        tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
                    ) {
                        eocdIdx = i
                        break
                    }
                }
                if (eocdIdx < 0) return null
                fun u16(arr: ByteArray, off: Int): Int =
                    (arr[off].toInt() and 0xFF) or ((arr[off + 1].toInt() and 0xFF) shl 8)
                fun u32(arr: ByteArray, off: Int): Long =
                    ((arr[off].toInt() and 0xFF).toLong()) or
                        (((arr[off + 1].toInt() and 0xFF).toLong()) shl 8) or
                        (((arr[off + 2].toInt() and 0xFF).toLong()) shl 16) or
                        (((arr[off + 3].toInt() and 0xFF).toLong()) shl 24)

                val cdSize = u32(tail, eocdIdx + 12)
                val cdOffset = u32(tail, eocdIdx + 16)
                if (cdOffset == 0xFFFFFFFFL || cdSize == 0xFFFFFFFFL || cdOffset < 0 || cdSize <= 0 || cdOffset + cdSize > fileLen || cdSize > 32 * 1024 * 1024L) return null
                val cd = ByteArray(cdSize.toInt())
                raf.seek(cdOffset)
                raf.readFully(cd)

                val targetBytes = entryName.toByteArray(Charsets.UTF_8)
                var pos = 0
                while (pos + 46 <= cd.size) {
                    if (cd[pos] != 0x50.toByte() || cd[pos + 1] != 0x4B.toByte() ||
                        cd[pos + 2] != 0x01.toByte() || cd[pos + 3] != 0x02.toByte()
                    ) break
                    val method = u16(cd, pos + 10)
                    val nameLen = u16(cd, pos + 28)
                    val extraLen = u16(cd, pos + 30)
                    val commentLen = u16(cd, pos + 32)
                    val localHdrOff = u32(cd, pos + 42)
                    if (method == 0 && nameLen == targetBytes.size && pos + 46 + nameLen <= cd.size) {
                        var match = true
                        for (k in 0 until nameLen) {
                            if (cd[pos + 46 + k] != targetBytes[k]) { match = false; break }
                        }
                        if (match) {
                            if (localHdrOff == 0xFFFFFFFFL || localHdrOff + 30L > fileLen) return null
                            // Read Local File Header (30 bytes) to get exact dataOffset
                            val lfh = ByteArray(30)
                            raf.seek(localHdrOff)
                            raf.readFully(lfh)
                            if (lfh[0] == 0x50.toByte() && lfh[1] == 0x4B.toByte() &&
                                lfh[2] == 0x03.toByte() && lfh[3] == 0x04.toByte()
                            ) {
                                val lfhNameLen = u16(lfh, 26)
                                val lfhExtraLen = u16(lfh, 28)
                                val dataOff = localHdrOff + 30L + lfhNameLen.toLong() + lfhExtraLen.toLong()
                                if (dataOff + size <= fileLen) {
                                    return StoredEntrySlice(apkPath, entryName, dataOff, size)
                                }
                            }
                            return null
                        }
                    }
                    pos += 46 + nameLen + extraLen + commentLen
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Auto-locates Unity `global-metadata.dat` inside an installed app's base or split APKs.
     */
    fun findBundledMetadataEntry(apkPaths: List<String>): Pair<String, String>? {
        for (p in apkPaths) {
            try {
                ZipFile(p).use { zf ->
                    val exact = zf.getEntry("assets/bin/Data/Managed/Metadata/global-metadata.dat")
                    if (exact != null && !exact.isDirectory) return p to exact.name
                    val en = zf.entries()
                    while (en.hasMoreElements()) {
                        val e = en.nextElement()
                        if (!e.isDirectory && e.name.endsWith("global-metadata.dat")) {
                            return p to e.name
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }
        return null
    }

    /**
     * Streams a .so entry directly from an installed APK into [destFile] using a 64 KB buffer.
     * Uses constant 64 KB RAM even for 150+ MB Unity libil2cpp.so libraries.
     */
    fun extractSoFromApkPathToFile(
        apkPath: String,
        entryName: String,
        destFile: File,
        onProgressMb: ((Long) -> Unit)? = null
    ): File {
        destFile.parentFile?.mkdirs()
        ZipFile(apkPath).use { zf ->
            val entry = zf.getEntry(entryName) ?: error("Entry not found: $entryName")
            zf.getInputStream(entry).use { ins ->
                FileOutputStream(destFile).use { fos ->
                    val buf = ByteArray(65536)
                    var copied = 0L
                    var lastMb = -1L
                    var n: Int
                    while (ins.read(buf).also { n = it } != -1) {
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
            }
        }
        return destFile
    }

    fun listSoEntriesInApkStream(stream: InputStream): List<String> {
        val arm64 = ArrayList<String>()
        val other = ArrayList<String>()
        ZipInputStream(stream).use { zis ->
            var entry: ZipEntry? = zis.nextEntry
            while (entry != null) {
                if (!entry.isDirectory && entry.name.endsWith(".so")) {
                    if (isArm64SoPath(entry.name)) arm64.add(entry.name) else other.add(entry.name)
                }
                entry = zis.nextEntry
            }
        }
        return (if (arm64.isNotEmpty()) arm64 else other).sorted()
    }

    /**
     * Streams a target .so entry from a picked APK/ZIP InputStream directly to [destFile] in 64 KB chunks.
     */
    fun extractSoFromApkStreamToFile(
        stream: InputStream,
        targetEntry: String,
        destFile: File,
        onProgressMb: ((Long) -> Unit)? = null
    ): File {
        destFile.parentFile?.mkdirs()
        ZipInputStream(stream).use { zis ->
            var entry: ZipEntry? = zis.nextEntry
            while (entry != null) {
                if (entry.name == targetEntry) {
                    FileOutputStream(destFile).use { fos ->
                        val buf = ByteArray(65536)
                        var copied = 0L
                        var lastMb = -1L
                        var n: Int
                        while (zis.read(buf).also { n = it } != -1) {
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
                    return destFile
                }
                entry = zis.nextEntry
            }
        }
        error("Entry not found in APK: $targetEntry")
    }

    fun formatSize(bytes: Long): String = when {
        bytes >= 1024L * 1024L -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
        bytes >= 1024L -> "%.1f KB".format(bytes / 1024.0)
        bytes > 0L -> "$bytes B"
        else -> ""
    }
}
