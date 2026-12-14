package com.droidlens.app

import java.io.File
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Zero-heap-pressure binary buffer backed by either a memory-mapped file (FileChannel.map)
 * for huge 100+ MB .so / IL2CPP libraries, or an in-memory ByteArray for small generated samples.
 * Also maintains a non-destructive live byte-patch overlay with full Undo and streaming export.
 */
class BinaryBuffer private constructor(
    val size: Int,
    private val rawArray: ByteArray?,
    private val mapped: MappedByteBuffer?,
    private val raf: RandomAccessFile?,
    val backingFile: File?
) {

    data class PatchRecord(
        val fileOffset: Int,
        val vaddr: Long,
        val oldBytes: ByteArray,
        val newBytes: ByteArray,
        val description: String
    )

    private val patchLock = Any()
    private val patchOverlay = ConcurrentHashMap<Int, Byte>()
    private val patchHistory = ArrayList<PatchRecord>()

    val patchCount: Int get() = synchronized(patchLock) { patchHistory.size }
    val patchedByteCount: Int get() = patchOverlay.size

    fun getPatchHistory(): List<PatchRecord> = synchronized(patchLock) { patchHistory.toList() }

    fun isPatched(offset: Int): Boolean = patchOverlay.containsKey(offset)

    fun isInsnPatched(offset: Int): Boolean {
        if (patchOverlay.isEmpty()) return false
        return patchOverlay.containsKey(offset) ||
            patchOverlay.containsKey(offset + 1) ||
            patchOverlay.containsKey(offset + 2) ||
            patchOverlay.containsKey(offset + 3)
    }

    fun getByte(offset: Int): Byte {
        if (offset < 0 || offset >= size) return 0
        if (patchOverlay.isNotEmpty()) {
            patchOverlay[offset]?.let { return it }
        }
        return rawByte(offset)
    }

    fun rawByte(offset: Int): Byte {
        if (offset < 0 || offset >= size) return 0
        val arr = rawArray
        if (arr != null) return arr[offset]
        val m = mapped
        if (m != null) return m.get(offset)
        return 0
    }

    fun getU8(offset: Int): Int = getByte(offset).toInt() and 0xFF

    fun getU16(offset: Int, littleEndian: Boolean): Int {
        if (offset < 0 || offset + 2 > size) return 0
        val b0 = getU8(offset)
        val b1 = getU8(offset + 1)
        return if (littleEndian) (b0 or (b1 shl 8)) else ((b0 shl 8) or b1)
    }

    fun getU32(offset: Int, littleEndian: Boolean): Int {
        if (offset < 0 || offset + 4 > size) return 0
        if (patchOverlay.isEmpty()) {
            val arr = rawArray
            if (arr != null) {
                return if (littleEndian) {
                    (arr[offset].toInt() and 0xFF) or
                        ((arr[offset + 1].toInt() and 0xFF) shl 8) or
                        ((arr[offset + 2].toInt() and 0xFF) shl 16) or
                        ((arr[offset + 3].toInt() and 0xFF) shl 24)
                } else {
                    ((arr[offset].toInt() and 0xFF) shl 24) or
                        ((arr[offset + 1].toInt() and 0xFF) shl 16) or
                        ((arr[offset + 2].toInt() and 0xFF) shl 8) or
                        (arr[offset + 3].toInt() and 0xFF)
                }
            }
            val m = mapped
            if (m != null) {
                val b0 = m.get(offset).toInt() and 0xFF
                val b1 = m.get(offset + 1).toInt() and 0xFF
                val b2 = m.get(offset + 2).toInt() and 0xFF
                val b3 = m.get(offset + 3).toInt() and 0xFF
                return if (littleEndian) {
                    b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
                } else {
                    (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
                }
            }
        }
        val b0 = getU8(offset)
        val b1 = getU8(offset + 1)
        val b2 = getU8(offset + 2)
        val b3 = getU8(offset + 3)
        return if (littleEndian) {
            b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
        } else {
            (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
        }
    }

    fun getU32Long(offset: Int, littleEndian: Boolean): Long =
        getU32(offset, littleEndian).toLong() and 0xFFFFFFFFL

    fun getU64(offset: Int, littleEndian: Boolean): Long {
        if (offset < 0 || offset + 8 > size) return 0L
        var res = 0L
        if (littleEndian) {
            for (i in 0 until 8) {
                res = res or ((getU8(offset + i).toLong()) shl (8 * i))
            }
        } else {
            for (i in 0 until 8) {
                res = (res shl 8) or getU8(offset + i).toLong()
            }
        }
        return res
    }

    fun copyBytes(offset: Int, length: Int): ByteArray {
        val out = ByteArray(length)
        if (offset < 0 || offset >= size) return out
        val avail = minOf(length, size - offset)
        if (patchOverlay.isEmpty()) {
            val arr = rawArray
            if (arr != null) {
                System.arraycopy(arr, offset, out, 0, avail)
                return out
            }
            val m = mapped
            if (m != null) {
                val dup = m.duplicate()
                dup.position(offset)
                dup.get(out, 0, avail)
                return out
            }
        }
        for (i in 0 until avail) {
            out[i] = getByte(offset + i)
        }
        return out
    }

    fun readChunk(offset: Int, dst: ByteArray, length: Int): Int {
        if (offset < 0 || offset >= size || length <= 0) return 0
        val avail = minOf(length, size - offset, dst.size)
        val arr = rawArray
        if (arr != null) {
            System.arraycopy(arr, offset, dst, 0, avail)
        } else {
            val m = mapped ?: return 0
            val dup = m.duplicate()
            dup.position(offset)
            dup.get(dst, 0, avail)
        }
        if (patchOverlay.isNotEmpty()) {
            val end = offset + avail
            for ((pOff, pVal) in patchOverlay) {
                if (pOff >= offset && pOff < end) {
                    dst[pOff - offset] = pVal
                }
            }
        }
        return avail
    }

    fun applyPatch(fileOffset: Int, vaddr: Long, newBytes: ByteArray, description: String): Boolean {
        if (fileOffset < 0 || fileOffset + newBytes.size > size || newBytes.isEmpty()) return false
        synchronized(patchLock) {
            val oldBytes = copyBytes(fileOffset, newBytes.size)
            for (i in newBytes.indices) {
                patchOverlay[fileOffset + i] = newBytes[i]
            }
            patchHistory.add(PatchRecord(fileOffset, vaddr, oldBytes, newBytes.copyOf(), description))
        }
        return true
    }

    fun undoLastPatch(): PatchRecord? = synchronized(patchLock) {
        if (patchHistory.isEmpty()) return null
        val last = patchHistory.removeAt(patchHistory.size - 1)
        rebuildOverlayFromHistoryLocked()
        last
    }

    fun clearAllPatches() {
        synchronized(patchLock) {
            patchHistory.clear()
            patchOverlay.clear()
        }
    }

    fun restorePatches(records: List<PatchRecord>) {
        synchronized(patchLock) {
            patchHistory.clear()
            patchHistory.addAll(records)
            rebuildOverlayFromHistoryLocked()
        }
    }

    private fun rebuildOverlayFromHistoryLocked() {
        val next = HashMap<Int, Byte>()
        for (rec in patchHistory) {
            for (i in rec.newBytes.indices) {
                val off = rec.fileOffset + i
                if (off in 0 until size) {
                    next[off] = rec.newBytes[i]
                }
            }
        }
        patchOverlay.clear()
        patchOverlay.putAll(next)
    }

    /**
     * Computes SHA-256 of the original file in 64 KB chunks with zero large-heap allocations.
     */
    fun computeSha256(): String {
        val md = MessageDigest.getInstance("SHA-256")
        val arr = rawArray
        if (arr != null) {
            return md.digest(arr).joinToString("") { "%02x".format(it) }
        }
        val m = mapped ?: return "0".repeat(64)
        val dup = m.duplicate()
        dup.position(0)
        val chunk = ByteArray(65536)
        var remaining = size
        while (remaining > 0) {
            val take = minOf(chunk.size, remaining)
            dup.get(chunk, 0, take)
            md.update(chunk, 0, take)
            remaining -= take
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    /**
     * Streams the entire binary (including all live patches) to an OutputStream using 256 KB RAM,
     * reporting progress and returning `false` if cancelled via callback.
     */
    fun writePatchedTo(
        os: OutputStream,
        onProgress: ((writtenBytes: Long, totalBytes: Long) -> Boolean)? = null
    ): Boolean {
        val chunk = ByteArray(262_144)
        val total = size.toLong().coerceAtLeast(1L)
        var off = 0
        if (onProgress != null && !onProgress(0L, total)) {
            os.flush()
            return false
        }
        while (off < size) {
            val n = readChunk(off, chunk, chunk.size)
            if (n <= 0) break
            os.write(chunk, 0, n)
            off += n
            if (onProgress != null && !onProgress(off.toLong(), total)) {
                os.flush()
                return false
            }
        }
        os.flush()
        onProgress?.invoke(off.toLong(), total)
        return true
    }

    fun closeQuietly() {
        try {
            raf?.close()
        } catch (_: Exception) {
        }
    }

    companion object {
        fun fromBytes(bytes: ByteArray): BinaryBuffer {
            return BinaryBuffer(bytes.size, bytes, null, null, null)
        }

        /**
         * Opens a file on disk using a memory-mapped MappedByteBuffer (off-heap OS page cache).
         * Supports 100+ MB libil2cpp.so files without touching Java heap.
         */
        fun fromFile(file: File): BinaryBuffer {
            val len = file.length()
            require(len > 0L) { "File is empty: ${file.name}" }
            require(len <= Int.MAX_VALUE.toLong()) { "File exceeds 2 GB limit (${len / (1024 * 1024)} MB)." }
            val sz = len.toInt()
            // For small files (<= 4 MB), loading into ByteArray is tiny and slightly faster
            if (sz <= 4 * 1024 * 1024) {
                return BinaryBuffer(sz, file.readBytes(), null, null, file)
            }
            val raf = RandomAccessFile(file, "r")
            return try {
                val mapped = raf.channel.map(FileChannel.MapMode.READ_ONLY, 0L, len)
                BinaryBuffer(sz, null, mapped, raf, file)
            } catch (e: Throwable) {
                try { raf.close() } catch (_: Exception) {}
                throw e
            }
        }

        /**
         * Zero-copy direct memory-map of a contiguous byte slice inside a larger file
         * (e.g. an uncompressed ZipEntry.STORED .so inside an installed Android APK).
         * Opens 150 MB libil2cpp.so in ~0 ms with 0 bytes copied to cache or Java heap.
         */
        fun fromFileSlice(file: File, sliceOffset: Long, sliceLength: Long): BinaryBuffer {
            val totalLen = file.length()
            require(sliceOffset >= 0L && sliceLength > 0L && sliceOffset + sliceLength <= totalLen) {
                "Invalid file slice [$sliceOffset .. ${sliceOffset + sliceLength}) for ${file.name} ($totalLen bytes)."
            }
            require(sliceLength <= Int.MAX_VALUE.toLong()) {
                "Binary slice exceeds 2 GB limit (${sliceLength / (1024 * 1024)} MB)."
            }
            val sz = sliceLength.toInt()
            val raf = RandomAccessFile(file, "r")
            return try {
                if (sz <= 4 * 1024 * 1024) {
                    val bytes = ByteArray(sz)
                    raf.seek(sliceOffset)
                    raf.readFully(bytes)
                    raf.close()
                    BinaryBuffer(sz, bytes, null, null, file)
                } else {
                    val mapped = raf.channel.map(FileChannel.MapMode.READ_ONLY, sliceOffset, sliceLength)
                    BinaryBuffer(sz, null, mapped, raf, file)
                }
            } catch (e: Throwable) {
                try { raf.close() } catch (_: Exception) {}
                throw e
            }
        }
    }
}
