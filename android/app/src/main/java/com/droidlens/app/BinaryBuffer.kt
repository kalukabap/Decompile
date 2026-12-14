package com.droidlens.app

import java.io.File
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * Zero-heap-pressure binary buffer backed by a native read-only mmap (when available),
 * a FileChannel mapping fallback,
 * for huge 100+ MB .so / IL2CPP libraries, or an in-memory ByteArray for small generated samples.
 * Also maintains a non-destructive live byte-patch overlay with full Undo and streaming export.
 */
class BinaryBuffer private constructor(
    val size: Int,
    private val rawArray: ByteArray?,
    private val mapped: ByteBuffer?,
    private val raf: RandomAccessFile?,
    val backingFile: File?,
    private val nativeHandle: Long = 0L
) : AutoCloseable {

    private val lifecycleLock = Any()
    private val backingLock = ReentrantReadWriteLock()
    private var leases = 0
    private var closeRequested = false
    @Volatile private var disposed = false

    internal val usesNativeMapping: Boolean get() = nativeHandle != 0L
    val isClosed: Boolean get() = disposed

    /** One lease per worker/activity, never one JNI call per instruction. */
    class ReadLease internal constructor(private val release: () -> Unit) : AutoCloseable {
        private val closed = AtomicBoolean(false)
        override fun close() {
            if (closed.compareAndSet(false, true)) release()
        }
    }

    fun retain(): ReadLease = synchronized(lifecycleLock) {
        check(!disposed) { "Binary buffer is closed" }
        leases++
        ReadLease {
            synchronized(lifecycleLock) {
                leases--
                if (closeRequested && leases == 0) disposeLocked()
            }
        }
    }

    inline fun <T> withReadLease(block: () -> T): T {
        val lease = retain()
        try { return block() } finally { lease.close() }
    }

    private inline fun <T> withBackingRead(block: () -> T): T {
        // Managed arrays/channel mappings cannot be unmapped by close. Keep their hot path cheap.
        if (nativeHandle == 0L) {
            check(!disposed) { "Binary buffer is closed" }
            return block()
        }
        return backingLock.read {
            check(!disposed) { "Binary buffer is closed" }
            block()
        }
    }

    private fun disposeLocked() = backingLock.write {
        if (!disposed) {
            disposed = true
            try {
                if (nativeHandle != 0L) NativeCore.closeMmap(nativeHandle)
            } finally {
                raf?.close()
            }
        }
    }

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
        check(!disposed) { "Binary buffer is closed" }
        if (offset < 0 || offset >= size) return 0
        if (patchOverlay.isNotEmpty()) {
            patchOverlay[offset]?.let { return it }
        }
        return rawByte(offset)
    }

    fun rawByte(offset: Int): Byte {
        check(!disposed) { "Binary buffer is closed" }
        if (offset < 0 || offset >= size) return 0
        val arr = rawArray
        if (arr != null) return withBackingRead { arr[offset] }
        val m = mapped
        if (m != null) return withBackingRead { m.get(offset) }
        return 0
    }

    fun getU8(offset: Int): Int = getByte(offset).toInt() and 0xFF

    fun getU16(offset: Int, littleEndian: Boolean): Int {
        check(!disposed) { "Binary buffer is closed" }
        if (offset < 0 || offset > size - 2) return 0
        val b0 = getU8(offset)
        val b1 = getU8(offset + 1)
        return if (littleEndian) (b0 or (b1 shl 8)) else ((b0 shl 8) or b1)
    }

    fun getU32(offset: Int, littleEndian: Boolean): Int {
        check(!disposed) { "Binary buffer is closed" }
        if (offset < 0 || offset > size - 4) return 0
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
                return withBackingRead {
                    val b0 = m.get(offset).toInt() and 0xFF
                    val b1 = m.get(offset + 1).toInt() and 0xFF
                    val b2 = m.get(offset + 2).toInt() and 0xFF
                    val b3 = m.get(offset + 3).toInt() and 0xFF
                    if (littleEndian) {
                        b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
                    } else {
                        (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
                    }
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
        check(!disposed) { "Binary buffer is closed" }
        if (offset < 0 || offset > size - 8) return 0L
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
        check(!disposed) { "Binary buffer is closed" }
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
                return withBackingRead {
                    val dup = m.duplicate()
                    dup.position(offset)
                    dup.get(out, 0, avail)
                    out
                }
            }
        }
        for (i in 0 until avail) {
            out[i] = getByte(offset + i)
        }
        return out
    }

    fun readChunk(offset: Int, dst: ByteArray, length: Int): Int {
        check(!disposed) { "Binary buffer is closed" }
        if (offset < 0 || offset >= size || length <= 0) return 0
        val avail = minOf(length, size - offset, dst.size)
        val arr = rawArray
        if (arr != null) {
            System.arraycopy(arr, offset, dst, 0, avail)
        } else {
            withBackingRead {
                val m = mapped ?: return 0
                val dup = m.duplicate()
                dup.position(offset)
                dup.get(dst, 0, avail)
            }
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

    /** Null means patches or a managed backend require the patch-aware copied path. */
    internal fun scanMappedChunk(
        offset: Int, length: Int, values: IntArray, masks: IntArray, output: IntArray
    ): Int? {
        if (nativeHandle == 0L) return null
        require(offset >= 0 && length >= 0 && offset <= size - length)
        // Same lock order as applyPatch -> copyBytes -> backing read.
        return synchronized(patchLock) {
            if (patchOverlay.isNotEmpty()) return@synchronized null
            withBackingRead {
                val view = mapped!!.duplicate()
                view.position(offset)
                view.limit(offset + length)
                NativeCore.scanChunk(view.slice(), length, values, masks, output)
            }
        }
    }

    fun applyPatch(fileOffset: Int, vaddr: Long, newBytes: ByteArray, description: String): Boolean {
        check(!disposed) { "Binary buffer is closed" }
        if (fileOffset < 0 || fileOffset > size || newBytes.size > size - fileOffset || newBytes.isEmpty()) return false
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
    fun computeSha256(): String = withReadLease {
        val md = MessageDigest.getInstance("SHA-256")
        val arr = rawArray
        if (arr != null) {
            return@withReadLease md.digest(arr).joinToString("") { "%02x".format(it) }
        }
        val m = mapped ?: return@withReadLease "0".repeat(64)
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
        return@withReadLease md.digest().joinToString("") { "%02x".format(it) }
    }

    /**
     * Streams the entire binary (including all live patches) to an OutputStream using 256 KB RAM,
     * reporting progress and returning `false` if cancelled via callback.
     */
    fun writePatchedTo(
        os: OutputStream,
        onProgress: ((writtenBytes: Long, totalBytes: Long) -> Boolean)? = null
    ): Boolean = withReadLease {
        val chunk = ByteArray(262_144)
        val total = size.toLong().coerceAtLeast(1L)
        var off = 0
        if (onProgress != null && !onProgress(0L, total)) {
            os.flush()
            return@withReadLease false
        }
        while (off < size) {
            val n = readChunk(off, chunk, chunk.size)
            if (n <= 0) break
            os.write(chunk, 0, n)
            off += n
            if (onProgress != null && !onProgress(off.toLong(), total)) {
                os.flush()
                return@withReadLease false
            }
        }
        os.flush()
        onProgress?.invoke(off.toLong(), total)
        return@withReadLease true
    }

    override fun close() = synchronized(lifecycleLock) {
        closeRequested = true
        if (leases == 0) disposeLocked()
    }

    fun closeQuietly() {
        try {
            close()
        } catch (_: Exception) {
        }
    }

    companion object {
        fun fromBytes(bytes: ByteArray): BinaryBuffer {
            return BinaryBuffer(bytes.size, bytes, null, null, null)
        }

        /**
         * Opens a native mmap when available, with a managed FileChannel fallback.
         * Supports 100+ MB libil2cpp.so files without touching Java heap.
         */
        fun fromFile(file: File): BinaryBuffer {
            val len = file.length()
            require(len > 0L) { "File is empty: ${file.name}" }
            require(len <= Int.MAX_VALUE.toLong()) { "File exceeds 2 GB limit (${len / (1024 * 1024)} MB)." }
            val sz = len.toInt()
            if (NativeCore.available) return fromNativeFileSlice(file, 0L, len)
            // For small files (<= 4 MB), loading into ByteArray is tiny and slightly faster
            if (sz <= 4 * 1024 * 1024) {
                val bytes = ByteArray(sz)
                RandomAccessFile(file, "r").use { it.readFully(bytes) }
                return BinaryBuffer(sz, bytes, null, null, file)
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
            require(sliceOffset >= 0L && sliceLength > 0L && sliceOffset <= totalLen && sliceLength <= totalLen - sliceOffset) {
                "Invalid file slice [$sliceOffset .. ${sliceOffset + sliceLength}) for ${file.name} ($totalLen bytes)."
            }
            require(sliceLength <= Int.MAX_VALUE.toLong()) {
                "Binary slice exceeds 2 GB limit (${sliceLength / (1024 * 1024)} MB)."
            }
            val sz = sliceLength.toInt()
            if (NativeCore.available) return fromNativeFileSlice(file, sliceOffset, sliceLength)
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

        private fun fromNativeFileSlice(file: File, offset: Long, length: Long): BinaryBuffer {
            val handle = NativeCore.openMmap(file.absolutePath, offset, length)
            check(handle != 0L) { "Native mmap failed" }
            return try {
                val view = NativeCore.mappedBuffer(handle).asReadOnlyBuffer()
                BinaryBuffer(length.toInt(), null, view, null, file, handle)
            } catch (failure: Throwable) {
                NativeCore.closeMmap(handle)
                throw failure
            }
        }
    }
}
