package com.droidlens.app

import java.nio.ByteBuffer

/** Optional acceleration; source-only builds and JVM tests keep the Kotlin backend. */
internal object NativeCore {
    val available: Boolean = try {
        System.loadLibrary("droidlens_core")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    } catch (_: SecurityException) {
        false
    }

    external fun scanChunk(
        input: ByteBuffer,
        length: Int,
        values: IntArray,
        masks: IntArray,
        output: IntArray
    ): Int

    external fun openMmap(path: String, offset: Long, length: Long): Long
    external fun mappedBuffer(handle: Long): ByteBuffer
    external fun closeMmap(handle: Long): Boolean

    external fun decodeBatch(input: ByteBuffer, length: Int, address: Long, littleEndian: Boolean, output: ByteBuffer): Int
}
