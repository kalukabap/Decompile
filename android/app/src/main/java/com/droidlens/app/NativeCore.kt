package com.droidlens.app

import java.nio.ByteBuffer

/** Optional native backend; missing or incompatible libraries use the managed fallback. */
internal object NativeCore {
    val available: Boolean = try {
        System.loadLibrary("droidlens_core")
        apiVersion() == 3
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
    private external fun apiVersion(): Int

    external fun decodeBatch(input: ByteBuffer, length: Int, address: Long, littleEndian: Boolean, output: ByteBuffer): Int
}
