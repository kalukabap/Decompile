package com.droidlens.app

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class BinaryBufferLifecycleTest {
    private fun requireBackend(buffer: BinaryBuffer) {
        if (System.getProperty("droidlens.requireNative") == "true") {
            assertTrue("CI must exercise the native backend", NativeCore.available)
            assertTrue("File input must use native mmap", buffer.usesNativeMapping)
        }
    }

    private fun expectClosed(work: () -> Unit) {
        try {
            work()
            fail("Expected a closed-buffer exception")
        } catch (_: IllegalStateException) { }
    }

    @Test
    fun unalignedFileSlicePreservesReadsHashPatchesAndUndo() {
        val file = File.createTempFile("droidlens-slice-", ".bin")
        val bytes = ByteArray(20000) { (it % 251).toByte() }
        file.writeBytes(bytes)
        try {
            val buffer = BinaryBuffer.fromFileSlice(file, 17, 17001)
            try {
                requireBackend(buffer)
                assertEquals(bytes[17], buffer.rawByte(0))
                assertEquals(bytes[17017], buffer.rawByte(17000))
                assertEquals(0x14131211, buffer.getU32(0, true))
                assertEquals(0x11121314, buffer.getU32(0, false))
                assertEquals(0x1817161514131211L, buffer.getU64(0, true))
                assertEquals(0x1112131415161718L, buffer.getU64(0, false))
                assertArrayEquals(bytes.copyOfRange(17, 29), buffer.copyBytes(0, 12))
                val chunk = ByteArray(17)
                assertEquals(17, buffer.readChunk(16380, chunk, chunk.size))
                assertArrayEquals(bytes.copyOfRange(16397, 16414), chunk)
                val expectedHash = MessageDigest.getInstance("SHA-256").digest(bytes.copyOfRange(17, 17018))
                    .joinToString("") { "%02x".format(it) }
                assertEquals(expectedHash, buffer.computeSha256())
                assertTrue(buffer.applyPatch(0, 0, byteArrayOf(0x42), "test overlay"))
                assertEquals(0x42, buffer.getU8(0))
                assertEquals(17, buffer.rawByte(0).toInt())
                assertEquals(expectedHash, buffer.computeSha256())
                assertNotNull(buffer.undoLastPatch())
                assertEquals(17, buffer.getU8(0))
            } finally { buffer.close() }
            assertTrue(buffer.isClosed)
            buffer.close()
            expectClosed { buffer.getU32(0, true) }
            expectClosed { buffer.copyBytes(0, 4) }
            expectClosed { buffer.retain() }
        } finally { file.delete() }
    }

    @Test
    fun readerLeaseSurvivesOwnerCloseAndReleasesAfterWorkerFinishes() {
        val file = File.createTempFile("droidlens-lease-", ".bin")
        file.writeBytes(ByteArray(8192) { 42 })
        val buffer = BinaryBuffer.fromFile(file)
        try {
            requireBackend(buffer)
            val lease = buffer.retain()
            val started = CountDownLatch(1)
            val proceed = CountDownLatch(1)
            val failure = AtomicReference<Throwable?>()
            val worker = Thread {
                try {
                    started.countDown()
                    check(proceed.await(10, TimeUnit.SECONDS))
                    repeat(10000) {
                        assertEquals(0x2a2a2a2a, buffer.getU32(it % 8188, true))
                    }
                } catch (t: Throwable) { failure.set(t) }
                finally { lease.close() }
            }
            worker.start()
            try {
                assertTrue(started.await(10, TimeUnit.SECONDS))
                buffer.close()
                assertFalse(buffer.isClosed)
                val nested = buffer.retain()
                nested.close()
                nested.close()
            } finally { proceed.countDown() }
            worker.join(10000)
            assertFalse("Worker must finish", worker.isAlive)
            failure.get()?.let { throw AssertionError("Read failed after owner close", it) }
            assertTrue(buffer.isClosed)
            expectClosed { buffer.readChunk(0, ByteArray(8), 8) }
            if (buffer.usesNativeMapping) {
                assertFalse(File("/proc/self/maps").readText().contains(file.absolutePath))
            }
        } finally { buffer.close(); file.delete() }
    }

    @Test
    fun directReadersRacingCloseFailSafely() {
        val file = File.createTempFile("droidlens-race-", ".bin")
        file.writeBytes(ByteArray(8192) { 7 })
        val buffer = BinaryBuffer.fromFile(file)
        try {
            requireBackend(buffer)
            val start = CountDownLatch(1)
            val failure = AtomicReference<Throwable?>()
            val readers = List(4) {
                Thread {
                    try {
                        check(start.await(10, TimeUnit.SECONDS))
                        repeat(10000) {
                            assertEquals(0x07070707, buffer.getU32(it % 8188, true))
                            buffer.copyBytes(0, 32)
                        }
                    } catch (_: IllegalStateException) { /* close won the race */ }
                    catch (t: Throwable) { failure.set(t) }
                }.apply { start() }
            }
            start.countDown()
            buffer.close()
            readers.forEach { it.join(10000); assertFalse(it.isAlive) }
            failure.get()?.let { throw AssertionError("Close/read race failed", it) }
            assertTrue(buffer.isClosed)
        } finally { buffer.close(); file.delete() }
    }

    @Test
    fun mappedAobAndPatchedFallbackAgreeAcrossChunkEdges() {
        val file = File.createTempFile("droidlens-search-", ".bin")
        val bytes = ByteArray(131080)
        val positions = listOf(16383, 65535, 131078)
        for (offset in positions) { bytes[offset] = 0xab.toByte(); bytes[offset + 1] = 0xcd.toByte() }
        file.writeBytes(bytes)
        try {
            BinaryBuffer.fromFile(file).use { buffer ->
                requireBackend(buffer)
                assertEquals(positions, BinaryAnalytics.searchPattern(buffer, "A? ?D"))
                if (buffer.usesNativeMapping) {
                    val output = IntArray(8)
                    assertEquals(2, buffer.scanMappedChunk(0, 65537, intArrayOf(0xa0, 0xd), intArrayOf(0xf0, 0xf), output))
                    assertEquals(16383, output[0])
                    assertEquals(65535, output[1])
                }
                buffer.applyPatch(65535, 0, byteArrayOf(0), "remove boundary match")
                assertNull(buffer.scanMappedChunk(0, 65537, intArrayOf(0xab, 0xcd), intArrayOf(255, 255), IntArray(8)))
                assertEquals(listOf(16383, 131078), BinaryAnalytics.searchPattern(buffer, "AB CD"))
                buffer.undoLastPatch()
                assertEquals(positions, BinaryAnalytics.searchPattern(buffer, "AB CD"))
                assertTrue(BinaryAnalytics.searchPattern(buffer, "AB CD", cancelCheck = { true }).isEmpty())
            }
        } finally { file.delete() }
    }

    @Test
    fun exportLeaseHandlesOwnerCloseAndCancellationWithoutTruncation() {
        val file = File.createTempFile("droidlens-export-", ".so")
        file.writeBytes(SampleBinary.buildSampleSo())
        try {
            val binary = ElfParser.parseFile("sample.so", file)
            requireBackend(binary.buffer)
            val result = ExportManager.writeFullLstFast(ByteArrayOutputStream(), binary, emptyMap(), emptyMap()) { _, _, _ ->
                binary.buffer.close()
                true
            }
            assertFalse(result.cancelled)
            assertTrue(result.lineCount > 0)
            assertTrue(binary.buffer.isClosed)

            val second = BinaryBuffer.fromFile(file)
            assertFalse(second.writePatchedTo(ByteArrayOutputStream()) { _, _ -> second.close(); false })
            assertTrue(second.isClosed)

            val third = BinaryBuffer.fromFile(file)
            try {
                third.withReadLease {
                    third.close()
                    throw IllegalArgumentException("deliberate worker failure")
                }
            } catch (_: IllegalArgumentException) { }
            assertTrue(third.isClosed)
        } finally { file.delete() }
    }

    @Test
    fun sliceValidationRejectsOverflowBeforeMapping() {
        val file = File.createTempFile("droidlens-invalid-", ".bin")
        file.writeBytes(byteArrayOf(1, 2, 3, 4))
        try {
            for ((offset, length) in listOf(Long.MAX_VALUE to 2L, 1L to Long.MAX_VALUE, -1L to 1L, 0L to 0L, 3L to 2L)) {
                try {
                    BinaryBuffer.fromFileSlice(file, offset, length).use { fail("Invalid slice accepted") }
                } catch (_: IllegalArgumentException) { }
            }
        } finally { file.delete() }
    }

    @Test
    fun replacingCacheFileKeepsExistingMappingImmutable() {
        val directory = java.nio.file.Files.createTempDirectory("droidlens-replace-").toFile()
        val file = File(directory, "same-library.so")
        file.writeBytes(ByteArray(8192) { 42 })
        try {
            BinaryBuffer.fromFile(file).use { old ->
                requireBackend(old)
                BinaryFileWriter.replace(file) { it.write(byteArrayOf(7, 8, 9)) }
                assertEquals(42, old.getU8(8191))
                BinaryBuffer.fromFile(file).use { fresh ->
                    requireBackend(fresh)
                    assertEquals(3, fresh.size)
                    assertEquals(7, fresh.getU8(0))
                }
                try {
                    BinaryFileWriter.replace(file) { it.write(byteArrayOf(0)); error("interrupted import") }
                    fail("Expected writer failure")
                } catch (_: IllegalStateException) { }
                assertArrayEquals(byteArrayOf(7, 8, 9), java.nio.file.Files.readAllBytes(file.toPath()))
                assertEquals(listOf("same-library.so"), directory.listFiles()!!.map { it.name })
            }
        } finally { file.delete(); directory.delete() }
    }
}
