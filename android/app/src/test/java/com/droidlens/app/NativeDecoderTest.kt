package com.droidlens.app

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class NativeDecoderTest {
    private fun bytes(vararg words: Int): ByteArray = ByteBuffer.allocate(words.size * 4)
        .order(ByteOrder.LITTLE_ENDIAN).apply { words.forEach { putInt(it) } }.array()

    private fun decode(data: ByteArray, offset: Int = 0, pc: Long = 0x1000, pages: MutableMap<Int, Long> = HashMap()) =
        ArmDisassembler.decodeSingle(data, offset, pc, Arch.ARM64, true, pages, emptyMap())

    @Test
    fun branchesTargetsReturnsAndFrameRegistersRemainUsable() {
        if (System.getProperty("droidlens.requireNative") == "true") assertTrue(NativeCore.available)
        val call = decode(bytes(0x97ffffff.toInt()))
        assertEquals("bl", call.mnemonic)
        assertTrue(call.isCall)
        assertFalse(call.isBranch)
        assertEquals(0xffcL, call.targetAddr)
        val branch = decode(bytes(0x54000040))
        assertTrue(branch.isBranch && branch.isCondBranch)
        assertEquals(0x1008L, branch.targetAddr)
        assertTrue(decode(bytes(0xd65f03c0.toInt())).isReturn)
        assertTrue(decode(bytes(0xa9bf7bfd.toInt())).operands.startsWith("x29, x30,"))
    }

    @Test
    fun mutableArraysAndBufferPatchesDoNotReuseStaleDecode() {
        val data = ByteArray(4096)
        for (at in data.indices step 4) bytes(0xd503201f.toInt()).copyInto(data, at)
        assertEquals("nop", decode(data).mnemonic)
        bytes(0xaa0103e0.toInt()).copyInto(data)
        assertEquals("mov", decode(data).mnemonic)
        val buffer = BinaryBuffer.fromBytes(data)
        try {
            fun row() = ArmDisassembler.decodeSingle(buffer, 0, 0x1000, Arch.ARM64, true, HashMap(), emptyMap())
            assertEquals("mov", row().mnemonic)
            buffer.applyPatch(0, 0x1000, bytes(0xd503201f.toInt()), "NOP")
            assertEquals("nop", row().mnemonic)
            buffer.undoLastPatch()
            assertEquals("mov", row().mnemonic)
            bytes(0x14000001).copyInto(data)
            assertEquals(0x1004L, decode(data, pc = 0x1000).targetAddr)
            assertEquals(0x2004L, decode(data, pc = 0x2000).targetAddr)
        } finally { buffer.close() }
    }

    @Test
    fun bigEndianAndInvalidWordsAreExplicit() {
        val big = bytes(0xd503201f.toInt()).reversedArray()
        val result = ArmDisassembler.decodeSingle(big, 0, 0x1000, Arch.ARM64, false, HashMap(), emptyMap())
        assertEquals("nop", result.mnemonic)
        val invalid = decode(bytes(-1))
        assertEquals("dcd", invalid.mnemonic)
        assertNull(invalid.targetAddr)
        assertFalse(invalid.isBranch || invalid.isCall || invalid.isReturn)
    }

    @Test
    fun addressAnnotationsAndCallClobbersArePreserved() {
        val pages = hashMapOf(0 to 0x9000L, 19 to 0xa000L)
        decode(bytes(0x94000000.toInt()), pages = pages)
        assertFalse(pages.containsKey(0))
        assertTrue(pages.containsKey(19))
        decode(bytes(0xf100027f.toInt()), pages = pages) // cmp x19,#0 must not clobber x19
        assertTrue(pages.containsKey(19))
        val add = decode(bytes(0x91004261.toInt()), pages = pages) // add x1,x19,#0x10
        assertEquals(0xa010L, add.targetAddr)
        assertEquals("off_A010", add.autoComment)
        val load = decode(bytes(0xf9400660.toInt()), pages = pages) // ldr x0,[x19,#8]
        assertEquals(0xa008L, load.targetAddr)
        assertEquals("[off_A008]", load.autoComment)
    }

    @Test
    fun nativeExtendedInstructionsShareUiAndLstText() {
        val words = intArrayOf(0xaa0103e0.toInt(), 0xa8000400.toInt(), 0x2518e3e0, 0xd503477f.toInt(), -1)
        val data = bytes(*words)
        val buffer = BinaryBuffer.fromBytes(data)
        try {
            val base = ElfParser.parse("sample.so", SampleBinary.buildSampleSo())
            val binary = base.copy(buffer = buffer, codeRegions = listOf(CodeRegion(".text", 0x1000, 0, data.size, 0)),
                totalInsnCount = words.size, functions = emptyList(), funcByAddr = emptyMap(), strings = emptyList(),
                stringsByAddr = emptyMap(), xrefsTo = emptyMap())
            base.buffer.close()
            val output = ByteArrayOutputStream()
            val exported = ExportManager.writeFullLstFast(output, binary, emptyMap(), emptyMap())
            assertEquals(words.size.toLong(), exported.lineCount)
            val listing = output.toString("UTF-8")
            for (index in words.indices) {
                val row = decode(data, index * 4, 0x1000L + index * 4)
                assertTrue("UI/export mismatch for ${row.mnemonic}: $listing", listing.contains(row.mnemonic.padEnd(8) + row.operands))
            }
            if (NativeCore.available) {
                assertEquals("ptrue", decode(data, 8, 0x1008).mnemonic)
                assertEquals("smstart", decode(data, 12, 0x100c).mnemonic)
            }
        } finally { buffer.close() }
    }
}
