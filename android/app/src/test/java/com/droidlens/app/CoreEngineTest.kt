package com.droidlens.app

import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class CoreEngineTest {

    @Test
    fun aobChunkBoundariesPatchesLimitsAndCancellation() {
        val bytes = ByteArray(131080)
        for (offset in listOf(65535, 131078)) {
            bytes[offset] = 0xab.toByte()
            bytes[offset + 1] = 0xcd.toByte()
        }
        val buffer = BinaryBuffer.fromBytes(bytes)
        assertEquals(listOf(65535, 131078), BinaryAnalytics.searchPattern(buffer, "A? ?D"))
        assertEquals(listOf(65535), BinaryAnalytics.searchPattern(buffer, "AB CD", maxHits = 1))
        assertTrue(BinaryAnalytics.searchPattern(buffer, "AB CD", maxHits = 0).isEmpty())
        assertTrue(BinaryAnalytics.searchPattern(buffer, "AB CD", cancelCheck = { true }).isEmpty())
        buffer.applyPatch(65535, 0, byteArrayOf(0), "Remove boundary match")
        assertEquals(listOf(131078), BinaryAnalytics.searchPattern(buffer, "AB CD"))
        assertEquals(listOf(0, 1, 2), BinaryAnalytics.searchPattern(buffer, "?? ??", maxHits = 3))
    }

    @Test
    fun sampleElfParsesFunctionsStringsImportsAndDisassembly() {
        val bytes = SampleBinary.buildSampleSo()
        val bin = ElfParser.parse("libmain.so", bytes)

        assertTrue(bin.is64Bit)
        assertEquals(Arch.ARM64, bin.arch)
        assertTrue("Expected JNI_OnLoad function", bin.functions.any { it.rawName == "JNI_OnLoad" && it.addr == 0x4A80L })
        assertTrue("Expected sub_4CE4 function", bin.functions.any { it.rawName == "sub_4CE4" && it.addr == 0x4CE4L })
        assertTrue("Expected malloc@plt", bin.functions.any { it.rawName == "malloc@plt" && it.isPlt })
        assertTrue("Expected NativeLoader string", bin.strings.any { it.value.contains("com/unity3d/player/NativeLoader") })
        assertTrue("Expected indexed instructions", bin.totalInsnCount > 0)

        val adrInsn = bin.decodeInsnAtAddr(0x4AA0L)
        assertNotNull(adrInsn)
        assertEquals("adr", adrInsn!!.mnemonic)
        assertTrue("Expected inline string comment", adrInsn.autoComment.contains("NativeLoader"))

        val mapper = DisasmRowMapper(bin)
        assertTrue("Expected virtualized rows >= totalInsnCount", mapper.totalRowCount >= bin.totalInsnCount)
        val jniRow = mapper.rowPositionForAddr(0x4A80L)
        assertNotNull("Expected row position for JNI_OnLoad", jniRow)
        val mapped = mapper.getRow(jniRow!!)
        assertTrue("Expected function banner at JNI_OnLoad", mapped is DisasmRowMapper.MappedRow.Banner)
    }

    @Test
    fun cfgAndPseudocodeWorkOnJniOnLoad() {
        val bin = ElfParser.parse("libmain.so", SampleBinary.buildSampleSo())
        val jni = bin.functions.first { it.rawName == "JNI_OnLoad" }
        val cfg = ControlFlowAnalyzer.buildCfg(bin, jni)
        assertTrue("Expected multiple basic blocks for JNI_OnLoad", cfg.blocks.size >= 3)
        assertTrue("Expected branch edges", cfg.edges.any { it.kind == "TRUE" } && cfg.edges.any { it.kind == "FALSE" })

        val pseudo = PseudocodeGenerator.generate(bin, jni, "JNI_OnLoad")
        assertTrue("Expected inferred AAPCS64 header: $pseudo", pseudo.contains("__int64 JNI_OnLoad("))
        assertTrue(pseudo.contains("com/unity3d/player/NativeLoader"))
        assertTrue(pseudo.contains("if ("))

        // Verify demangled C++ names with existing parameter lists do not get double parentheses
        val cppPseudo = PseudocodeGenerator.generate(bin, jni, "_ZN10GameEngine4InitEi")
        val headerLine = cppPseudo.lineSequence().drop(1).first()
        assertFalse("Header should not emit double parentheses: $headerLine", headerLine.contains(")("))
        assertTrue("Should emit clean C++ signature: $headerLine", headerLine == "__int64 GameEngine::Init(int)")
    }

    @Test
    fun scriptEngineExecutesReferenceOverviewScript() {
        val bin = ElfParser.parse("libmain.so", SampleBinary.buildSampleSo())
        val out = ScriptEngine.run(ScriptEngine.DEFAULT_SCRIPT, bin, HashMap(), HashMap())
        assertTrue("Output should include library name", out.contains("libmain.so"))
        assertTrue("Output should include Biggest functions", out.contains("Biggest functions:"))
        assertTrue("Output should list JNI_OnLoad", out.contains("JNI_OnLoad"))
        assertFalse("Should not produce ScriptError: $out", out.contains("ScriptError"))
    }

    @Test
    fun largeTextSectionOverOneMegabyteHasZeroCapAndStreamsFullLst() {
        val insnCount = 550_000
        val textSize = insnCount * 4
        val textOff = 0x1000
        val textVaddr = 0x10000L
        val shstrtab = "\u0000.text\u0000.shstrtab\u0000".toByteArray(Charsets.US_ASCII)
        val shstrOff = textOff + textSize
        val shOff = (shstrOff + shstrtab.size + 7) and 7.inv()
        val totalSize = shOff + 3 * 64

        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0x7F); buf.put('E'.code.toByte()); buf.put('L'.code.toByte()); buf.put('F'.code.toByte())
        buf.put(2); buf.put(1); buf.put(1); buf.put(0)
        buf.position(16)
        buf.putShort(3) // ET_DYN
        buf.putShort(183) // EM_AARCH64
        buf.putInt(1)
        buf.putLong(textVaddr)
        buf.putLong(0L)
        buf.putLong(shOff.toLong())
        buf.putInt(0)
        buf.putShort(64)
        buf.putShort(56)
        buf.putShort(0)
        buf.putShort(64)
        buf.putShort(3)
        buf.putShort(2)

        buf.position(textOff)
        for (i in 0 until insnCount) {
            val word = when (i % 4) {
                0 -> 0xA9BF7BFD.toInt() // stp x29, x30, [sp, #-16]!
                1 -> 0x910003FD.toInt() // mov x29, sp
                2 -> 0x9B027C20.toInt() // mul x0, x1, x2
                else -> 0xD65F03C0.toInt() // ret
            }
            buf.putInt(word)
        }

        buf.position(shstrOff)
        buf.put(shstrtab)

        buf.position(shOff + 64)
        buf.putInt(1); buf.putInt(1); buf.putLong(6L)
        buf.putLong(textVaddr); buf.putLong(textOff.toLong()); buf.putLong(textSize.toLong())
        buf.putInt(0); buf.putInt(0); buf.putLong(4L); buf.putLong(0L)

        buf.position(shOff + 128)
        buf.putInt(7); buf.putInt(3); buf.putLong(0L)
        buf.putLong(0L); buf.putLong(shstrOff.toLong()); buf.putLong(shstrtab.size.toLong())
        buf.putInt(0); buf.putInt(0); buf.putLong(1L); buf.putLong(0L)

        val bin = ElfParser.parse("liblarge.so", buf.array())
        assertEquals("Expected all 550,000 instructions indexed without 1MB cap", insnCount, bin.totalInsnCount)

        val lastAddr = textVaddr + (insnCount - 1).toLong() * 4L
        val lastInsn = bin.decodeInsnAtAddr(lastAddr)
        assertNotNull("Expected last instruction to decode", lastInsn)
        assertEquals("ret", lastInsn!!.mnemonic)

        val mapper = DisasmRowMapper(bin)
        val lastRowPos = mapper.rowPositionForAddr(lastAddr)
        assertNotNull("Expected row mapping for last instruction", lastRowPos)
        assertTrue(lastRowPos!! >= insnCount - 1)

        var streamedBytes = 0L
        val countingOs = object : java.io.OutputStream() {
            override fun write(b: Int) { streamedBytes++ }
            override fun write(b: ByteArray, off: Int, len: Int) { streamedBytes += len }
        }
        val t0 = System.nanoTime()
        val fastRes = ExportManager.writeFullLstFast(countingOs, bin, emptyMap(), emptyMap())
        val elapsedMs = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
        val mbPerSec = (fastRes.bytesWritten / (1024.0 * 1024.0)) / (elapsedMs / 1000.0)
        println("BENCH_LST_FAST: ${fastRes.lineCount} insns, ${fastRes.bytesWritten} bytes in ${elapsedMs}ms (${"%.1f".format(mbPerSec)} MB/s)")
        assertFalse(fastRes.cancelled)
        assertEquals("Expected every instruction exported to .lst", insnCount.toLong(), fastRes.lineCount)
        assertEquals(fastRes.bytesWritten, streamedBytes)
        assertTrue("Expected >22MB section-prefixed .lst output for 550k insns, got $streamedBytes", streamedBytes > 22_000_000L)
    }

    private fun decodeSingleWord(
        word: Int,
        addr: Long = 0x1000L,
        adrpPages: MutableMap<Int, Long> = HashMap(),
        strings: Map<Long, ElfString> = emptyMap()
    ): Instruction {
        val arr = ByteArray(4)
        arr[0] = (word and 0xFF).toByte()
        arr[1] = ((word ushr 8) and 0xFF).toByte()
        arr[2] = ((word ushr 16) and 0xFF).toByte()
        arr[3] = ((word ushr 24) and 0xFF).toByte()
        return ArmDisassembler.decodeSingle(arr, 0, addr, Arch.ARM64, true, adrpPages, strings)
    }

    @Test
    fun expandedArm64DecoderHandlesArithmeticBitfieldFpAtomicsBarriersAndFixes() {
        val mul = decodeSingleWord(0x9B027C20.toInt())
        assertEquals("mul", mul.mnemonic)
        assertEquals("x0, x1, x2", mul.operands)

        val csel = decodeSingleWord(0x9A820020.toInt())
        assertEquals("csel", csel.mnemonic)
        assertEquals("x0, x1, x2, eq", csel.operands)

        val cset = decodeSingleWord(0x9A9F17E0.toInt())
        assertEquals("cset", cset.mnemonic)
        assertEquals("x0, eq", cset.operands)

        val lsl = decodeSingleWord(0xD37DF020.toInt())
        assertEquals("lsl", lsl.mnemonic)
        assertEquals("x0, x1, #3", lsl.operands)

        val lsr = decodeSingleWord(0xD344FC20.toInt())
        assertEquals("lsr", lsr.mnemonic)
        assertEquals("x0, x1, #4", lsr.operands)

        val ubfx = decodeSingleWord(0xD3483C20.toInt())
        assertEquals("ubfx", ubfx.mnemonic)
        assertEquals("x0, x1, #8, #8", ubfx.operands)

        val andImm = decodeSingleWord(0x92401C20.toInt())
        assertEquals("and", andImm.mnemonic)
        assertEquals("x0, x1, #0xff", andImm.operands)

        // Bug fix #3: Illegal 32-bit logical immediate with N=1 must decode as dcd, NOT #0x0
        val illegalLogImm = decodeSingleWord(0x12401C20) // sf=0, opc=0, N=1
        assertEquals("dcd", illegalLogImm.mnemonic)

        // Bug fix #4: Illegal 32-bit bitfield (sf=0, N=1) and opc=3 must decode as dcd
        val illegalBfmN = decodeSingleWord(0x53401C20) // sf=0, opc=2, N=1
        assertEquals("dcd", illegalBfmN.mnemonic)
        val illegalBfmOpc3 = decodeSingleWord(0xF3401C20.toInt()) // sf=1, opc=3
        assertEquals("dcd", illegalBfmOpc3.mnemonic)

        // Bug fix #5: Unscaled LDUR* / STUR* mnemonics
        assertEquals("ldurb", decodeSingleWord(0x38400020).mnemonic)
        assertEquals("sturb", decodeSingleWord(0x38000020).mnemonic)
        assertEquals("ldurh", decodeSingleWord(0x78400020).mnemonic)
        assertEquals("ldursw", decodeSingleWord(0xB8800020.toInt()).mnemonic)
        assertEquals("ldur", decodeSingleWord(0xF8400020.toInt()).mnemonic)
        assertEquals("stur", decodeSingleWord(0xF8000020.toInt()).mnemonic)

        // Bug fix #6: ARMv8 Crypto (AESD must NOT collide with NEON CNT!)
        val aese = decodeSingleWord(0x4E284820)
        assertEquals("aese", aese.mnemonic)
        val aesd = decodeSingleWord(0x4E285820)
        assertEquals("aesd", aesd.mnemonic)
        assertEquals("v0.16b, v1.16b", aesd.operands)
        val aesmc = decodeSingleWord(0x4E286820)
        assertEquals("aesmc", aesmc.mnemonic)
        val sha256h = decodeSingleWord(0x5E024020)
        assertEquals("sha256h", sha256h.mnemonic)
        val pmull = decodeSingleWord(0x0EE2E020)
        assertEquals("pmull", pmull.mnemonic)

        // Bug fix #2: BL clears caller-saved X0..X18 adrpPages but preserves callee-saved X19..X28
        val pages = HashMap<Int, Long>()
        pages[0] = 0x20000L
        pages[19] = 0x30000L
        val bl = decodeSingleWord(0x94000010.toInt(), 0x1000L, pages)
        assertEquals("bl", bl.mnemonic)
        assertFalse("BL must clear caller-saved X0 ADRP state", pages.containsKey(0))
        assertTrue("BL must preserve callee-saved X19 ADRP state", pages.containsKey(19))

        assertEquals("fadd", decodeSingleWord(0x1E622820).mnemonic)
        assertEquals("fmov", decodeSingleWord(0x9E670020.toInt()).mnemonic)
        assertEquals("dmb", decodeSingleWord(0xD5033BBF.toInt()).mnemonic)
        assertEquals("ldar", decodeSingleWord(0xC8DFFC20.toInt()).mnemonic)
        assertEquals("paciasp", decodeSingleWord(0xD503233F.toInt()).mnemonic)
    }

    @Test
    fun rustV0AndItaniumCppDemanglerWorkCorrectly() {
        val rustSimple = CppDemangler.demangle("_RNvCs1234_9my_module4init")
        assertEquals("my_module::init", rustSimple)

        val rustGeneric = CppDemangler.demangle("_RNvINvCs1234_4core3vecE4push")
        assertTrue("Expected core::vec::push, got $rustGeneric", rustGeneric.contains("core::vec") && rustGeneric.endsWith("push"))

        val cpp = CppDemangler.demangle("_ZN10GameEngine4InitEP7_JNIEnv")
        assertTrue("Expected GameEngine::Init(...), got $cpp", cpp.startsWith("GameEngine::Init("))
    }

    @Test
    fun arm64PatcherAssemblesInvertsBranchesAndVerifiesUniqueAob() {
        // Branch inverter: B.EQ <-> B.NE, CBZ <-> CBNZ, TBZ <-> TBNZ
        val beq = 0x54000040 // b.eq +8
        val invBeq = Arm64Patcher.invertBranchBytes(beq)
        assertNotNull(invBeq)
        assertTrue(invBeq!!.second.contains("b.eq -> b.ne"))
        val invBeqWord = (invBeq.first[0].toInt() and 0xFF) or
            ((invBeq.first[1].toInt() and 0xFF) shl 8) or
            ((invBeq.first[2].toInt() and 0xFF) shl 16) or
            ((invBeq.first[3].toInt() and 0xFF) shl 24)
        assertEquals("b.ne", decodeSingleWord(invBeqWord).mnemonic)

        val cbz = 0xB4000040.toInt() // cbz x0, +8
        val invCbz = Arm64Patcher.invertBranchBytes(cbz)
        assertNotNull(invCbz)
        assertTrue(invCbz!!.second.contains("cbz -> cbnz"))

        // Mini-assembler round-trip
        val (movBytes, _) = Arm64Patcher.assembleInstruction("mov x0, #42", 0x1000L)
        val movWord = ByteBuffer.wrap(movBytes).order(ByteOrder.LITTLE_ENDIAN).int
        val movInsn = decodeSingleWord(movWord, 0x1000L)
        assertEquals("mov", movInsn.mnemonic)
        assertEquals("x0, #0x2a", movInsn.operands)

        val (bBytes, _) = Arm64Patcher.assembleInstruction("b 0x1020", 0x1000L)
        val bWord = ByteBuffer.wrap(bBytes).order(ByteOrder.LITTLE_ENDIAN).int
        val bInsn = decodeSingleWord(bWord, 0x1000L)
        assertEquals("b", bInsn.mnemonic)
        assertEquals(0x1020L, bInsn.targetAddr)

        val (addBytes, _) = Arm64Patcher.assembleInstruction("add x1, x2, #0x10", 0x1000L)
        val addWord = ByteBuffer.wrap(addBytes).order(ByteOrder.LITTLE_ENDIAN).int
        val addInsn = decodeSingleWord(addWord, 0x1000L)
        assertEquals("add", addInsn.mnemonic)
        assertEquals("x1, x2, #0x10", addInsn.operands)

        // Self-verifying unique AOB on SampleBinary
        val bin = ElfParser.parse("libmain.so", SampleBinary.buildSampleSo())
        val (sig, matchCount) = Arm64Patcher.generateUniqueByteSignature(bin, 0x4A80L)
        assertTrue("Expected non-empty AOB signature", sig.isNotEmpty())
        assertEquals("Generated AOB signature should match uniquely once", 1, matchCount)
        val expectedOff = BinaryAnalytics.vaddrToFileOffset(bin, 0x4A80L)!!
        val hits = BinaryAnalytics.searchPattern(bin.buffer, sig, 4)
        assertEquals(1, hits.size)
        assertEquals(expectedOff, hits[0])
    }

    @Test
    fun binaryBufferSliceAndThreadSafePatchOverlayWork() {
        val tmp = java.io.File.createTempFile("droidlens_slice_", ".bin")
        try {
            val payload = ByteArray(128) { it.toByte() }
            tmp.writeBytes(payload)
            val slice = BinaryBuffer.fromFileSlice(tmp, 16L, 32L)
            try {
                assertEquals(32, slice.size)
                assertEquals(16, slice.getU8(0))
                assertEquals(47, slice.getU8(31))

                assertTrue(slice.applyPatch(0, 0x1000L, byteArrayOf(0x1F, 0x20, 0x03, 0xD5.toByte()), "NOP"))
                assertEquals(1, slice.patchCount)
                assertEquals(0x1F, slice.getU8(0))
                assertNotNull(slice.undoLastPatch())
                assertEquals(0, slice.patchCount)
                assertEquals(16, slice.getU8(0))
            } finally {
                slice.closeQuietly()
            }
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun analyticsNibbleWildcardsTbiUntaggingAndMultiHitScanWork() {
        // TBI pointer untagging (strip top byte 0xB4)
        assertEquals(0x0000007A12345678L, BinaryAnalytics.untagArm64Pointer(0xB400007A12345678uL.toLong()))
        assertEquals(0x4A80L, BinaryAnalytics.untagArm64Pointer(0x4A80L))

        val bin = ElfParser.parse("libmain.so", SampleBinary.buildSampleSo())
        // Nibble wildcard search for first instruction of JNI_OnLoad
        val jniOff = BinaryAnalytics.vaddrToFileOffset(bin, 0x4A80L)!!
        val raw0 = bin.buffer.getU8(jniOff)
        val raw1 = bin.buffer.getU8(jniOff + 1)
        val nibblePattern = "%X? ?%X".format((raw0 ushr 4) and 0xF, raw1 and 0xF)
        val hits = BinaryAnalytics.searchPattern(bin.buffer, nibblePattern, 32)
        assertTrue("Expected nibble wildcard match at 0x4A80 (off=$jniOff)", hits.contains(jniOff))

        // Verify two ARMv8 AESE hits >256 bytes apart in the same 64 KB chunk are BOTH discovered (Bug fix #13)
        val textOff = 0x1000
        val textVaddr = 0x10000L
        val insnCount = 256 // 1024 bytes (single 64 KB chunk)
        val textSize = insnCount * 4
        val shstrtab = "\u0000.text\u0000.shstrtab\u0000".toByteArray(Charsets.US_ASCII)
        val shstrOff = textOff + textSize
        val shOff = (shstrOff + shstrtab.size + 7) and 7.inv()
        val buf = ByteBuffer.allocate(shOff + 3 * 64).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0x7F); buf.put('E'.code.toByte()); buf.put('L'.code.toByte()); buf.put('F'.code.toByte())
        buf.put(2); buf.put(1); buf.put(1); buf.put(0)
        buf.position(16); buf.putShort(3); buf.putShort(183); buf.putInt(1)
        buf.putLong(textVaddr); buf.putLong(0L); buf.putLong(shOff.toLong()); buf.putInt(0)
        buf.putShort(64); buf.putShort(56); buf.putShort(0); buf.putShort(64); buf.putShort(3); buf.putShort(2)
        buf.position(textOff)
        for (i in 0 until insnCount) {
            val w = when (i) {
                4 -> 0x4E284820 // AESE #1 at +0x10
                100 -> 0x4E284820 // AESE #2 at +0x190 (>256 bytes later!)
                else -> 0xD503201F.toInt() // NOP
            }
            buf.putInt(w)
        }
        buf.position(shstrOff); buf.put(shstrtab)
        buf.position(shOff + 64); buf.putInt(1); buf.putInt(1); buf.putLong(6L)
        buf.putLong(textVaddr); buf.putLong(textOff.toLong()); buf.putLong(textSize.toLong())
        buf.putInt(0); buf.putInt(0); buf.putLong(4L); buf.putLong(0L)
        buf.position(shOff + 128); buf.putInt(7); buf.putInt(3); buf.putLong(0L)
        buf.putLong(0L); buf.putLong(shstrOff.toLong()); buf.putLong(shstrtab.size.toLong())
        buf.putInt(0); buf.putInt(0); buf.putLong(1L); buf.putLong(0L)

        val cryptoBin = ElfParser.parse("libcrypto_test.so", buf.array())
        val cryptoHits = BinaryAnalytics.scanCryptoPrimitives(cryptoBin).filter { it.title.contains("AESE") }
        assertEquals("Both AESE hits in same 64 KB chunk must be detected", 2, cryptoHits.size)
    }

    @Test
    fun strippedElf64RecoversEhFrameHdrAndSwitchJumpTable() {
        // Build a stripped ELF64 (e_shnum=0) with PT_LOAD (16 KB aligned) + PT_GNU_EH_FRAME (.eh_frame_hdr)
        // containing a switch table function using ADRP + ADD + LDRSW + ADD + BR.
        val totalSize = 0x5000
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        val textVaddr = 0x1000L
        val textOff = 0x1000
        val tableVaddr = 0x1100L
        val tableOff = 0x1100
        val ehHdrVaddr = 0x2000L
        val ehHdrOff = 0x2000

        // ELF64 header (e_shnum = 0, e_phnum = 2)
        buf.put(0x7F); buf.put('E'.code.toByte()); buf.put('L'.code.toByte()); buf.put('F'.code.toByte())
        buf.put(2); buf.put(1); buf.put(1); buf.put(0)
        buf.position(16); buf.putShort(3); buf.putShort(183); buf.putInt(1)
        buf.putLong(textVaddr) // e_entry
        buf.putLong(64L) // e_phoff
        buf.putLong(0L) // e_shoff = 0 (stripped!)
        buf.putInt(0)
        buf.putShort(64); buf.putShort(56); buf.putShort(2) // 2 program headers
        buf.putShort(64); buf.putShort(0); buf.putShort(0) // 0 section headers

        // PHDR 0: PT_LOAD (RX, p_align = 0x4000 = 16 KB)
        buf.position(64)
        buf.putInt(1) // PT_LOAD
        buf.putInt(5) // PF_R | PF_X
        buf.putLong(0L); buf.putLong(0L); buf.putLong(0L)
        buf.putLong(totalSize.toLong()); buf.putLong(totalSize.toLong()); buf.putLong(0x4000L)

        // PHDR 1: PT_GNU_EH_FRAME
        buf.position(64 + 56)
        buf.putInt(0x6474E550) // PT_GNU_EH_FRAME
        buf.putInt(4) // PF_R
        buf.putLong(ehHdrOff.toLong()); buf.putLong(ehHdrVaddr); buf.putLong(ehHdrVaddr)
        buf.putLong(32L); buf.putLong(32L); buf.putLong(4L)

        // Function at 0x1000 (ADRP x8, 0x1000; ADD x8, x8, #0x100; LDRSW x9, [x8, x0, lsl #2]; ADD x9, x8, x9; BR x9)
        // Case 0 at 0x1014 (delta = 0x1014 - 0x1100 = -0xEC)
        // Case 1 at 0x1018 (delta = 0x1018 - 0x1100 = -0xE8)
        buf.position(textOff)
        buf.putInt(0x90000008.toInt()) // adrp x8, 0x1000
        buf.putInt(0x91040108.toInt()) // add x8, x8, #0x100
        buf.putInt(0xB8A07909.toInt()) // ldrsw x9, [x8, x0, lsl #2]
        buf.putInt(0x8B090109.toInt()) // add x9, x8, x9
        buf.putInt(0xD61F0120.toInt()) // br x9
        buf.putInt(0xD65F03C0.toInt()) // 0x1014: ret (case 0)
        buf.putInt(0xD65F03C0.toInt()) // 0x1018: ret (case 1)

        // Jump table at 0x1100
        buf.position(tableOff)
        buf.putInt((0x1014L - tableVaddr).toInt())
        buf.putInt((0x1018L - tableVaddr).toInt())

        // .eh_frame_hdr at 0x2000 (version=1, ptrEnc=0x1B, fdeCountEnc=0x03, tableEnc=0x3B [datarel|sdata4])
        buf.position(ehHdrOff)
        buf.put(1); buf.put(0x1B); buf.put(0x03); buf.put(0x3B)
        buf.putInt(0x20) // eh_frame_ptr
        buf.putInt(1) // fde_count = 1
        buf.putInt((0x1000L - ehHdrVaddr).toInt()) // initial_location = 0x1000
        buf.putInt(0x40) // fde_ptr

        val bin = ElfParser.parse("libstripped.so", buf.array())
        assertTrue("Expected sectionHeadersStripped=true", bin.sectionHeadersStripped)
        assertTrue("Expected 16 KB alignment compatibility", bin.has16KbPageCompat)
        assertEquals("Expected 1 function recovered from .eh_frame_hdr", 1, bin.ehFrameFuncCount)

        val fn = ElfFunction(0x1000L, 0x20L, "switch_fn")
        val cfg = ControlFlowAnalyzer.buildCfg(bin, fn)
        assertTrue("Expected switch targets 0x1014 & 0x1018 recovered into CFG blocks", cfg.blocks.any { it.startAddr == 0x1014L } && cfg.blocks.any { it.startAddr == 0x1018L })
    }

    @Test
    fun projectStoreUndoRedoRestoresAnnotations() {
        val addr = 0x99990L
        ProjectStore.renames.remove(addr)
        ProjectStore.recordRename(addr, "CustomInit")
        assertEquals("CustomInit", ProjectStore.renames[addr])
        assertTrue(ProjectStore.canUndo)

        ProjectStore.undoEdit()
        assertNull(ProjectStore.renames[addr])
        assertTrue(ProjectStore.canRedo)

        ProjectStore.redoEdit()
        assertEquals("CustomInit", ProjectStore.renames[addr])
        ProjectStore.renames.remove(addr)
    }

    @Test
    fun movOrrDoesNotCollideWithStnpAndAdrpEmitsOffComments() {
        // Real screenshot opcodes from libil2cpp.so that previously misdecoded as stnp
        val cases = listOf(
            0xAA0003F0.toInt() to ("mov" to "x16, x0"),
            0xAA0003E1.toInt() to ("mov" to "x1, x0"),
            0xAA0003F3.toInt() to ("mov" to "x19, x0"),
            0xAA0103F4.toInt() to ("mov" to "x20, x1"),
            0xAA0803E1.toInt() to ("mov" to "x1, x8")
        )
        for ((word, expected) in cases) {
            val insn = decodeSingleWord(word)
            assertEquals("Expected ${expected.first} for 0x${word.toUInt().toString(16)}", expected.first, insn.mnemonic)
            assertEquals("Expected ${expected.second} for 0x${word.toUInt().toString(16)}", expected.second, insn.operands)
        }

        // Real STNP (bit 25 = 0) must still decode as stnp
        val stnp = decodeSingleWord(0xA80003F0.toInt())
        assertEquals("stnp", stnp.mnemonic)
        assertEquals("x16, x0, [sp]", stnp.operands)

        // ADRP + ADD (non-string data target) -> "; off_..."
        val pages = HashMap<Int, Long>()
        val adrp = decodeSingleWord(0x90000000.toInt(), addr = 0x31B8FCCL, adrpPages = pages)
        assertEquals("adrp", adrp.mnemonic)
        val add = decodeSingleWord(0x9135C000.toInt(), addr = 0x31B8FD0L, adrpPages = pages)
        assertEquals("add", add.mnemonic)
        assertTrue("Expected off_ comment, got '${add.autoComment}'", add.autoComment.startsWith("off_"))

        // ADRP + LDR (non-string GOT target) -> "; [off_...]"
        pages.clear()
        decodeSingleWord(0x90000008.toInt(), addr = 0x31B8FE0L, adrpPages = pages)
        val ldr = decodeSingleWord(0xF9401108.toInt(), addr = 0x31B8FE4L, adrpPages = pages) // ldr x8, [x8, #0x20]
        assertEquals("ldr", ldr.mnemonic)
        assertTrue("Expected [off_...] comment, got '${ldr.autoComment}'", ldr.autoComment.startsWith("[off_") && ldr.autoComment.endsWith("]"))
    }

    @Test
    fun multiSectionIl2CppBlDiscoveryAndFastLstExportProgressCancelWork() {
        // Build ELF64 with TWO executable sections: .text and il2cpp
        val textOff = 0x1000
        val textVaddr = 0x10000L
        val textSize = 16 // 4 insns
        val il2cppOff = 0x2000
        val il2cppVaddr = 0x20000L
        val il2cppSize = 32 // 8 insns
        val shstrtab = "\u0000.text\u0000il2cpp\u0000.shstrtab\u0000".toByteArray(Charsets.US_ASCII)
        val shstrOff = 0x3000
        val shOff = 0x3100
        val buf = ByteBuffer.allocate(shOff + 4 * 64).order(ByteOrder.LITTLE_ENDIAN)

        buf.put(0x7F); buf.put('E'.code.toByte()); buf.put('L'.code.toByte()); buf.put('F'.code.toByte())
        buf.put(2); buf.put(1); buf.put(1); buf.put(0)
        buf.position(16); buf.putShort(3); buf.putShort(183); buf.putInt(1)
        buf.putLong(textVaddr); buf.putLong(0L); buf.putLong(shOff.toLong()); buf.putInt(0)
        buf.putShort(64); buf.putShort(56); buf.putShort(0); buf.putShort(64); buf.putShort(4); buf.putShort(3)

        // .text at 0x10000: bti c; bl 0x20000 (into il2cpp!); mov x1, x0; ret
        buf.position(textOff)
        buf.putInt(0xD503245F.toInt()) // bti c
        val blDelta = ((il2cppVaddr - (textVaddr + 4L)) shr 2).toInt() and 0x03FFFFFF
        buf.putInt(0x94000000.toInt() or blDelta) // bl 0x20000
        buf.putInt(0xAA0003E1.toInt()) // mov x1, x0
        buf.putInt(0xD65F03C0.toInt()) // ret

        // il2cpp at 0x20000: stp x29, x30, [sp, #-16]!; adrp x0, 0x20000; add x0, x0, #0x10; ret; + 4 nops
        buf.position(il2cppOff)
        buf.putInt(0xA9BF7BFD.toInt()) // stp x29, x30, [sp, #-0x10]!
        buf.putInt(0x90000000.toInt()) // adrp x0, 0x20000
        buf.putInt(0x91004000.toInt()) // add x0, x0, #0x10
        buf.putInt(0xD65F03C0.toInt()) // ret
        for (k in 0 until 4) buf.putInt(0xD503201F.toInt())

        buf.position(shstrOff); buf.put(shstrtab)
        // Sec 1: .text
        buf.position(shOff + 64); buf.putInt(1); buf.putInt(1); buf.putLong(6L)
        buf.putLong(textVaddr); buf.putLong(textOff.toLong()); buf.putLong(textSize.toLong())
        buf.putInt(0); buf.putInt(0); buf.putLong(4L); buf.putLong(0L)
        // Sec 2: il2cpp
        buf.position(shOff + 128); buf.putInt(7); buf.putInt(1); buf.putLong(6L)
        buf.putLong(il2cppVaddr); buf.putLong(il2cppOff.toLong()); buf.putLong(il2cppSize.toLong())
        buf.putInt(0); buf.putInt(0); buf.putLong(4L); buf.putLong(0L)
        // Sec 3: .shstrtab
        buf.position(shOff + 192); buf.putInt(14); buf.putInt(3); buf.putLong(0L)
        buf.putLong(0L); buf.putLong(shstrOff.toLong()); buf.putLong(shstrtab.size.toLong())
        buf.putInt(0); buf.putInt(0); buf.putLong(1L); buf.putLong(0L)

        val bin = ElfParser.parse("libil2cpp_mini.so", buf.array())
        assertTrue("Expected BL target inside il2cpp (0x20000) discovered", bin.functions.any { it.addr == il2cppVaddr })

        // Verify HexLens-parity format (.text:XXXXXXXX  BIGENDIAN  mnem ops) + ADRP off_ comment + progress 100%
        val baos = java.io.ByteArrayOutputStream()
        var lastDone = 0L
        var lastTotal = 0L
        val res = ExportManager.writeFullLstFast(baos, bin, emptyMap(), emptyMap()) { done, total, _ ->
            lastDone = done; lastTotal = total; true
        }
        assertFalse(res.cancelled)
        assertEquals(12L, res.lineCount)
        assertEquals(lastTotal, lastDone)
        val txt = baos.toString("UTF-8")
        assertTrue("Expected section prefix & big-endian hex word for BTI C:\n$txt", txt.contains(".text:00010000  D503245F  bti     c"))
        assertTrue("Expected MOV x1, x0 (NOT stnp!) in fast .lst:\n$txt", txt.contains(".text:00010008  AA0003E1  mov     x1, x0"))
        assertTrue("Expected il2cpp section prefix & ADRP off_ comment:\n$txt", txt.contains("il2cpp:00020008  91004000  add     x0, x0, #0x10 ; off_20010"))

        // Verify immediate cancellation works cleanly
        val cancelOut = java.io.ByteArrayOutputStream()
        val cancelledRes = ExportManager.writeFullLstFast(cancelOut, bin, emptyMap(), emptyMap()) { _, _, _ -> false }
        assertTrue("Expected cancelled=true when callback returns false", cancelledRes.cancelled)
    }

    @Test
    fun pieTrampolineAndSppDiffingWork() {
        // 12-byte PIE trampoline (±4 GiB far jump beyond B's ±128 MB range!)
        val fromPc = 0x10000L
        val farTarget = 0x18000340L // +384 MB away (> ±128 MB B limit!)
        val (trampBytes, desc) = Arm64Patcher.assembleInstruction("trampoline 0x18000340", fromPc)
        assertEquals("Expected 12-byte PIE trampoline", 12, trampBytes.size)
        assertTrue(desc.contains("ADRP+ADD+BR X16"))

        val pages = HashMap<Int, Long>()
        val i0 = ArmDisassembler.decodeSingle(trampBytes, 0, fromPc, Arch.ARM64, true, pages, emptyMap())
        val i1 = ArmDisassembler.decodeSingle(trampBytes, 4, fromPc + 4, Arch.ARM64, true, pages, emptyMap())
        val i2 = ArmDisassembler.decodeSingle(trampBytes, 8, fromPc + 8, Arch.ARM64, true, pages, emptyMap())
        assertEquals("adrp", i0.mnemonic)
        assertEquals("add", i1.mnemonic)
        assertEquals(farTarget, i1.targetAddr)
        assertEquals("br", i2.mnemonic)
        assertEquals("x16", i2.operands)

        // Small Primes Product diffing on SampleBinary matches functions reliably
        val binA = ElfParser.parse("libA.so", SampleBinary.buildSampleSo())
        val binB = ElfParser.parse("libB.so", SampleBinary.buildSampleSo())
        val subAddr = binA.functions.first { it.rawName == "sub_4CE4" }.addr
        val newRenames = HashMap<Long, String>()
        val newComments = HashMap<Long, String>()
        val diff = DiffAnalyzer.compareAndCopyNames(
            current = binB,
            older = binA,
            olderRenames = mapOf(subAddr to "VerifyLicenseSig"),
            olderComments = mapOf(subAddr to "Ported via SPP"),
            currentRenames = newRenames,
            currentComments = newComments
        )
        assertEquals("VerifyLicenseSig", newRenames[subAddr])
        assertEquals("Ported via SPP", newComments[subAddr])
        assertTrue("Expected SPP match count >= 1", diff.matchedByBytes >= 1)
    }
}
