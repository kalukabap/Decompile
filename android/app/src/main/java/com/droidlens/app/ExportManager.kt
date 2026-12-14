package com.droidlens.app

import java.io.BufferedWriter
import java.io.ByteArrayOutputStream
import java.io.OutputStream

object ExportManager {

    data class ExportResult(
        val lineCount: Long,
        val bytesWritten: Long,
        val cancelled: Boolean
    )

    private val HEX_UPPER = byteArrayOf(
        '0'.code.toByte(), '1'.code.toByte(), '2'.code.toByte(), '3'.code.toByte(),
        '4'.code.toByte(), '5'.code.toByte(), '6'.code.toByte(), '7'.code.toByte(),
        '8'.code.toByte(), '9'.code.toByte(), 'A'.code.toByte(), 'B'.code.toByte(),
        'C'.code.toByte(), 'D'.code.toByte(), 'E'.code.toByte(), 'F'.code.toByte()
    )

    private val HEX_LOWER = byteArrayOf(
        '0'.code.toByte(), '1'.code.toByte(), '2'.code.toByte(), '3'.code.toByte(),
        '4'.code.toByte(), '5'.code.toByte(), '6'.code.toByte(), '7'.code.toByte(),
        '8'.code.toByte(), '9'.code.toByte(), 'a'.code.toByte(), 'b'.code.toByte(),
        'c'.code.toByte(), 'd'.code.toByte(), 'e'.code.toByte(), 'f'.code.toByte()
    )

    private val REG_X_ZR: Array<ByteArray> = Array(32) { i ->
        (if (i == 31) "xzr" else "x$i").toByteArray(Charsets.US_ASCII)
    }
    private val REG_X_SP: Array<ByteArray> = Array(32) { i ->
        (if (i == 31) "sp" else "x$i").toByteArray(Charsets.US_ASCII)
    }
    private val REG_W_ZR: Array<ByteArray> = Array(32) { i ->
        (if (i == 31) "wzr" else "w$i").toByteArray(Charsets.US_ASCII)
    }
    private val REG_W_SP: Array<ByteArray> = Array(32) { i ->
        (if (i == 31) "wsp" else "w$i").toByteArray(Charsets.US_ASCII)
    }
    private val SIMD_B: Array<ByteArray> = Array(32) { i -> "b$i".toByteArray(Charsets.US_ASCII) }
    private val SIMD_H: Array<ByteArray> = Array(32) { i -> "h$i".toByteArray(Charsets.US_ASCII) }
    private val SIMD_S: Array<ByteArray> = Array(32) { i -> "s$i".toByteArray(Charsets.US_ASCII) }
    private val SIMD_D: Array<ByteArray> = Array(32) { i -> "d$i".toByteArray(Charsets.US_ASCII) }
    private val SIMD_Q: Array<ByteArray> = Array(32) { i -> "q$i".toByteArray(Charsets.US_ASCII) }

    private val COND_BYTES: Array<ByteArray> = arrayOf(
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
    ).map { it.toByteArray(Charsets.US_ASCII) }.toTypedArray()

    private val BCOND_MNEM_BYTES: Array<ByteArray> = arrayOf(
        "b.eq", "b.ne", "b.cs", "b.cc", "b.mi", "b.pl", "b.vs", "b.vc",
        "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le", "b.al", "b.nv"
    ).map { it.toByteArray(Charsets.US_ASCII) }.toTypedArray()

    private val SHIFT_BYTES: Array<ByteArray> = arrayOf("lsl", "lsr", "asr", "ror")
        .map { it.toByteArray(Charsets.US_ASCII) }.toTypedArray()

    private val COMMA_SP = ", ".toByteArray(Charsets.US_ASCII)
    private val HASH_0X = "#0x".toByteArray(Charsets.US_ASCII)
    private val HASH_NEG_0X = "#-0x".toByteArray(Charsets.US_ASCII)
    private val ZERO_X = "0x".toByteArray(Charsets.US_ASCII)
    private val LSL_PREFIX = ", lsl #".toByteArray(Charsets.US_ASCII)
    private val SEMI_PREFIX = " ; ".toByteArray(Charsets.US_ASCII)
    private val OFF_PREFIX = "off_".toByteArray(Charsets.US_ASCII)
    private val BRACKET_OFF_PREFIX = "[off_".toByteArray(Charsets.US_ASCII)
    private val LOC_PREFIX = "loc_".toByteArray(Charsets.US_ASCII)
    private val TWO_SPACES = "  ".toByteArray(Charsets.US_ASCII)

    /**
     * Unsynchronized, zero-allocation direct-byte buffered ASCII/UTF-8 writer (256 KB buffer).
     * Eliminates BufferedWriter synchronization locks and OutputStreamWriter char->byte transcoding
     * overhead so 18.6M+ instructions (~900 MB .lst) stream at raw flash I/O speed with near-zero GC.
     */
    internal class FastAsciiWriter(
        private val os: OutputStream,
        bufSize: Int = 262_144
    ) {
        private val buf = ByteArray(bufSize)
        private var pos = 0
        var totalBytesWritten: Long = 0L
            private set

        private fun ensure(needed: Int) {
            if (pos + needed > buf.size) {
                flushBuffer()
            }
        }

        private fun flushBuffer() {
            if (pos > 0) {
                os.write(buf, 0, pos)
                totalBytesWritten += pos.toLong()
                pos = 0
            }
        }

        fun writeByte(b: Int) {
            if (pos >= buf.size) flushBuffer()
            buf[pos++] = b.toByte()
        }

        fun writeBuffer(source: java.nio.ByteBuffer, start: Int, length: Int) {
            source.position(start)
            var remaining = length
            while (remaining > 0) {
                if (pos == buf.size) flushBuffer()
                val take = minOf(remaining, buf.size - pos)
                source.get(buf, pos, take)
                pos += take
                remaining -= take
            }
        }

        fun writeBytes(src: ByteArray) {
            val len = src.size
            if (len == 0) return
            if (pos + len > buf.size) {
                flushBuffer()
                if (len >= buf.size) {
                    os.write(src, 0, len)
                    totalBytesWritten += len.toLong()
                    return
                }
            }
            System.arraycopy(src, 0, buf, pos, len)
            pos += len
        }

        fun writeAscii(s: String) {
            val len = s.length
            if (len == 0) return
            if (pos + len <= buf.size) {
                for (i in 0 until len) {
                    val c = s[i].code
                    buf[pos++] = if (c < 128) c.toByte() else '?'.code.toByte()
                }
                return
            }
            var idx = 0
            while (idx < len) {
                if (pos >= buf.size) flushBuffer()
                val take = minOf(len - idx, buf.size - pos)
                for (k in 0 until take) {
                    val c = s[idx + k].code
                    buf[pos++] = if (c < 128) c.toByte() else '?'.code.toByte()
                }
                idx += take
            }
        }

        fun writeUtf8(s: String) {
            val len = s.length
            if (len == 0) return
            var asciiOnly = true
            for (i in 0 until len) {
                if (s[i].code >= 128) {
                    asciiOnly = false
                    break
                }
            }
            if (asciiOnly) {
                writeAscii(s)
            } else {
                writeBytes(s.toByteArray(Charsets.UTF_8))
            }
        }

        fun writeMnemPadded(mnem: ByteArray) {
            writeBytes(mnem)
            val pad = 8 - mnem.size
            if (pad > 0) writeSpaces(pad) else writeByte(' '.code)
        }

        fun writeMnemPadded(mnem: String) {
            writeAscii(mnem)
            val pad = 8 - mnem.length
            if (pad > 0) writeSpaces(pad) else writeByte(' '.code)
        }

        fun writeSpaces(count: Int) {
            if (count <= 0) return
            ensure(count)
            for (i in 0 until count) {
                buf[pos++] = ' '.code.toByte()
            }
        }

        fun writeHex8Upper(v: Long) {
            ensure(8)
            buf[pos++] = HEX_UPPER[((v ushr 28) and 0xFL).toInt()]
            buf[pos++] = HEX_UPPER[((v ushr 24) and 0xFL).toInt()]
            buf[pos++] = HEX_UPPER[((v ushr 20) and 0xFL).toInt()]
            buf[pos++] = HEX_UPPER[((v ushr 16) and 0xFL).toInt()]
            buf[pos++] = HEX_UPPER[((v ushr 12) and 0xFL).toInt()]
            buf[pos++] = HEX_UPPER[((v ushr 8) and 0xFL).toInt()]
            buf[pos++] = HEX_UPPER[((v ushr 4) and 0xFL).toInt()]
            buf[pos++] = HEX_UPPER[(v and 0xFL).toInt()]
        }

        fun writeHexUpper(v: Long) {
            if (v == 0L) {
                writeByte('0'.code)
                return
            }
            ensure(16)
            var started = false
            var shift = 60
            while (shift >= 0) {
                val nib = ((v ushr shift) and 0xFL).toInt()
                if (nib != 0 || started) {
                    started = true
                    buf[pos++] = HEX_UPPER[nib]
                }
                shift -= 4
            }
        }

        fun writeHexLower(v: Long) {
            if (v == 0L) {
                writeByte('0'.code)
                return
            }
            ensure(16)
            var started = false
            var shift = 60
            while (shift >= 0) {
                val nib = ((v ushr shift) and 0xFL).toInt()
                if (nib != 0 || started) {
                    started = true
                    buf[pos++] = HEX_LOWER[nib]
                }
                shift -= 4
            }
        }

        fun writeHashHexImm(v: Long) {
            if (v < 0L) {
                writeBytes(HASH_NEG_0X)
                writeHexLower(-v)
            } else {
                writeBytes(HASH_0X)
                writeHexLower(v)
            }
        }

        fun writeDec(value: Int) {
            var v = value
            if (v == 0) {
                writeByte('0'.code)
                return
            }
            ensure(12)
            if (v < 0) {
                buf[pos++] = '-'.code.toByte()
                v = -v
            }
            var div = 1
            while (v / div >= 10) div *= 10
            while (div > 0) {
                buf[pos++] = ('0'.code + (v / div)).toByte()
                v %= div
                div /= 10
            }
        }

        fun flush() {
            flushBuffer()
            os.flush()
        }
    }

    private fun signExtend(value: Long, bits: Int): Long {
        val shift = 64 - bits
        return (value shl shift) shr shift
    }

    private fun regBytes(is64: Boolean, r: Int, spIf31: Boolean = false): ByteArray =
        if (is64) {
            if (spIf31) REG_X_SP[r and 31] else REG_X_ZR[r and 31]
        } else {
            if (spIf31) REG_W_SP[r and 31] else REG_W_ZR[r and 31]
        }

    private fun simdScalarBytes(size: Int, r: Int): ByteArray = when (size) {
        0 -> SIMD_B[r and 31]
        1 -> SIMD_H[r and 31]
        2 -> SIMD_S[r and 31]
        3 -> SIMD_D[r and 31]
        else -> SIMD_Q[r and 31]
    }

    private fun simdPairBytes(opc: Int, r: Int): ByteArray = when (opc) {
        0 -> SIMD_S[r and 31]
        1 -> SIMD_D[r and 31]
        else -> SIMD_Q[r and 31]
    }

    // Pre-encoded hot mnemonics (zero allocation!)
    private val M_NOP = "nop".toByteArray(Charsets.US_ASCII)
    private val M_BTI = "bti".toByteArray(Charsets.US_ASCII)
    private val M_RET = "ret".toByteArray(Charsets.US_ASCII)
    private val M_RETAA = "retaa".toByteArray(Charsets.US_ASCII)
    private val M_RETAB = "retab".toByteArray(Charsets.US_ASCII)
    private val M_PACIASP = "paciasp".toByteArray(Charsets.US_ASCII)
    private val M_PACIBSP = "pacibsp".toByteArray(Charsets.US_ASCII)
    private val M_AUTIASP = "autiasp".toByteArray(Charsets.US_ASCII)
    private val M_AUTIBSP = "autibsp".toByteArray(Charsets.US_ASCII)
    private val M_BR = "br".toByteArray(Charsets.US_ASCII)
    private val M_BLR = "blr".toByteArray(Charsets.US_ASCII)
    private val M_B = "b".toByteArray(Charsets.US_ASCII)
    private val M_BL = "bl".toByteArray(Charsets.US_ASCII)
    private val M_CBZ = "cbz".toByteArray(Charsets.US_ASCII)
    private val M_CBNZ = "cbnz".toByteArray(Charsets.US_ASCII)
    private val M_TBZ = "tbz".toByteArray(Charsets.US_ASCII)
    private val M_TBNZ = "tbnz".toByteArray(Charsets.US_ASCII)
    private val M_ADR = "adr".toByteArray(Charsets.US_ASCII)
    private val M_ADRP = "adrp".toByteArray(Charsets.US_ASCII)
    private val M_ADD = "add".toByteArray(Charsets.US_ASCII)
    private val M_ADDS = "adds".toByteArray(Charsets.US_ASCII)
    private val M_SUB = "sub".toByteArray(Charsets.US_ASCII)
    private val M_SUBS = "subs".toByteArray(Charsets.US_ASCII)
    private val M_CMP = "cmp".toByteArray(Charsets.US_ASCII)
    private val M_CMN = "cmn".toByteArray(Charsets.US_ASCII)
    private val M_MOV = "mov".toByteArray(Charsets.US_ASCII)
    private val M_MOVK = "movk".toByteArray(Charsets.US_ASCII)
    private val M_MVN = "mvn".toByteArray(Charsets.US_ASCII)
    private val M_AND = "and".toByteArray(Charsets.US_ASCII)
    private val M_ANDS = "ands".toByteArray(Charsets.US_ASCII)
    private val M_TST = "tst".toByteArray(Charsets.US_ASCII)
    private val M_ORR = "orr".toByteArray(Charsets.US_ASCII)
    private val M_ORN = "orn".toByteArray(Charsets.US_ASCII)
    private val M_EOR = "eor".toByteArray(Charsets.US_ASCII)
    private val M_EON = "eon".toByteArray(Charsets.US_ASCII)
    private val M_BIC = "bic".toByteArray(Charsets.US_ASCII)
    private val M_BICS = "bics".toByteArray(Charsets.US_ASCII)
    private val M_NEG = "neg".toByteArray(Charsets.US_ASCII)
    private val M_NEGS = "negs".toByteArray(Charsets.US_ASCII)
    private val M_STP = "stp".toByteArray(Charsets.US_ASCII)
    private val M_LDP = "ldp".toByteArray(Charsets.US_ASCII)
    private val M_STNP = "stnp".toByteArray(Charsets.US_ASCII)
    private val M_LDNP = "ldnp".toByteArray(Charsets.US_ASCII)
    private val M_LDR = "ldr".toByteArray(Charsets.US_ASCII)
    private val M_STR = "str".toByteArray(Charsets.US_ASCII)
    private val M_LDRB = "ldrb".toByteArray(Charsets.US_ASCII)
    private val M_STRB = "strb".toByteArray(Charsets.US_ASCII)
    private val M_LDRSB = "ldrsb".toByteArray(Charsets.US_ASCII)
    private val M_LDRH = "ldrh".toByteArray(Charsets.US_ASCII)
    private val M_STRH = "strh".toByteArray(Charsets.US_ASCII)
    private val M_LDRSH = "ldrsh".toByteArray(Charsets.US_ASCII)
    private val M_LDRSW = "ldrsw".toByteArray(Charsets.US_ASCII)
    private val M_LDUR = "ldur".toByteArray(Charsets.US_ASCII)
    private val M_STUR = "stur".toByteArray(Charsets.US_ASCII)
    private val M_LDURB = "ldurb".toByteArray(Charsets.US_ASCII)
    private val M_STURB = "sturb".toByteArray(Charsets.US_ASCII)
    private val M_LDURSB = "ldursb".toByteArray(Charsets.US_ASCII)
    private val M_LDURH = "ldurh".toByteArray(Charsets.US_ASCII)
    private val M_STURH = "sturh".toByteArray(Charsets.US_ASCII)
    private val M_LDURSH = "ldursh".toByteArray(Charsets.US_ASCII)
    private val M_LDURSW = "ldursw".toByteArray(Charsets.US_ASCII)
    private val M_CSEL = "csel".toByteArray(Charsets.US_ASCII)
    private val M_CSINC = "csinc".toByteArray(Charsets.US_ASCII)
    private val M_CSINV = "csinv".toByteArray(Charsets.US_ASCII)
    private val M_CSNEG = "csneg".toByteArray(Charsets.US_ASCII)
    private val M_CSET = "cset".toByteArray(Charsets.US_ASCII)
    private val M_CSETM = "csetm".toByteArray(Charsets.US_ASCII)
    private val M_CINC = "cinc".toByteArray(Charsets.US_ASCII)
    private val M_CINV = "cinv".toByteArray(Charsets.US_ASCII)
    private val M_CNEG = "cneg".toByteArray(Charsets.US_ASCII)
    private val M_MUL = "mul".toByteArray(Charsets.US_ASCII)
    private val M_MADD = "madd".toByteArray(Charsets.US_ASCII)
    private val M_MSUB = "msub".toByteArray(Charsets.US_ASCII)
    private val M_MNEG = "mneg".toByteArray(Charsets.US_ASCII)
    private val M_UDIV = "udiv".toByteArray(Charsets.US_ASCII)
    private val M_SDIV = "sdiv".toByteArray(Charsets.US_ASCII)
    private val M_LSL = "lsl".toByteArray(Charsets.US_ASCII)
    private val M_LSR = "lsr".toByteArray(Charsets.US_ASCII)
    private val M_ASR = "asr".toByteArray(Charsets.US_ASCII)
    private val M_UBFX = "ubfx".toByteArray(Charsets.US_ASCII)
    private val M_SBFX = "sbfx".toByteArray(Charsets.US_ASCII)
    private val M_UXTB = "uxtb".toByteArray(Charsets.US_ASCII)
    private val M_UXTH = "uxth".toByteArray(Charsets.US_ASCII)
    private val M_SXTB = "sxtb".toByteArray(Charsets.US_ASCII)
    private val M_SXTH = "sxth".toByteArray(Charsets.US_ASCII)
    private val M_SXTW = "sxtw".toByteArray(Charsets.US_ASCII)
    private val M_SVC = "svc".toByteArray(Charsets.US_ASCII)
    private val M_BRK = "brk".toByteArray(Charsets.US_ASCII)
    private val M_HLT = "hlt".toByteArray(Charsets.US_ASCII)
    private val M_DCD = "dcd".toByteArray(Charsets.US_ASCII)
    private val BTI_C = "c".toByteArray(Charsets.US_ASCII)
    private val BTI_J = "j".toByteArray(Charsets.US_ASCII)
    private val BTI_JC = "jc".toByteArray(Charsets.US_ASCII)

    /**
     * Ultra-fast zero-allocation streaming `.lst` exporter (v1.4.2).
     *
     * Features:
     * - 256 KB sequential `BinaryBuffer.readChunk` reads + 256 KB direct-byte `FastAsciiWriter`
     * - HexLens/IDA-parity format: `<section>:<ADDR8>  <WORD_BE>  <mnem> <operands> ; <comment>`
     * - O(1) sorted function cursor + primitive `LongArray(32)` ADRP state (zero HashMap boxing!)
     * - Zero-allocation fast-path ARM64 decoder covering ~96% of instructions, falling back
     *   seamlessly to `ArmDisassembler.decodeSingle` for NEON/FP/Crypto/LSE/SVE
     * - Live progress & instant cancellation callback: `(doneInsns, totalInsns, bytesWritten) -> continueBoolean`
     */
    fun writeFullLstFast(
        os: OutputStream,
        bin: LoadedBinary,
        renames: Map<Long, String>,
        comments: Map<Long, String>,
        onProgress: ((doneInsns: Long, totalInsns: Long, bytesWritten: Long) -> Boolean)? = null
    ): ExportResult = bin.buffer.withReadLease {
        val w = FastAsciiWriter(os, 262_144)
        val totalInsns = bin.totalInsnCount.toLong().coerceAtLeast(1L)
        var lineCount = 0L

        w.writeAscii("; DroidLens Disassembly Listing\n")
        w.writeAscii("; File: ")
        w.writeUtf8(bin.fileName)
        w.writeAscii("\n; Arch: ")
        w.writeAscii(bin.machineName)
        w.writeAscii(" | ")
        w.writeAscii(bin.elfType)
        w.writeAscii("\n; Functions: ")
        w.writeDec(bin.functions.size)
        w.writeAscii(" | Strings: ")
        w.writeDec(bin.strings.size)
        w.writeAscii(" | Instructions: ")
        w.writeDec(bin.totalInsnCount)
        w.writeAscii("\n\n")

        if (onProgress != null && !onProgress(0L, totalInsns, w.totalBytesWritten)) {
            w.flush()
            return@withReadLease ExportResult(0L, w.totalBytesWritten, cancelled = true)
        }

        val sortedFuncs = bin.functions
        val funcCount = sortedFuncs.size
        val funcByAddr = bin.funcByAddr
        val stringsByAddr = bin.stringsByAddr
        val demangle = ProjectStore.demangleSymbols
        val hasComments = comments.isNotEmpty()
        val hasRenames = renames.isNotEmpty()
        val littleEndian = bin.isLittleEndian

        // Cache demangled short names per function address so repeated BL targets don't re-demangle
        val labelCache = HashMap<Long, String>(minOf(funcCount, 131_072))
        fun resolveTargetName(t: Long): String? {
            if (hasRenames) {
                renames[t]?.let { return it }
            }
            labelCache[t]?.let { return it }
            val fn = funcByAddr[t] ?: return null
            val name = if (demangle && fn.rawName.startsWith("_")) {
                CppDemangler.demangleShort(fn.rawName, 56)
            } else {
                fn.rawName
            }
            if (labelCache.size < 262_144) labelCache[t] = name
            return name
        }

        val adrpPage = LongArray(32)
        val adrpValid = BooleanArray(32)
        val fallbackAdrpMap = HashMap<Int, Long>(16)
        val fallbackWordBytes = ByteArray(4)
        val chunk = ByteArray(262_144) // 65,536 instructions per sequential chunk read
        val nativeBatch = if (NativeCore.available && bin.arch == Arch.ARM64) NativeDecodeBatch(4096) else null
        val nativeContext = NativeAnnotations(NativeArrayPages(adrpPage, adrpValid), stringsByAddr)
        val nativeResolveTarget = ::resolveTargetName

        fun clearAllAdrp() {
            for (r in 0 until 32) adrpValid[r] = false
        }

        fun clearCallerSavedAdrp() {
            for (r in 0..18) adrpValid[r] = false
        }

        for (region in bin.codeRegions) {
            val secPrefix = (region.name + ":").toByteArray(Charsets.US_ASCII)
            w.writeAscii("\n; ================== SECTION ")
            w.writeAscii(region.name)
            w.writeAscii(" (0x")
            w.writeHexUpper(region.vaddr)
            w.writeAscii(" .. 0x")
            w.writeHexUpper(region.endAddr)
            w.writeAscii(") ==================\n")
            clearAllAdrp()

            // Binary-search initial function cursor for this region
            var funcCursor = findFirstFuncAtOrAfter(sortedFuncs, region.vaddr)
            var nextFuncAddr = if (funcCursor < funcCount) sortedFuncs[funcCursor].addr else Long.MAX_VALUE

            var remainingInsns = region.insnCount
            var fileOff = region.fileOffset
            var addr = region.vaddr

            while (remainingInsns > 0) {
                val batchInsns = minOf(remainingInsns, nativeBatch?.capacity ?: (chunk.size ushr 2))
                val bytesToRead = batchInsns shl 2
                val read = bin.buffer.readChunk(fileOff, chunk, bytesToRead)
                val actualInsns = read ushr 2
                if (actualInsns <= 0) break
                nativeBatch?.load(chunk, 0, actualInsns * 4, addr, littleEndian)

                var cOff = 0
                for (i in 0 until actualInsns) {
                    // O(1) sorted function banner emission
                    while (addr > nextFuncAddr) {
                        funcCursor++
                        nextFuncAddr = if (funcCursor < funcCount) sortedFuncs[funcCursor].addr else Long.MAX_VALUE
                    }
                    if (addr == nextFuncAddr) {
                        val f = sortedFuncs[funcCursor]
                        val fName = if (hasRenames) {
                            renames[f.addr] ?: if (demangle && f.rawName.startsWith("_")) CppDemangler.demangle(f.rawName) else f.rawName
                        } else {
                            if (demangle && f.rawName.startsWith("_")) CppDemangler.demangle(f.rawName) else f.rawName
                        }
                        w.writeAscii("\n; =============== S U B R O U T I N E ===============\n; ")
                        w.writeUtf8(fName)
                        w.writeAscii(" (size 0x")
                        w.writeHexLower(f.size)
                        w.writeAscii(")\n")
                        val xrefs = bin.xrefsTo[f.addr]
                        if (!xrefs.isNullOrEmpty()) {
                            w.writeAscii("; CODE XREF: ")
                            val lim = minOf(xrefs.size, 4)
                            for (x in 0 until lim) {
                                if (x > 0) w.writeBytes(COMMA_SP)
                                w.writeAscii(xrefs[x].type)
                                w.writeAscii(" 0x")
                                w.writeHexLower(xrefs[x].fromAddr)
                            }
                            w.writeByte('\n'.code)
                        }
                        clearAllAdrp()
                        funcCursor++
                        nextFuncAddr = if (funcCursor < funcCount) sortedFuncs[funcCursor].addr else Long.MAX_VALUE
                    }

                    val b0 = chunk[cOff].toInt() and 0xFF
                    val b1 = chunk[cOff + 1].toInt() and 0xFF
                    val b2 = chunk[cOff + 2].toInt() and 0xFF
                    val b3 = chunk[cOff + 3].toInt() and 0xFF
                    val word = if (littleEndian) {
                        b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
                    } else {
                        (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
                    }

                    // Line prefix: "<section>:<ADDR8>  <WORD8_BE>  "
                    w.writeBytes(secPrefix)
                    w.writeHex8Upper(addr)
                    w.writeBytes(TWO_SPACES)
                    w.writeHex8Upper(word.toLong() and 0xFFFFFFFFL)
                    w.writeBytes(TWO_SPACES)

                    val userCmt = if (hasComments) comments[addr] else null

                    if (nativeBatch != null) {
                        writeNativeInstruction(w, nativeBatch, i, word, nativeContext, nativeResolveTarget, userCmt)
                        w.writeByte('\n'.code)
                        lineCount++
                        cOff += 4
                        addr += 4
                        continue
                    }

                    val handled = if (bin.arch == Arch.ARM64) {
                        writeFastArm64Instruction(
                            w = w,
                            insn = word,
                            addr = addr,
                            adrpPage = adrpPage,
                            adrpValid = adrpValid,
                            stringsByAddr = stringsByAddr,
                            resolveTargetName = ::resolveTargetName,
                            userCmt = userCmt
                        )
                    } else {
                        false
                    }

                    if (!handled) {
                        fallbackWordBytes[0] = b0.toByte()
                        fallbackWordBytes[1] = b1.toByte()
                        fallbackWordBytes[2] = b2.toByte()
                        fallbackWordBytes[3] = b3.toByte()
                        fallbackAdrpMap.clear()
                        for (r in 0 until 32) {
                            if (adrpValid[r]) fallbackAdrpMap[r] = adrpPage[r]
                        }
                        val dec = ArmDisassembler.decodeSingle(
                            bytes = fallbackWordBytes,
                            fileOffset = 0,
                            addr = addr,
                            arch = bin.arch,
                            littleEndian = littleEndian,
                            adrpPages = fallbackAdrpMap,
                            stringsByAddr = stringsByAddr
                        )
                        // Sync ADRP map changes back to primitive arrays
                        for (r in 0 until 32) {
                            val p = fallbackAdrpMap[r]
                            if (p != null) {
                                adrpValid[r] = true
                                adrpPage[r] = p
                            } else {
                                adrpValid[r] = false
                            }
                        }

                        w.writeMnemPadded(dec.mnemonic)
                        val tgtLabel = dec.targetAddr?.let { resolveTargetName(it) }
                        if (tgtLabel != null && (dec.isCall || dec.isBranch)) {
                            val comma = dec.operands.lastIndexOf(',')
                            if (comma >= 0) {
                                w.writeAscii(dec.operands.substring(0, comma + 1))
                                w.writeByte(' '.code)
                                w.writeUtf8(tgtLabel)
                            } else {
                                w.writeUtf8(tgtLabel)
                            }
                        } else {
                            w.writeAscii(dec.operands)
                        }
                        if (dec.autoComment.isNotEmpty() || !userCmt.isNullOrEmpty()) {
                            w.writeBytes(SEMI_PREFIX)
                            if (dec.autoComment.isNotEmpty()) {
                                w.writeUtf8(dec.autoComment)
                                if (!userCmt.isNullOrEmpty()) {
                                    w.writeAscii(" | ")
                                    w.writeUtf8(userCmt)
                                }
                            } else if (!userCmt.isNullOrEmpty()) {
                                w.writeUtf8(userCmt)
                            }
                        }
                    }

                    w.writeByte('\n'.code)
                    lineCount++
                    cOff += 4
                    addr += 4
                }

                fileOff += actualInsns shl 2
                remainingInsns -= actualInsns

                // Report progress once per 65,536-instruction chunk (~3-4 MB written) & check Cancel
                if (onProgress != null && !onProgress(lineCount, totalInsns, w.totalBytesWritten)) {
                    w.flush()
                    return@withReadLease ExportResult(lineCount, w.totalBytesWritten, cancelled = true)
                }
            }
        }

        w.flush()
        onProgress?.invoke(lineCount, totalInsns, w.totalBytesWritten)
        return@withReadLease ExportResult(lineCount, w.totalBytesWritten, cancelled = false)
    }

    /**
     * Zero-allocation fast-path ARM64 decoder & formatter for the hot 95%+ instruction families.
     * Returns `true` if the instruction was completely written (mnemonic + operands + comments);
     * returns `false` to fall back to `ArmDisassembler.decodeSingle` for uncommon SIMD/FP/Crypto/Atomics.
     */
    private fun writeNativeInstruction(
        w: FastAsciiWriter, batch: NativeDecodeBatch, index: Int, word: Int,
        context: NativeAnnotations, resolve: (Long) -> String?, userComment: String?
    ) {
        context.apply(word, batch, index)
        val mnemonicLength = batch.mnemonicLength(index)
        w.writeBuffer(batch.output, batch.textStart(index), mnemonicLength)
        w.writeSpaces(maxOf(1, 8 - mnemonicLength))
        val start = batch.operandStart(index)
        val length = batch.operandLength(index)
        val flags = batch.flags(index)
        val label = if (flags and (NativeDecodeBatch.CALL or NativeDecodeBatch.BRANCH) != 0 && context.hasTarget) resolve(context.target) else null
        if (label == null) {
            w.writeBuffer(batch.output, start, length)
        } else {
            var comma = -1
            for (at in start until start + length) if (batch.output.get(at) == ','.code.toByte()) comma = at
            if (comma >= 0) {
                w.writeBuffer(batch.output, start, comma - start + 1)
                w.writeByte(' '.code)
            }
            w.writeUtf8(label)
        }
        val string = context.stringHit
        if (string != null) {
            writeStringComment(w, string.value, userComment)
        } else if (context.addressComment) {
            w.writeBytes(SEMI_PREFIX)
            if (context.indirectComment) w.writeByte('['.code)
            w.writeAscii("off_")
            w.writeHexUpper(context.target)
            if (context.indirectComment) w.writeByte(']'.code)
            if (!userComment.isNullOrEmpty()) { w.writeAscii(" | "); w.writeUtf8(userComment) }
        } else {
            writeOptionalUserCmt(w, userComment)
        }
    }

    private fun writeFastArm64Instruction(
        w: FastAsciiWriter,
        insn: Int,
        addr: Long,
        adrpPage: LongArray,
        adrpValid: BooleanArray,
        stringsByAddr: Map<Long, ElfString>,
        resolveTargetName: (Long) -> String?,
        userCmt: String?
    ): Boolean {
        val u = insn.toLong() and 0xFFFFFFFFL

        // 1. Exact hot system/return/hint encodings
        when (insn) {
            0xD503201F.toInt() -> {
                w.writeAscii("nop")
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD503245F.toInt() -> {
                w.writeMnemPadded(M_BTI); w.writeBytes(BTI_C)
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD503249F.toInt() -> {
                w.writeMnemPadded(M_BTI); w.writeBytes(BTI_J)
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD50324DF.toInt() -> {
                w.writeMnemPadded(M_BTI); w.writeBytes(BTI_JC)
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD503233F.toInt() -> {
                w.writeAscii("paciasp")
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD503237F.toInt() -> {
                w.writeAscii("pacibsp")
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD50323BF.toInt() -> {
                w.writeAscii("autiasp")
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD50323FF.toInt() -> {
                w.writeAscii("autibsp")
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD65F03C0.toInt() -> {
                for (r in 0 until 32) adrpValid[r] = false
                w.writeAscii("ret")
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD65F0BFF.toInt() -> {
                for (r in 0 until 32) adrpValid[r] = false
                w.writeAscii("retaa")
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0xD65F0FFF.toInt() -> {
                for (r in 0 until 32) adrpValid[r] = false
                w.writeAscii("retab")
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            0 -> {
                w.writeMnemPadded(M_DCD); w.writeAscii("0x0")
                writeOptionalUserCmt(w, userCmt)
                return true
            }
        }

        // 2. Unconditional B / BL (bits 30..26 = 00101)
        if (((insn ushr 26) and 0x1F) == 0b00101) {
            val isBl = (insn ushr 31) != 0
            val imm26 = signExtend(u and 0x3FFFFFFL, 26) shl 2
            val target = addr + imm26
            if (isBl) {
                for (r in 0..18) adrpValid[r] = false
                w.writeMnemPadded(M_BL)
            } else {
                w.writeMnemPadded(M_B)
            }
            val label = resolveTargetName(target)
            if (label != null) {
                w.writeUtf8(label)
            } else {
                w.writeBytes(LOC_PREFIX)
                w.writeHexUpper(target)
            }
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 3. Conditional B.cond (bits 31..24 = 0x54, bit 4 = 0)
        if ((insn and 0xFF000010.toInt()) == 0x54000000) {
            val cond = insn and 0xF
            val imm19 = signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2
            val target = addr + imm19
            w.writeMnemPadded(BCOND_MNEM_BYTES[cond])
            val label = resolveTargetName(target)
            if (label != null) {
                w.writeUtf8(label)
            } else {
                w.writeBytes(LOC_PREFIX)
                w.writeHexUpper(target)
            }
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 4. CBZ / CBNZ (bits 30..25 = 011010)
        if (((insn ushr 25) and 0x3F) == 0b011010) {
            val is64 = (insn ushr 31) != 0
            val isNz = ((insn ushr 24) and 1) != 0
            val imm19 = signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2
            val rt = insn and 0x1F
            val target = addr + imm19
            w.writeMnemPadded(if (isNz) M_CBNZ else M_CBZ)
            w.writeBytes(regBytes(is64, rt))
            w.writeBytes(COMMA_SP)
            val label = resolveTargetName(target)
            if (label != null) {
                w.writeUtf8(label)
            } else {
                w.writeBytes(LOC_PREFIX)
                w.writeHexUpper(target)
            }
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 5. TBZ / TBNZ (bits 30..25 = 011011)
        if (((insn ushr 25) and 0x3F) == 0b011011) {
            val b5 = (insn ushr 31) and 1
            val isNz = ((insn ushr 24) and 1) != 0
            val b40 = (insn ushr 19) and 0x1F
            val bitPos = (b5 shl 5) or b40
            val imm14 = signExtend((u ushr 5) and 0x3FFFL, 14) shl 2
            val rt = insn and 0x1F
            val target = addr + imm14
            w.writeMnemPadded(if (isNz) M_TBNZ else M_TBZ)
            w.writeBytes(regBytes(bitPos >= 32, rt))
            w.writeBytes(COMMA_SP)
            w.writeByte('#'.code)
            w.writeDec(bitPos)
            w.writeBytes(COMMA_SP)
            val label = resolveTargetName(target)
            if (label != null) {
                w.writeUtf8(label)
            } else {
                w.writeBytes(LOC_PREFIX)
                w.writeHexUpper(target)
            }
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 6. BR / BLR / RET Xn
        if ((insn and 0xFFFFFC1F.toInt()) == 0xD61F0000.toInt()) {
            val rn = (insn ushr 5) and 0x1F
            w.writeMnemPadded(M_BR); w.writeBytes(REG_X_ZR[rn])
            writeOptionalUserCmt(w, userCmt)
            return true
        }
        if ((insn and 0xFFFFFC1F.toInt()) == 0xD63F0000.toInt()) {
            val rn = (insn ushr 5) and 0x1F
            for (r in 0..18) adrpValid[r] = false
            w.writeMnemPadded(M_BLR); w.writeBytes(REG_X_ZR[rn])
            writeOptionalUserCmt(w, userCmt)
            return true
        }
        if ((insn and 0xFFFFFC1F.toInt()) == 0xD65F0000.toInt()) {
            val rn = (insn ushr 5) and 0x1F
            for (r in 0 until 32) adrpValid[r] = false
            w.writeMnemPadded(M_RET); w.writeBytes(REG_X_ZR[rn])
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 7. ADR / ADRP (bits 28..24 = 10000)
        if (((insn ushr 24) and 0x1F) == 0b10000) {
            val isAdrp = (insn ushr 31) != 0
            val immlo = (u ushr 29) and 3L
            val immhi = (u ushr 5) and 0x7FFFFL
            val imm21 = signExtend((immhi shl 2) or immlo, 21)
            val rd = insn and 0x1F
            val target = if (isAdrp) (addr and -4096L) + (imm21 shl 12) else addr + imm21
            if (isAdrp) {
                adrpPage[rd] = target
                adrpValid[rd] = true
                w.writeMnemPadded(M_ADRP)
            } else {
                adrpValid[rd] = false
                w.writeMnemPadded(M_ADR)
            }
            w.writeBytes(REG_X_ZR[rd])
            w.writeBytes(COMMA_SP)
            w.writeBytes(ZERO_X)
            w.writeHexLower(target)
            val strHit = stringsByAddr[target]
            if (strHit != null) {
                writeStringComment(w, strHit.value, userCmt)
            } else {
                writeOptionalUserCmt(w, userCmt)
            }
            return true
        }

        // 8. ADD / ADDS / SUB / SUBS (immediate) (bits 28..24 = 10001)
        if (((insn ushr 24) and 0x1F) == 0b10001) {
            val is64 = (insn ushr 31) != 0
            val isSub = ((insn ushr 30) and 1) != 0
            val setFlags = ((insn ushr 29) and 1) != 0
            val shift = ((insn ushr 22) and 1) * 12
            val imm12 = ((insn ushr 10) and 0xFFF).toLong()
            val imm = imm12 shl shift
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F

            var hasAdrpTarget = false
            var fullTarget = 0L
            if (!isSub && !setFlags && is64 && adrpValid[rn]) {
                hasAdrpTarget = true
                fullTarget = adrpPage[rn] + imm
            }
            adrpValid[rd] = false

            if (setFlags && rd == 31) {
                w.writeMnemPadded(if (isSub) M_CMP else M_CMN)
                w.writeBytes(regBytes(is64, rn, true))
                w.writeBytes(COMMA_SP)
                w.writeHashHexImm(imm)
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            if (!isSub && !setFlags && imm == 0L && (rd == 31 || rn == 31)) {
                w.writeMnemPadded(M_MOV)
                w.writeBytes(regBytes(is64, rd, true))
                w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rn, true))
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            w.writeMnemPadded(
                when {
                    isSub && setFlags -> M_SUBS
                    isSub -> M_SUB
                    setFlags -> M_ADDS
                    else -> M_ADD
                }
            )
            w.writeBytes(regBytes(is64, rd, !setFlags))
            w.writeBytes(COMMA_SP)
            w.writeBytes(regBytes(is64, rn, true))
            w.writeBytes(COMMA_SP)
            w.writeHashHexImm(imm)
            if (hasAdrpTarget) {
                val strHit = stringsByAddr[fullTarget]
                if (strHit != null) {
                    writeStringComment(w, strHit.value, userCmt)
                } else {
                    w.writeBytes(SEMI_PREFIX)
                    w.writeBytes(OFF_PREFIX)
                    w.writeHexUpper(fullTarget)
                    if (!userCmt.isNullOrEmpty()) {
                        w.writeAscii(" | ")
                        w.writeUtf8(userCmt)
                    }
                }
            } else {
                writeOptionalUserCmt(w, userCmt)
            }
            return true
        }

        // 9. MOVZ / MOVN / MOVK (bits 28..23 = 100101)
        if (((insn ushr 23) and 0x3F) == 0b100101) {
            val is64 = (insn ushr 31) != 0
            val opc = (insn ushr 29) and 3
            if (opc != 1) {
                val hw = (insn ushr 21) and 3
                val imm16 = ((insn ushr 5) and 0xFFFF).toLong()
                val rd = insn and 0x1F
                val shift = hw * 16
                adrpValid[rd] = false
                if (opc == 3) {
                    w.writeMnemPadded(M_MOVK)
                    w.writeBytes(regBytes(is64, rd))
                    w.writeBytes(COMMA_SP)
                    w.writeHashHexImm(imm16)
                    if (shift != 0) {
                        w.writeBytes(LSL_PREFIX)
                        w.writeDec(shift)
                    }
                } else {
                    val value = if (opc == 0) {
                        val raw = (imm16 shl shift).inv()
                        if (is64) raw else (raw and 0xFFFFFFFFL)
                    } else {
                        imm16 shl shift
                    }
                    w.writeMnemPadded(M_MOV)
                    w.writeBytes(regBytes(is64, rd))
                    w.writeBytes(COMMA_SP)
                    w.writeBytes(HASH_0X)
                    w.writeHexLower(value)
                }
                writeOptionalUserCmt(w, userCmt)
                return true
            }
        }

        // 10. Logical (shifted register): MOV / ORR / AND / EOR / TST / MVN / BIC (bits 28..24 = 01010)
        if (((insn ushr 24) and 0x1F) == 0b01010) {
            val is64 = (insn ushr 31) != 0
            val opc = (insn ushr 29) and 3
            val shiftType = (insn ushr 22) and 3
            val invert = ((insn ushr 21) and 1) != 0
            val rm = (insn ushr 16) and 0x1F
            val imm6 = (insn ushr 10) and 0x3F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpValid[rd] = false

            if (opc == 1 && !invert && rn == 31 && imm6 == 0 && shiftType == 0) {
                w.writeMnemPadded(M_MOV)
                w.writeBytes(regBytes(is64, rd))
                w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rm))
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            if (opc == 1 && invert && rn == 31) {
                w.writeMnemPadded(M_MVN)
                w.writeBytes(regBytes(is64, rd))
                w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rm))
                writeShiftIfNonZero(w, shiftType, imm6)
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            if (opc == 3 && !invert && rd == 31) {
                w.writeMnemPadded(M_TST)
                w.writeBytes(regBytes(is64, rn))
                w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rm))
                writeShiftIfNonZero(w, shiftType, imm6)
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            val mnem = when (opc) {
                0 -> if (invert) M_BIC else M_AND
                1 -> if (invert) M_ORN else M_ORR
                2 -> if (invert) M_EON else M_EOR
                else -> if (invert) M_BICS else M_ANDS
            }
            w.writeMnemPadded(mnem)
            w.writeBytes(regBytes(is64, rd))
            w.writeBytes(COMMA_SP)
            w.writeBytes(regBytes(is64, rn))
            w.writeBytes(COMMA_SP)
            w.writeBytes(regBytes(is64, rm))
            writeShiftIfNonZero(w, shiftType, imm6)
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 11. ADD / SUB (shifted register) (bits 28..24 = 01011, bit 21 = 0)
        if (((insn ushr 24) and 0x1F) == 0b01011 && ((insn ushr 21) and 1) == 0) {
            val is64 = (insn ushr 31) != 0
            val isSub = ((insn ushr 30) and 1) != 0
            val setFlags = ((insn ushr 29) and 1) != 0
            val shiftType = (insn ushr 22) and 3
            val rm = (insn ushr 16) and 0x1F
            val imm6 = (insn ushr 10) and 0x3F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpValid[rd] = false

            if (setFlags && rd == 31) {
                w.writeMnemPadded(if (isSub) M_CMP else M_CMN)
                w.writeBytes(regBytes(is64, rn))
                w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rm))
                writeShiftIfNonZero(w, shiftType, imm6)
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            if (isSub && rn == 31) {
                w.writeMnemPadded(if (setFlags) M_NEGS else M_NEG)
                w.writeBytes(regBytes(is64, rd))
                w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rm))
                writeShiftIfNonZero(w, shiftType, imm6)
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            w.writeMnemPadded(
                when {
                    isSub && setFlags -> M_SUBS
                    isSub -> M_SUB
                    setFlags -> M_ADDS
                    else -> M_ADD
                }
            )
            w.writeBytes(regBytes(is64, rd))
            w.writeBytes(COMMA_SP)
            w.writeBytes(regBytes(is64, rn))
            w.writeBytes(COMMA_SP)
            w.writeBytes(regBytes(is64, rm))
            writeShiftIfNonZero(w, shiftType, imm6)
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 12. Load/Store Pair (STP / LDP / STNP / LDNP): bits 29..27 = 101 AND bit 25 = 0!
        if (((insn ushr 27) and 0x7) == 0b101 && ((insn ushr 25) and 1) == 0 && ((insn ushr 30) and 3) != 3) {
            val opc = (insn ushr 30) and 3
            val isSimd = ((insn ushr 26) and 1) != 0
            val isLoad = ((insn ushr 22) and 1) != 0
            val mode = (insn ushr 23) and 3
            val imm7 = signExtend((u ushr 15) and 0x7FL, 7)
            val rt2 = (insn ushr 10) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rt = insn and 0x1F
            val is64 = opc >= 2
            val scale = if (isSimd) (4 shl opc) else (if (is64) 8 else 4)
            val byteOff = imm7 * scale
            if (isLoad && !isSimd) {
                adrpValid[rt] = false
                adrpValid[rt2] = false
            }
            w.writeMnemPadded(if (mode == 0) (if (isLoad) M_LDNP else M_STNP) else (if (isLoad) M_LDP else M_STP))
            w.writeBytes(if (isSimd) simdPairBytes(opc, rt) else regBytes(is64, rt))
            w.writeBytes(COMMA_SP)
            w.writeBytes(if (isSimd) simdPairBytes(opc, rt2) else regBytes(is64, rt2))
            w.writeBytes(COMMA_SP)
            writeMemBracket(w, rn, byteOff, mode)
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 13. Load/Store Unsigned Immediate (GP + SIMD): bits 29..24 masked 0x3B == 0x39
        if (((insn ushr 24) and 0x3B) == 0x39) {
            val size = (insn ushr 30) and 3
            val isSimd = ((insn ushr 26) and 1) != 0
            val opc = (insn ushr 22) and 3
            if (!isSimd && size == 3 && opc == 2) return false // PRFM -> fallback
            val imm12 = ((insn ushr 10) and 0xFFF).toLong()
            val rn = (insn ushr 5) and 0x1F
            val rt = insn and 0x1F
            val scale = if (isSimd && size == 0 && (opc and 2) != 0) 4 else size
            val byteOff = imm12 shl scale
            val isLoad = (opc and 1) != 0 || (!isSimd && opc >= 2)
            val mnem = if (isSimd) {
                if ((opc and 1) != 0) M_LDR else M_STR
            } else {
                when (size) {
                    0 -> if (isLoad) (if (opc == 1) M_LDRB else M_LDRSB) else M_STRB
                    1 -> if (isLoad) (if (opc == 1) M_LDRH else M_LDRSH) else M_STRH
                    2 -> if (opc == 2) M_LDRSW else if (isLoad) M_LDR else M_STR
                    else -> if (isLoad) M_LDR else M_STR
                }
            }
            val reg = if (isSimd) {
                val fSize = if (size == 0 && (opc and 2) != 0) 4 else size
                simdScalarBytes(fSize, rt)
            } else {
                regBytes(size == 3 || (size <= 2 && opc == 2), rt)
            }

            var hasAdrpTarget = false
            var fullTarget = 0L
            if (isLoad && !isSimd) {
                if (adrpValid[rn]) {
                    hasAdrpTarget = true
                    fullTarget = adrpPage[rn] + byteOff
                }
                adrpValid[rt] = false
            }

            w.writeMnemPadded(mnem)
            w.writeBytes(reg)
            w.writeBytes(COMMA_SP)
            writeMemBracket(w, rn, byteOff, 2)
            if (hasAdrpTarget) {
                val strHit = stringsByAddr[fullTarget]
                if (strHit != null) {
                    writeStringComment(w, strHit.value, userCmt)
                } else {
                    w.writeBytes(SEMI_PREFIX)
                    w.writeBytes(BRACKET_OFF_PREFIX)
                    w.writeHexUpper(fullTarget)
                    w.writeByte(']'.code)
                    if (!userCmt.isNullOrEmpty()) {
                        w.writeAscii(" | ")
                        w.writeUtf8(userCmt)
                    }
                }
            } else {
                writeOptionalUserCmt(w, userCmt)
            }
            return true
        }

        // 14. Load/Store Unscaled / Pre-index / Post-index (GP + SIMD): bits 29..24 masked 0x3B == 0x38, bit 21 == 0
        if (((insn ushr 24) and 0x3B) == 0x38 && ((insn ushr 21) and 1) == 0) {
            val size = (insn ushr 30) and 3
            val isSimd = ((insn ushr 26) and 1) != 0
            val opc = (insn ushr 22) and 3
            val idxMode = (insn ushr 10) and 3
            if (idxMode == 2) return false // LDTR/STTR -> fallback
            if (!isSimd && size == 3 && opc == 2) return false // PRFUM -> fallback
            val rn = (insn ushr 5) and 0x1F
            val rt = insn and 0x1F
            val simm9 = signExtend((u ushr 12) and 0x1FFL, 9)
            val isLoad = (opc and 1) != 0 || (!isSimd && opc >= 2)
            val isUnscaled = idxMode == 0
            val mnem = if (isSimd) {
                if ((opc and 1) != 0) (if (isUnscaled) M_LDUR else M_LDR) else (if (isUnscaled) M_STUR else M_STR)
            } else {
                when (size) {
                    0 -> if (isLoad) {
                        if (opc == 1) (if (isUnscaled) M_LDURB else M_LDRB) else (if (isUnscaled) M_LDURSB else M_LDRSB)
                    } else (if (isUnscaled) M_STURB else M_STRB)
                    1 -> if (isLoad) {
                        if (opc == 1) (if (isUnscaled) M_LDURH else M_LDRH) else (if (isUnscaled) M_LDURSH else M_LDRSH)
                    } else (if (isUnscaled) M_STURH else M_STRH)
                    2 -> if (opc == 2) (if (isUnscaled) M_LDURSW else M_LDRSW) else if (isLoad) (if (isUnscaled) M_LDUR else M_LDR) else (if (isUnscaled) M_STUR else M_STR)
                    else -> if (isLoad) (if (isUnscaled) M_LDUR else M_LDR) else (if (isUnscaled) M_STUR else M_STR)
                }
            }
            val reg = if (isSimd) {
                val fSize = if (size == 0 && (opc and 2) != 0) 4 else size
                simdScalarBytes(fSize, rt)
            } else {
                regBytes(size == 3 || (size <= 2 && opc == 2), rt)
            }
            if (isLoad && !isSimd) adrpValid[rt] = false
            w.writeMnemPadded(mnem)
            w.writeBytes(reg)
            w.writeBytes(COMMA_SP)
            writeMemBracket(w, rn, simm9, if (isUnscaled) 2 else idxMode)
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 15. LDR (literal): bits 29..24 masked 0x3B == 0x18
        if (((insn ushr 24) and 0x3B) == 0b011000) {
            val opc = (insn ushr 30) and 3
            val isSimd = ((insn ushr 26) and 1) != 0
            if (!isSimd && opc == 3) return false // PRFM literal
            val imm19 = signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2
            val rt = insn and 0x1F
            val target = addr + imm19
            if (!isSimd) adrpValid[rt] = false
            w.writeMnemPadded(if (!isSimd && opc == 2) M_LDRSW else M_LDR)
            w.writeBytes(if (isSimd) simdPairBytes(opc, rt) else regBytes(opc == 1 || opc == 2, rt))
            w.writeBytes(COMMA_SP)
            w.writeBytes(ZERO_X)
            w.writeHexLower(target)
            val strHit = stringsByAddr[target]
            if (strHit != null) {
                writeStringComment(w, strHit.value, userCmt)
            } else {
                writeOptionalUserCmt(w, userCmt)
            }
            return true
        }

        // 16. Conditional Select (CSEL / CSINC / CSINV / CSNEG / CSET / CINC / CNEG)
        if (((insn ushr 21) and 0xFF) == 0b11010100 && ((insn ushr 11) and 1) == 0 && ((insn ushr 29) and 1) == 0) {
            val is64 = (insn ushr 31) != 0
            val op = (insn ushr 30) and 1
            val rm = (insn ushr 16) and 0x1F
            val cond = (insn ushr 12) and 0xF
            val op2 = (insn ushr 10) and 1
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpValid[rd] = false

            if (op == 0 && op2 == 1 && rn == 31 && rm == 31 && (cond and 0xE) != 0xE) {
                w.writeMnemPadded(M_CSET)
                w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP); w.writeBytes(COND_BYTES[cond xor 1])
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            if (op == 1 && op2 == 0 && rn == 31 && rm == 31 && (cond and 0xE) != 0xE) {
                w.writeMnemPadded(M_CSETM)
                w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP); w.writeBytes(COND_BYTES[cond xor 1])
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            if (rn == rm && rn != 31 && (cond and 0xE) != 0xE && !(op == 0 && op2 == 0)) {
                val alias = when {
                    op == 0 && op2 == 1 -> M_CINC
                    op == 1 && op2 == 0 -> M_CINV
                    else -> M_CNEG
                }
                w.writeMnemPadded(alias)
                w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
                w.writeBytes(COND_BYTES[cond xor 1])
                writeOptionalUserCmt(w, userCmt)
                return true
            }
            val mnem = when {
                op == 0 && op2 == 0 -> M_CSEL
                op == 0 && op2 == 1 -> M_CSINC
                op == 1 && op2 == 0 -> M_CSINV
                else -> M_CSNEG
            }
            w.writeMnemPadded(mnem)
            w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
            w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
            w.writeBytes(regBytes(is64, rm)); w.writeBytes(COMMA_SP)
            w.writeBytes(COND_BYTES[cond])
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 17. MUL / MADD / MSUB / MNEG (3-source DP: bits 28..24 = 11011, op31 = 0)
        if (((insn ushr 24) and 0x1F) == 0b11011 && ((insn ushr 29) and 3) == 0 && ((insn ushr 21) and 7) == 0) {
            val is64 = (insn ushr 31) != 0
            val o0 = (insn ushr 15) and 1
            val rm = (insn ushr 16) and 0x1F
            val ra = (insn ushr 10) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpValid[rd] = false
            if (ra == 31) {
                w.writeMnemPadded(if (o0 == 0) M_MUL else M_MNEG)
                w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rm))
            } else {
                w.writeMnemPadded(if (o0 == 0) M_MADD else M_MSUB)
                w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, rm)); w.writeBytes(COMMA_SP)
                w.writeBytes(regBytes(is64, ra))
            }
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 18. UDIV / SDIV (2-source DP: bits 28..21 = 11010110, bits 15..11 = 00001)
        if (((insn ushr 21) and 0xFF) == 0b11010110 && ((insn ushr 29) and 3) == 0 && ((insn ushr 11) and 0x1F) == 1) {
            val is64 = (insn ushr 31) != 0
            val isSigned = ((insn ushr 10) and 1) != 0
            val rm = (insn ushr 16) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpValid[rd] = false
            w.writeMnemPadded(if (isSigned) M_SDIV else M_UDIV)
            w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
            w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
            w.writeBytes(regBytes(is64, rm))
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        // 19. Bitfield hot aliases (LSL / LSR / ASR / UBFX / SBFX / UXTB / UXTH / SXTB / SXTH / SXTW)
        if (((insn ushr 23) and 0x3F) == 0b100110) {
            val is64 = (insn ushr 31) != 0
            val opc = (insn ushr 29) and 3
            val nBit = (insn ushr 22) and 1
            if (opc == 3 || (is64 && nBit == 0) || (!is64 && nBit == 1)) return false
            val immr = (insn ushr 16) and 0x3F
            val imms = (insn ushr 10) and 0x3F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            val width = if (is64) 64 else 32
            val maxBit = width - 1
            if (opc == 0) { // SBFM
                adrpValid[rd] = false
                when {
                    imms == maxBit -> {
                        w.writeMnemPadded(M_ASR)
                        w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
                        w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
                        w.writeByte('#'.code); w.writeDec(immr)
                    }
                    immr == 0 && imms == 7 -> {
                        w.writeMnemPadded(M_SXTB)
                        w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP); w.writeBytes(REG_W_ZR[rn])
                    }
                    immr == 0 && imms == 15 -> {
                        w.writeMnemPadded(M_SXTH)
                        w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP); w.writeBytes(REG_W_ZR[rn])
                    }
                    is64 && immr == 0 && imms == 31 -> {
                        w.writeMnemPadded(M_SXTW)
                        w.writeBytes(REG_X_ZR[rd]); w.writeBytes(COMMA_SP); w.writeBytes(REG_W_ZR[rn])
                    }
                    imms >= immr -> {
                        w.writeMnemPadded(M_SBFX)
                        w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
                        w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
                        w.writeByte('#'.code); w.writeDec(immr); w.writeBytes(COMMA_SP)
                        w.writeByte('#'.code); w.writeDec(imms - immr + 1)
                    }
                    else -> return false
                }
                writeOptionalUserCmt(w, userCmt)
                return true
            } else if (opc == 2) { // UBFM
                adrpValid[rd] = false
                when {
                    imms != maxBit && imms + 1 == immr -> {
                        w.writeMnemPadded(M_LSL)
                        w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
                        w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
                        w.writeByte('#'.code); w.writeDec(maxBit - imms)
                    }
                    imms == maxBit -> {
                        w.writeMnemPadded(M_LSR)
                        w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
                        w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
                        w.writeByte('#'.code); w.writeDec(immr)
                    }
                    !is64 && immr == 0 && imms == 7 -> {
                        w.writeMnemPadded(M_UXTB)
                        w.writeBytes(REG_W_ZR[rd]); w.writeBytes(COMMA_SP); w.writeBytes(REG_W_ZR[rn])
                    }
                    !is64 && immr == 0 && imms == 15 -> {
                        w.writeMnemPadded(M_UXTH)
                        w.writeBytes(REG_W_ZR[rd]); w.writeBytes(COMMA_SP); w.writeBytes(REG_W_ZR[rn])
                    }
                    imms >= immr -> {
                        w.writeMnemPadded(M_UBFX)
                        w.writeBytes(regBytes(is64, rd)); w.writeBytes(COMMA_SP)
                        w.writeBytes(regBytes(is64, rn)); w.writeBytes(COMMA_SP)
                        w.writeByte('#'.code); w.writeDec(immr); w.writeBytes(COMMA_SP)
                        w.writeByte('#'.code); w.writeDec(imms - immr + 1)
                    }
                    else -> return false
                }
                writeOptionalUserCmt(w, userCmt)
                return true
            }
        }

        // 20. SVC / BRK / HLT
        if ((insn and 0xFFE0001F.toInt()) == 0xD4000001.toInt()) {
            w.writeMnemPadded(M_SVC); w.writeHashHexImm(((insn ushr 5) and 0xFFFF).toLong())
            writeOptionalUserCmt(w, userCmt)
            return true
        }
        if ((insn and 0xFFE0001F.toInt()) == 0xD4200000.toInt()) {
            w.writeMnemPadded(M_BRK); w.writeHashHexImm(((insn ushr 5) and 0xFFFF).toLong())
            writeOptionalUserCmt(w, userCmt)
            return true
        }
        if ((insn and 0xFFE0001F.toInt()) == 0xD4400000.toInt()) {
            w.writeMnemPadded(M_HLT); w.writeHashHexImm(((insn ushr 5) and 0xFFFF).toLong())
            writeOptionalUserCmt(w, userCmt)
            return true
        }

        return false
    }

    private fun writeShiftIfNonZero(w: FastAsciiWriter, shiftType: Int, imm6: Int) {
        if (imm6 == 0) return
        w.writeBytes(COMMA_SP)
        w.writeBytes(SHIFT_BYTES[shiftType and 3])
        w.writeAscii(" #")
        w.writeDec(imm6)
    }

    private fun writeMemBracket(w: FastAsciiWriter, rn: Int, byteOff: Long, mode: Int) {
        w.writeByte('['.code)
        w.writeBytes(REG_X_SP[rn and 31])
        when (mode) {
            1 -> { // post-index: [base], #off
                w.writeByte(']'.code)
                w.writeBytes(COMMA_SP)
                w.writeHashHexImm(byteOff)
            }
            3 -> { // pre-index: [base, #off]!
                w.writeBytes(COMMA_SP)
                w.writeHashHexImm(byteOff)
                w.writeByte(']'.code)
                w.writeByte('!'.code)
            }
            else -> { // signed/unsigned offset: [base] or [base, #off]
                if (byteOff != 0L) {
                    w.writeBytes(COMMA_SP)
                    w.writeHashHexImm(byteOff)
                }
                w.writeByte(']'.code)
            }
        }
    }

    private fun writeOptionalUserCmt(w: FastAsciiWriter, userCmt: String?) {
        if (!userCmt.isNullOrEmpty()) {
            w.writeBytes(SEMI_PREFIX)
            w.writeUtf8(userCmt)
        }
    }

    private fun writeStringComment(w: FastAsciiWriter, rawStr: String, userCmt: String?) {
        w.writeBytes(SEMI_PREFIX)
        w.writeByte('"'.code)
        val take = minOf(rawStr.length, 56)
        if (take == rawStr.length) {
            w.writeUtf8(rawStr)
        } else {
            w.writeUtf8(rawStr.substring(0, take))
        }
        w.writeByte('"'.code)
        if (!userCmt.isNullOrEmpty()) {
            w.writeAscii(" | ")
            w.writeUtf8(userCmt)
        }
    }

    private fun findFirstFuncAtOrAfter(sortedFuncs: List<ElfFunction>, vaddr: Long): Int {
        var lo = 0
        var hi = sortedFuncs.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (sortedFuncs[mid].addr < vaddr) lo = mid + 1 else hi = mid
        }
        return lo
    }

    /**
     * Backwards-compatible BufferedWriter overload powered by the zero-allocation `writeFullLstFast` engine.
     */
    fun writeFullLst(
        writer: BufferedWriter,
        bin: LoadedBinary,
        renames: Map<Long, String>,
        comments: Map<Long, String>
    ): Long {
        val adapterOs = object : OutputStream() {
            override fun write(b: Int) {
                writer.write(b)
            }
            override fun write(b: ByteArray, off: Int, len: Int) {
                writer.write(String(b, off, len, Charsets.UTF_8))
            }
            override fun flush() {
                writer.flush()
            }
        }
        val res = writeFullLstFast(adapterOs, bin, renames, comments, null)
        writer.flush()
        return res.lineCount
    }

    fun exportFullLst(
        bin: LoadedBinary,
        renames: Map<Long, String>,
        comments: Map<Long, String>
    ): String {
        val baos = ByteArrayOutputStream(65536)
        writeFullLstFast(baos, bin, renames, comments, null)
        return baos.toString("UTF-8")
    }

    fun exportCurrentFunctionC(
        bin: LoadedBinary,
        func: ElfFunction,
        renames: Map<Long, String>
    ): String = bin.buffer.withReadLease {
        val name = renames[func.addr] ?: func.rawName
        return@withReadLease PseudocodeGenerator.generate(bin, func, name)
    }

    /**
     * Streaming C pseudocode exporter with live progress & instant cancellation.
     */
    fun writeAllCFast(
        os: OutputStream,
        bin: LoadedBinary,
        renames: Map<Long, String>,
        onProgress: ((doneFuncs: Long, totalFuncs: Long, bytesWritten: Long) -> Boolean)? = null
    ): ExportResult = bin.buffer.withReadLease {
        val w = FastAsciiWriter(os, 262_144)
        w.writeAscii("/* Decompiled C pseudocode for ")
        w.writeUtf8(bin.fileName)
        w.writeAscii(" */\n#include <stdint.h>\n\n")

        val nonPltTotal = bin.functions.count { !it.isPlt }.toLong().coerceAtLeast(1L)
        var done = 0L
        if (onProgress != null && !onProgress(0L, nonPltTotal, w.totalBytesWritten)) {
            w.flush()
            return@withReadLease ExportResult(0L, w.totalBytesWritten, cancelled = true)
        }

        for (f in bin.functions) {
            if (f.isPlt) continue
            val name = renames[f.addr] ?: f.rawName
            w.writeUtf8(PseudocodeGenerator.generate(bin, f, name))
            w.writeByte('\n'.code)
            done++
            if ((done and 63L) == 0L && onProgress != null) {
                if (!onProgress(done, nonPltTotal, w.totalBytesWritten)) {
                    w.flush()
                    return@withReadLease ExportResult(done, w.totalBytesWritten, cancelled = true)
                }
            }
        }
        w.flush()
        onProgress?.invoke(done, nonPltTotal, w.totalBytesWritten)
        return@withReadLease ExportResult(done, w.totalBytesWritten, cancelled = false)
    }

    fun writeAllC(
        writer: BufferedWriter,
        bin: LoadedBinary,
        renames: Map<Long, String>
    ): Int {
        val adapterOs = object : OutputStream() {
            override fun write(b: Int) { writer.write(b) }
            override fun write(b: ByteArray, off: Int, len: Int) {
                writer.write(String(b, off, len, Charsets.UTF_8))
            }
            override fun flush() { writer.flush() }
        }
        val res = writeAllCFast(adapterOs, bin, renames, null)
        writer.flush()
        return res.lineCount.toInt()
    }
}
