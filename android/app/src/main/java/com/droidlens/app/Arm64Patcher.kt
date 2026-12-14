package com.droidlens.app

/**
 * Pure-Kotlin AArch64 (ARM64) instruction patch encoder and IDA-style AOB byte-signature generator.
 * Produces standard little-endian ARM64 machine code for local binary editing.
 */
object Arm64Patcher {

    /** ARM64 NOP: 1F 20 03 D5 (0xD503201F) */
    fun nopBytes(): ByteArray = encodeWords(intArrayOf(0xD503201F.toInt()))

    /** ARM64 RET: C0 03 5F D6 (0xD65F03C0) */
    fun returnImmediatelyBytes(): ByteArray = encodeWords(intArrayOf(0xD65F03C0.toInt()))

    /** ARM64 MOV W0, #1; RET (true) or MOV W0, #0; RET (false) */
    fun returnBoolBytes(value: Boolean): ByteArray {
        val mov = if (value) 0x52800020 else 0x52800000 // mov w0, #1 / mov w0, #0
        return encodeWords(intArrayOf(mov, 0xD65F03C0.toInt()))
    }

    /**
     * Encodes an arbitrary 64-bit signed integer return stub into X0 + RET using minimal
     * MOVZ / MOVN / MOVK instructions.
     */
    fun returnIntBytes(value: Long): ByteArray {
        val words = ArrayList<Int>(5)
        if (value in 0L..0xFFFFL) {
            // movz x0, #imm16 (or mov w0, #imm16)
            val imm16 = (value and 0xFFFFL).toInt()
            words.add(0xD2800000.toInt() or (imm16 shl 5)) // movz x0, #imm16
        } else if (value in -0x10000L..-1L) {
            val inv = (value.inv() and 0xFFFFL).toInt()
            words.add(0x92800000.toInt() or (inv shl 5)) // movn x0, #inv
        } else {
            val h0 = (value and 0xFFFFL).toInt()
            val h1 = ((value ushr 16) and 0xFFFFL).toInt()
            val h2 = ((value ushr 32) and 0xFFFFL).toInt()
            val h3 = ((value ushr 48) and 0xFFFFL).toInt()
            words.add(0xD2800000.toInt() or (h0 shl 5)) // movz x0, #h0
            if (h1 != 0) words.add(0xF2A00000.toInt() or (h1 shl 5)) // movk x0, #h1, lsl #16
            if (h2 != 0) words.add(0xF2C00000.toInt() or (h2 shl 5)) // movk x0, #h2, lsl #32
            if (h3 != 0) words.add(0xF2E00000.toInt() or (h3 shl 5)) // movk x0, #h3, lsl #48
        }
        words.add(0xD65F03C0.toInt()) // ret
        return encodeWords(words.toIntArray())
    }

    /**
     * Encodes an IEEE-754 single-precision float return stub into S0 + RET:
     *   movz w0, #lo16
     *   [movk w0, #hi16, lsl #16]
     *   fmov s0, w0  (0x1E270000)
     *   ret          (0xD65F03C0)
     */
    fun returnFloatBytes(value: Float): ByteArray {
        val bits = java.lang.Float.floatToRawIntBits(value)
        val lo = bits and 0xFFFF
        val hi = (bits ushr 16) and 0xFFFF
        val words = ArrayList<Int>(4)
        words.add(0x52800000 or (lo shl 5)) // movz w0, #lo
        if (hi != 0) {
            words.add(0x72A00000 or (hi shl 5)) // movk w0, #hi, lsl #16
        }
        words.add(0x1E270000) // fmov s0, w0
        words.add(0xD65F03C0.toInt()) // ret
        return encodeWords(words.toIntArray())
    }

    /**
     * Parses hex byte input such as "1F 20 03 D5" or "1F2003D5" into a ByteArray.
     */
    fun parseHexBytes(input: String): ByteArray {
        val cleaned = input.replace(Regex("[^0-9A-Fa-f]"), "")
        require(cleaned.isNotEmpty()) { "Enter at least one hex byte (e.g. 1F 20 03 D5)." }
        require(cleaned.length % 2 == 0) { "Hex string must have an even number of characters." }
        val out = ByteArray(cleaned.length / 2)
        for (i in out.indices) {
            out[i] = cleaned.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    fun formatHexBytes(bytes: ByteArray): String =
        bytes.joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }

    /**
     * Inverts a conditional ARM64 branch instruction in-place:
     * - B.cond (e.g. B.EQ <-> B.NE, B.LT <-> B.GE, B.GT <-> B.LE) via toggling bit 0
     * - CBZ <-> CBNZ via toggling bit 24
     * - TBZ <-> TBNZ via toggling bit 24
     */
    fun invertBranchBytes(rawInsn: Int): Pair<ByteArray, String>? {
        if ((rawInsn and 0xFF000010.toInt()) == 0x54000000) {
            val cond = rawInsn and 0xF
            if (cond >= 14) return null // AL/NV cannot be inverted
            val invWord = rawInsn xor 1
            val condNames = arrayOf("eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")
            return encodeWords(intArrayOf(invWord)) to "Invert b.${condNames[cond]} -> b.${condNames[cond xor 1]}"
        }
        if (((rawInsn ushr 25) and 0x3F) == 0b011010) {
            val isCbnz = ((rawInsn ushr 24) and 1) != 0
            val invWord = rawInsn xor (1 shl 24)
            return encodeWords(intArrayOf(invWord)) to (if (isCbnz) "Invert cbnz -> cbz" else "Invert cbz -> cbnz")
        }
        if (((rawInsn ushr 25) and 0x3F) == 0b011011) {
            val isTbnz = ((rawInsn ushr 24) and 1) != 0
            val invWord = rawInsn xor (1 shl 24)
            return encodeWords(intArrayOf(invWord)) to (if (isTbnz) "Invert tbnz -> tbz" else "Invert tbz -> tbnz")
        }
        return null
    }

    /**
     * Lightweight symbol-aware ARM64 single-instruction assembler for live binary editing.
     * Supports: nop, ret, brk #imm, b/bl <addr|sym>, b.<cond> <addr|sym>, cbz/cbnz <r>, <addr|sym>,
     * mov <r>, #<imm16>, mov <rd>, <rm>, add/sub <rd>, <rn>, #<imm12>.
     */
    fun assembleInstruction(
        asmText: String,
        pcAddr: Long,
        resolveSymbol: (String) -> Long? = { null }
    ): Pair<ByteArray, String> {
        val clean = asmText.trim().replace(Regex("\\s+"), " ")
        require(clean.isNotEmpty()) { "Enter an ARM64 instruction (e.g. mov x0, #1 or b 0x1234)." }
        val spaceIdx = clean.indexOf(' ')
        val mnem = (if (spaceIdx > 0) clean.substring(0, spaceIdx) else clean).lowercase()
        val opsRaw = if (spaceIdx > 0) clean.substring(spaceIdx + 1).trim() else ""
        val ops = if (opsRaw.isEmpty()) emptyList() else opsRaw.split(",").map { it.trim() }

        fun parseReg(tok: String): Pair<Boolean, Int> {
            val t = tok.lowercase()
            if (t == "sp" || t == "xzr") return true to 31
            if (t == "wsp" || t == "wzr") return false to 31
            require(t.length >= 2 && (t[0] == 'x' || t[0] == 'w')) { "Expected ARM64 register (x0..x30/w0..w30), got '$tok'" }
            val num = t.substring(1).toIntOrNull()
            require(num != null && num in 0..30) { "Register index out of range: '$tok'" }
            return (t[0] == 'x') to num
        }

        fun parseImm(tok: String): Long {
            val s = tok.removePrefix("#").trim()
            return if (s.startsWith("0x", true)) s.substring(2).toLong(16)
            else if (s.startsWith("-0x", true)) -s.substring(3).toLong(16)
            else s.toLong(10)
        }

        fun parseTarget(tok: String): Long {
            val s = tok.removePrefix("#").trim()
            if (s.startsWith("0x", true)) return s.substring(2).toLong(16)
            if (s.startsWith("loc_", true)) return s.substring(4).toLong(16)
            if (s.startsWith("sub_", true)) return s.substring(4).toLong(16)
            resolveSymbol(s)?.let { return it }
            s.toLongOrNull(16)?.let { return it }
            error("Unknown branch target or symbol: '$tok'")
        }

        val word: Int = when {
            mnem == "nop" -> 0xD503201F.toInt()
            mnem == "ret" -> 0xD65F03C0.toInt()
            mnem == "brk" -> {
                val imm = if (ops.isNotEmpty()) parseImm(ops[0]).toInt() and 0xFFFF else 0
                0xD4200000.toInt() or (imm shl 5)
            }
            mnem == "b" || mnem == "bl" -> {
                require(ops.size == 1) { "Usage: $mnem <address or symbol>" }
                val tgt = parseTarget(ops[0])
                val delta = tgt - pcAddr
                require((delta and 3L) == 0L) { "Branch target must be 4-byte aligned." }
                val imm26 = delta shr 2
                require(imm26 in -(1L shl 25) until (1L shl 25)) { "Target out of +-128 MB B/BL range." }
                val base = if (mnem == "bl") 0x94000000.toInt() else 0x14000000
                base or (imm26.toInt() and 0x03FFFFFF)
            }
            mnem.startsWith("b.") -> {
                require(ops.size == 1) { "Usage: $mnem <address or symbol>" }
                val condList = listOf("eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al")
                val cond = condList.indexOf(mnem.removePrefix("b."))
                require(cond >= 0) { "Unknown condition code in '$mnem'" }
                val tgt = parseTarget(ops[0])
                val delta = tgt - pcAddr
                require((delta and 3L) == 0L) { "Branch target must be 4-byte aligned." }
                val imm19 = delta shr 2
                require(imm19 in -(1L shl 18) until (1L shl 18)) { "Target out of +-1 MB B.cond range." }
                0x54000000 or ((imm19.toInt() and 0x7FFFF) shl 5) or cond
            }
            mnem == "cbz" || mnem == "cbnz" -> {
                require(ops.size == 2) { "Usage: $mnem <xN|wN>, <address>" }
                val (is64, rt) = parseReg(ops[0])
                val tgt = parseTarget(ops[1])
                val delta = tgt - pcAddr
                require((delta and 3L) == 0L) { "Branch target must be 4-byte aligned." }
                val imm19 = delta shr 2
                require(imm19 in -(1L shl 18) until (1L shl 18)) { "Target out of +-1 MB CBZ/CBNZ range." }
                val sf = if (is64) (1 shl 31) else 0
                val op = if (mnem == "cbnz") (1 shl 24) else 0
                sf or 0x34000000 or op or ((imm19.toInt() and 0x7FFFF) shl 5) or rt
            }
            mnem == "mov" -> {
                require(ops.size == 2) { "Usage: mov <xD|wD>, <#imm | xM|wM>" }
                val (is64, rd) = parseReg(ops[0])
                val rhs = ops[1]
                if (rhs.startsWith("#") || rhs.startsWith("0x", true) || rhs[0].isDigit() || rhs[0] == '-') {
                    val imm = parseImm(rhs)
                    val sf = if (is64) (1 shl 31) else 0
                    if (imm in 0L..0xFFFFL) {
                        sf or 0x52800000 or ((imm.toInt() and 0xFFFF) shl 5) or rd
                    } else if (imm in -0x10000L..-1L) {
                        val inv = (imm.inv() and 0xFFFFL).toInt()
                        sf or 0x12800000 or (inv shl 5) or rd
                    } else {
                        error("Single-instruction MOV immediate must fit in -65536..65535 (use Function: return whole number for 64-bit).")
                    }
                } else {
                    val (rm64, rm) = parseReg(rhs)
                    require(is64 == rm64) { "Register widths must match (x with x, w with w)." }
                    val sf = if (is64) (1 shl 31) else 0
                    // ORR rd, xzr, rm
                    sf or 0x2A0003E0 or (rm shl 16) or rd
                }
            }
            mnem == "add" || mnem == "sub" -> {
                require(ops.size == 3) { "Usage: $mnem <rd>, <rn>, <#imm12>" }
                val (is64, rd) = parseReg(ops[0])
                val (rn64, rn) = parseReg(ops[1])
                require(is64 == rn64) { "Register widths must match." }
                val imm = parseImm(ops[2])
                require(imm in 0L..0xFFFL) { "Immediate must be in 0..0xFFF." }
                val sf = if (is64) (1 shl 31) else 0
                val op = if (mnem == "sub") (1 shl 30) else 0
                sf or op or 0x11000000 or ((imm.toInt() and 0xFFF) shl 10) or (rn shl 5) or rd
            }
            mnem == "trampoline" || mnem == "farb" -> {
                require(ops.size == 1) { "Usage: trampoline <target_addr_or_symbol>" }
                val tgt = parseTarget(ops[0])
                return synthesizePieTrampolineBytes(pcAddr, tgt)
            }
            else -> error("Unsupported mnemonic '$mnem'. Supported: nop, ret, brk, b, bl, b.<cond>, cbz, cbnz, mov, add, sub, trampoline.")
        }
        return encodeWords(intArrayOf(word)) to "Asm: $clean"
    }

    /**
     * Synthesizes a PIE-safe 12-byte ARM64 far-jump trampoline (±4 GiB range, survives ASLR):
     *   ADRP X16, page(toTarget)
     *   ADD  X16, X16, #pageoff(toTarget)
     *   BR   X16
     * Essential when target code caves exceed the ±128 MB range of a single ARM64 `B` instruction.
     */
    fun synthesizePieTrampolineBytes(fromPc: Long, toTarget: Long): Pair<ByteArray, String> {
        require((toTarget and 3L) == 0L) { "Trampoline target 0x${toTarget.toString(16)} must be 4-byte aligned." }
        val fromPage = fromPc and -4096L
        val targetPage = toTarget and -4096L
        val pageDelta = (targetPage - fromPage) shr 12
        require(pageDelta in -(1L shl 20) until (1L shl 20)) {
            "Target 0x${toTarget.toString(16)} exceeds ±4 GiB ADRP range from 0x${fromPc.toString(16)}."
        }
        val immlo = (pageDelta and 3L).toInt()
        val immhi = ((pageDelta ushr 2) and 0x7FFFFL).toInt()
        val rd = 16 // X16 (IP0 intra-procedure-call scratch register per AAPCS64)
        val adrpWord = (1 shl 31) or (immlo shl 29) or (0b10000 shl 24) or (immhi shl 5) or rd
        val pageOff = (toTarget and 0xFFFL).toInt()
        val addWord = 0x91000000.toInt() or (pageOff shl 10) or (rd shl 5) or rd
        val brWord = 0xD61F0200.toInt() // br x16
        return encodeWords(intArrayOf(adrpWord, addWord, brWord)) to
            "PIE Trampoline (12B ADRP+ADD+BR X16 -> 0x${toTarget.toString(16).uppercase()})"
    }

    /**
     * Inspects a function's first 16 bytes (4 instructions) for short-function length or
     * PC-relative instructions (ADRP/ADR/B/BL/CBZ/TBZ/LDR literal) that require relocation care.
     */
    fun inspectPrologueSafety(bin: LoadedBinary, func: ElfFunction): String {
        if (func.size < 12L) {
            return "Caution: function is only ${func.size} bytes (< 12 B); cannot safely fit a 12-byte PIE trampoline."
        }
        if (func.size < 16L) {
            return "Caution: function is only ${func.size} bytes (< 16 B); fits 12B PIE trampoline, but 16B edits overflow."
        }
        val insns = bin.decodeRangeFromAddr(func.addr, 4)
        val pcRel = insns.filter {
            it.mnemonic == "adrp" || it.mnemonic == "adr" || it.isBranch || it.isCall ||
                (it.mnemonic == "ldr" && !it.operands.contains("["))
        }
        return if (pcRel.isEmpty()) {
            "Prologue clean (${func.size} B, 0 PC-relative ops in first 16 B — safe for 12B PIE trampoline)."
        } else {
            val list = pcRel.joinToString(", ") { it.mnemonic.uppercase() }
            "Note: PC-relative instruction(s) in first 16 B ($list) — verify offsets if relocating."
        }
    }

    /**
     * Generates an IDA-style AOB byte signature starting at [addr], masking volatile PC-relative
     * branch / ADRP / ADR offset bytes with `??` so the signature survives minor builds.
     */
    fun generateByteSignature(bin: LoadedBinary, addr: Long, insnCount: Int = 6): String {
        val startOff = BinaryAnalytics.vaddrToFileOffset(bin, addr) ?: return ""
        val sb = StringBuilder()
        for (i in 0 until insnCount) {
            val off = startOff + i * 4
            if (off + 4 > bin.fileSize) break
            val raw = bin.buffer.getU32(off, bin.isLittleEndian)
            val b = bin.buffer.copyBytes(off, 4)
            val mask = volatileByteMask(raw)
            for (k in 0 until 4) {
                if (sb.isNotEmpty()) sb.append(' ')
                if ((mask and (1 shl k)) != 0) {
                    sb.append("??")
                } else {
                    sb.append("%02X".format(b[k].toInt() and 0xFF))
                }
            }
        }
        return sb.toString()
    }

    /**
     * Self-verifying unique AOB signature generator: starts at 4 instructions and expands up to 16
     * instructions until the pattern matches exactly 1 location across the binary.
     */
    fun generateUniqueByteSignature(bin: LoadedBinary, addr: Long): Pair<String, Int> {
        var bestSig = generateByteSignature(bin, addr, 6)
        if (bestSig.isEmpty()) return "" to 0
        // Skip full-binary verification scan on gigantic >80 MB files if >16 insns isn't needed;
        // check 4, 6, 8, 12, 16 insns with maxHits = 2 (stops immediately on 2nd match!).
        val counts = intArrayOf(4, 6, 8, 12, 16)
        var lastMatches = 0
        for (n in counts) {
            val sig = generateByteSignature(bin, addr, n)
            if (sig.isEmpty()) break
            bestSig = sig
            val hits = BinaryAnalytics.searchPattern(bin.buffer, sig, maxHits = 2)
            lastMatches = hits.size
            if (hits.size == 1) return sig to 1
        }
        return bestSig to lastMatches
    }

    private fun volatileByteMask(raw: Int): Int {
        val op26 = (raw ushr 26) and 0x3F
        // B / BL: imm26 spans bytes 0..2 and low 2 bits of byte 3 -> mask bytes 0,1,2
        if (op26 == 0b000101 || op26 == 0b100101) return 0b0111
        // ADR / ADRP: immhi+immlo span bytes 0..2
        if ((raw and 0x1F000000) == 0x10000000) return 0b0111
        // B.cond / CBZ / CBNZ / TBZ / TBNZ: branch imm in bytes 0..2
        if ((raw and 0xFF000010.toInt()) == 0x54000000 ||
            ((raw ushr 25) and 0x3F) == 0b011010 ||
            ((raw ushr 25) and 0x3F) == 0b011011
        ) return 0b0110
        return 0
    }

    private fun encodeWords(words: IntArray): ByteArray {
        val out = ByteArray(words.size * 4)
        for (i in words.indices) {
            val w = words[i]
            val base = i * 4
            out[base] = (w and 0xFF).toByte()
            out[base + 1] = ((w ushr 8) and 0xFF).toByte()
            out[base + 2] = ((w ushr 16) and 0xFF).toByte()
            out[base + 3] = ((w ushr 24) and 0xFF).toByte()
        }
        return out
    }
}
