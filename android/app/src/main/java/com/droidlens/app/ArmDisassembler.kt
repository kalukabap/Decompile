package com.droidlens.app

/**
 * AArch64 disassembly entrypoints using cached native batches when a compatible core is loaded.
 * The managed ARMv8.5-A fallback follows the A64 encoding tables (ALU, bitfields, MoveWidePreferred aliases,
 * LSE atomics, PAC/BTI, barriers, system registers, PRFM, scalar FP, and NEON SIMD).
 */
object ArmDisassembler {

    private val COND_NAMES = arrayOf(
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
    )

    private val EXTEND_NAMES = arrayOf(
        "uxtb", "uxth", "uxtw", "uxtx",
        "sxtb", "sxth", "sxtw", "sxtx"
    )

    private val SHIFT_NAMES = arrayOf("lsl", "lsr", "asr", "ror")

    private fun reg64(r: Int, spIf31: Boolean = false): String {
        val idx = r and 0x1F
        return if (idx == 31) (if (spIf31) "sp" else "xzr") else "x$idx"
    }

    private fun reg32(r: Int, spIf31: Boolean = false): String {
        val idx = r and 0x1F
        return if (idx == 31) (if (spIf31) "wsp" else "wzr") else "w$idx"
    }

    private fun regSized(is64: Boolean, r: Int, spIf31: Boolean = false): String =
        if (is64) reg64(r, spIf31) else reg32(r, spIf31)

    private fun signExtend(value: Long, bits: Int): Long {
        val shift = 64 - bits
        return (value shl shift) shr shift
    }

    private fun hexImm(v: Long): String {
        return if (v < 0) "-0x${(-v).toString(16)}" else "0x${v.toString(16)}"
    }

    private fun hexImmUnsigned(v: Long): String = "0x${java.lang.Long.toHexString(v)}"

    fun readU32(bytes: ByteArray, offset: Int, littleEndian: Boolean): Int {
        if (offset < 0 || offset > bytes.size - 4) return 0
        return if (littleEndian) {
            (bytes[offset].toInt() and 0xFF) or
                ((bytes[offset + 1].toInt() and 0xFF) shl 8) or
                ((bytes[offset + 2].toInt() and 0xFF) shl 16) or
                ((bytes[offset + 3].toInt() and 0xFF) shl 24)
        } else {
            ((bytes[offset].toInt() and 0xFF) shl 24) or
                ((bytes[offset + 1].toInt() and 0xFF) shl 16) or
                ((bytes[offset + 2].toInt() and 0xFF) shl 8) or
                (bytes[offset + 3].toInt() and 0xFF)
        }
    }

    /**
     * Lightweight ADRP tracker used when decoding a single visible row on-demand.
     * Clears caller-saved X0..X18 on BL while preserving callee-saved X19..X28 across calls.
     */
    fun trackAdrpQuick(insn: Int, addr: Long, arch: Arch, adrpPages: MutableMap<Int, Long>) {
        if (arch != Arch.ARM64) return
        val op26 = (insn ushr 26) and 0x3F
        if ((insn and 0x9F000000.toInt()) == 0x90000000.toInt()) {
            val u = insn.toLong() and 0xFFFFFFFFL
            val immlo = (u ushr 29) and 3L
            val immhi = (u ushr 5) and 0x7FFFFL
            val imm21 = signExtend((immhi shl 2) or immlo, 21)
            val rd = insn and 0x1F
            adrpPages[rd] = (addr and -4096L) + (imm21 shl 12)
        } else if (op26 == 0b100101) { // BL clobbers X0..X18, preserves X19..X28
            for (r in 0..18) adrpPages.remove(r)
        } else if ((insn and 0xFFFFFC1F.toInt()) == 0xD65F0000.toInt() ||
            insn == 0xD65F0BFF.toInt() || insn == 0xD65F0FFF.toInt()
        ) {
            adrpPages.clear()
        }
    }

    fun decodeSingle(
        bytes: ByteArray,
        fileOffset: Int,
        addr: Long,
        arch: Arch,
        littleEndian: Boolean,
        adrpPages: MutableMap<Int, Long>,
        stringsByAddr: Map<Long, ElfString>
    ): Instruction {
        val raw = readU32(bytes, fileOffset, littleEndian)
        val insnBytes = if (fileOffset >= 0 && fileOffset <= bytes.size - 4) {
            bytes.copyOfRange(fileOffset, fileOffset + 4)
        } else {
            ByteArray(4)
        }
        return if (arch == Arch.ARM64) {
            if (NativeCore.available) return NativeDecoder.instruction(bytes, fileOffset, addr, raw, insnBytes, littleEndian, adrpPages, stringsByAddr)
            decodeArm64(raw, addr, fileOffset.toLong(), insnBytes, adrpPages, stringsByAddr)
        } else {
            Instruction(
                addr = addr,
                offset = fileOffset.toLong(),
                bytes = insnBytes,
                mnemonic = "dcd",
                operands = "0x${(raw.toLong() and 0xFFFFFFFFL).toString(16).padStart(8, '0')}"
            )
        }
    }

    fun decodeSingle(
        buffer: BinaryBuffer,
        fileOffset: Int,
        addr: Long,
        arch: Arch,
        littleEndian: Boolean,
        adrpPages: MutableMap<Int, Long>,
        stringsByAddr: Map<Long, ElfString>
    ): Instruction {
        val raw = buffer.getU32(fileOffset, littleEndian)
        val insnBytes = buffer.copyBytes(fileOffset, 4)
        return if (arch == Arch.ARM64) {
            if (NativeCore.available) return NativeDecoder.instruction(buffer, fileOffset, addr, raw, insnBytes, littleEndian, adrpPages, stringsByAddr)
            decodeArm64(raw, addr, fileOffset.toLong(), insnBytes, adrpPages, stringsByAddr)
        } else {
            Instruction(
                addr = addr,
                offset = fileOffset.toLong(),
                bytes = insnBytes,
                mnemonic = "dcd",
                operands = "0x${(raw.toLong() and 0xFFFFFFFFL).toString(16).padStart(8, '0')}"
            )
        }
    }

    fun decodeRange(
        bytes: ByteArray,
        fileOffset: Int,
        baseAddr: Long,
        byteLength: Int,
        arch: Arch,
        littleEndian: Boolean,
        stringsByAddr: Map<Long, ElfString>
    ): List<Instruction> {
        val out = ArrayList<Instruction>(byteLength / 4 + 1)
        val limit = minOf(bytes.size, fileOffset + byteLength)
        var off = fileOffset
        var addr = baseAddr
        val adrpPages = HashMap<Int, Long>()

        while (off + 4 <= limit) {
            out.add(decodeSingle(bytes, off, addr, arch, littleEndian, adrpPages, stringsByAddr))
            off += 4
            addr += 4
        }
        return out
    }

    fun decodeRange(
        buffer: BinaryBuffer,
        fileOffset: Int,
        baseAddr: Long,
        byteLength: Int,
        arch: Arch,
        littleEndian: Boolean,
        stringsByAddr: Map<Long, ElfString>
    ): List<Instruction> {
        val out = ArrayList<Instruction>(minOf(byteLength / 4 + 1, 16384))
        val limit = minOf(buffer.size, fileOffset + byteLength)
        var off = fileOffset
        var addr = baseAddr
        val adrpPages = HashMap<Int, Long>()

        while (off + 4 <= limit) {
            out.add(decodeSingle(buffer, off, addr, arch, littleEndian, adrpPages, stringsByAddr))
            off += 4
            addr += 4
        }
        return out
    }

    /**
     * Exact precomputed 8,192-entry (64 KB) AArch64 DecodeBitMasks lookup table indexed by
     * (N << 12) | (immr << 6) | imms. Properly rejects illegal all-ones encodings (s == levels).
     */
    private val BITMASK_TABLE: LongArray by lazy(LazyThreadSafetyMode.PUBLICATION) {
        LongArray(8192) { key ->
            val n = (key ushr 12) and 1
            val immr = (key ushr 6) and 0x3F
            val imms = key and 0x3F
            val combined = (n shl 6) or (imms.inv() and 0x3F)
            val len = 31 - Integer.numberOfLeadingZeros(combined)
            if (len < 1) {
                0L
            } else {
                val esize = 1 shl len
                val levels = esize - 1
                val s = imms and levels
                if (s == levels) {
                    0L // Reserved all-ones mask
                } else {
                    val r = immr and levels
                    val welem = if (s + 1 >= 64) -1L else ((1L shl (s + 1)) - 1L)
                    val mask = if (esize >= 64) -1L else ((1L shl esize) - 1L)
                    val rot = if (r == 0) welem else ((welem ushr r) or (welem shl (esize - r))) and mask
                    var rep = 0L
                    var pos = 0
                    while (pos < 64) {
                        rep = rep or (rot shl pos)
                        pos += esize
                    }
                    rep
                }
            }
        }
    }

    private fun decodeBitmaskImmediate(is64: Boolean, n: Int, immr: Int, imms: Int): Long? {
        if (!is64 && n != 0) return null
        val key = ((n and 1) shl 12) or ((immr and 0x3F) shl 6) or (imms and 0x3F)
        val full = BITMASK_TABLE[key]
        if (full == 0L) return null
        return if (is64) full else (full and 0xFFFFFFFFL)
    }

    private fun clearCallerSavedAdrp(adrpPages: MutableMap<Int, Long>) {
        if (adrpPages.isEmpty()) return
        for (r in 0..18) adrpPages.remove(r)
    }

    private fun decodeFpImm8(imm8: Int): String {
        val sign = (imm8 ushr 7) and 1
        val expBits = (imm8 ushr 4) and 7
        val exp = (expBits xor 4) - 3
        val mant = imm8 and 0xF
        val mantVal = 1.0 + mant / 16.0
        val scale = if (exp >= 0) (1 shl exp).toDouble() else 1.0 / (1 shl (-exp)).toDouble()
        val value = (if (sign != 0) -1.0 else 1.0) * mantVal * scale
        return if (value == value.toLong().toDouble()) "#${value.toLong()}.0" else "#$value"
    }

    private fun formatPrfOp(rt: Int): String = when (rt and 0x1F) {
        0x00 -> "pldl1keep"
        0x01 -> "pldl1strm"
        0x02 -> "pldl2keep"
        0x03 -> "pldl2strm"
        0x04 -> "pldl3keep"
        0x05 -> "pldl3strm"
        0x08 -> "plil1keep"
        0x09 -> "plil1strm"
        0x0A -> "plil2keep"
        0x0B -> "plil2strm"
        0x0C -> "plil3keep"
        0x0D -> "plil3strm"
        0x10 -> "pstl1keep"
        0x11 -> "pstl1strm"
        0x12 -> "pstl2keep"
        0x13 -> "pstl2strm"
        0x14 -> "pstl3keep"
        0x15 -> "pstl3strm"
        else -> "#0x${(rt and 0x1F).toString(16)}"
    }

    private fun decodeArm64(
        insn: Int,
        addr: Long,
        offset: Long,
        rawBytes: ByteArray,
        adrpPages: MutableMap<Int, Long>,
        stringsByAddr: Map<Long, ElfString>
    ): Instruction {
        val u = insn.toLong() and 0xFFFFFFFFL

        // Common system / hint / PAC / BTI instructions
        when (insn) {
            0xD503201F.toInt() -> return Instruction(addr, offset, rawBytes, "nop", "")
            0xD503203F.toInt() -> return Instruction(addr, offset, rawBytes, "yield", "")
            0xD503205F.toInt() -> return Instruction(addr, offset, rawBytes, "wfe", "")
            0xD503207F.toInt() -> return Instruction(addr, offset, rawBytes, "wfi", "")
            0xD503209F.toInt() -> return Instruction(addr, offset, rawBytes, "sev", "")
            0xD50320BF.toInt() -> return Instruction(addr, offset, rawBytes, "sevl", "")
            0xD50320FF.toInt() -> return Instruction(addr, offset, rawBytes, "xpaclri", "")
            0xD503211F.toInt() -> return Instruction(addr, offset, rawBytes, "pacia1716", "")
            0xD503215F.toInt() -> return Instruction(addr, offset, rawBytes, "pacib1716", "")
            0xD503219F.toInt() -> return Instruction(addr, offset, rawBytes, "autia1716", "")
            0xD50321DF.toInt() -> return Instruction(addr, offset, rawBytes, "autib1716", "")
            0xD503221F.toInt() -> return Instruction(addr, offset, rawBytes, "esb", "")
            0xD503229F.toInt() -> return Instruction(addr, offset, rawBytes, "csdb", "")
            0xD503231F.toInt() -> return Instruction(addr, offset, rawBytes, "paciaz", "")
            0xD503233F.toInt() -> return Instruction(addr, offset, rawBytes, "paciasp", "")
            0xD503235F.toInt() -> return Instruction(addr, offset, rawBytes, "pacibz", "")
            0xD503237F.toInt() -> return Instruction(addr, offset, rawBytes, "pacibsp", "")
            0xD503239F.toInt() -> return Instruction(addr, offset, rawBytes, "autiaz", "")
            0xD50323BF.toInt() -> return Instruction(addr, offset, rawBytes, "autiasp", "")
            0xD50323DF.toInt() -> return Instruction(addr, offset, rawBytes, "autibz", "")
            0xD50323FF.toInt() -> return Instruction(addr, offset, rawBytes, "autibsp", "")
            0xD503241F.toInt() -> return Instruction(addr, offset, rawBytes, "bti", "")
            0xD503245F.toInt() -> return Instruction(addr, offset, rawBytes, "bti", "c")
            0xD503249F.toInt() -> return Instruction(addr, offset, rawBytes, "bti", "j")
            0xD50324DF.toInt() -> return Instruction(addr, offset, rawBytes, "bti", "jc")
        }

        // Barriers: CLREX / DSB / DMB / ISB
        if ((insn and 0xFFFFF0FF.toInt()) == 0xD503305F.toInt()) {
            val crm = (insn ushr 8) and 0xF
            return Instruction(addr, offset, rawBytes, "clrex", if (crm == 0xF) "" else "#0x${crm.toString(16)}")
        }
        if ((insn and 0xFFFFF09F.toInt()) == 0xD503309F.toInt()) {
            val op2 = (insn ushr 5) and 7
            val crm = (insn ushr 8) and 0xF
            val mnem = when (op2) {
                4 -> "dsb"
                5 -> "dmb"
                6 -> "isb"
                else -> "sysbar"
            }
            val domain = when (crm) {
                0x1 -> "oshld"
                0x2 -> "oshst"
                0x3 -> "osh"
                0x5 -> "nshld"
                0x6 -> "nshst"
                0x7 -> "nsh"
                0x9 -> "ishld"
                0xA -> "ishst"
                0xB -> "ish"
                0xD -> "ld"
                0xE -> "st"
                0xF -> "sy"
                else -> "#0x${crm.toString(16)}"
            }
            return Instruction(addr, offset, rawBytes, mnem, if (op2 == 6) "" else domain)
        }

        // MRS / MSR
        if ((insn and 0xFFD00000.toInt()) == 0xD5100000.toInt()) {
            val isMrs = ((insn ushr 21) and 1) != 0
            val rt = insn and 0x1F
            val o0 = ((insn ushr 19) and 1) + 2
            val op1 = (insn ushr 16) and 7
            val crn = (insn ushr 12) and 0xF
            val crm = (insn ushr 8) and 0xF
            val op2 = (insn ushr 5) and 7
            val key = (o0 shl 14) or (op1 shl 11) or (crn shl 7) or (crm shl 3) or op2
            val sysName = SYSREGS[key] ?: "s${o0}_${op1}_c${crn}_c${crm}_${op2}"
            return if (isMrs) {
                adrpPages.remove(rt)
                Instruction(addr, offset, rawBytes, "mrs", "${reg64(rt)}, $sysName")
            } else {
                Instruction(addr, offset, rawBytes, "msr", "$sysName, ${reg64(rt)}")
            }
        }

        // Unconditional branch (register): BR, BLR, RET, ERET + PAC variants
        if ((insn and 0xFE000000.toInt()) == 0xD6000000.toInt()) {
            val opc = (insn ushr 21) and 0xF
            val op2 = (insn ushr 16) and 0x1F
            val op3 = (insn ushr 10) and 0x3F
            val rn = (insn ushr 5) and 0x1F
            val rm = insn and 0x1F
            if (op2 == 0x1F) {
                when {
                    opc == 0 && op3 == 0 && rm == 0 -> return Instruction(addr, offset, rawBytes, "br", reg64(rn), isBranch = true)
                    opc == 1 && op3 == 0 && rm == 0 -> {
                        clearCallerSavedAdrp(adrpPages)
                        return Instruction(addr, offset, rawBytes, "blr", reg64(rn), isCall = true)
                    }
                    opc == 2 && op3 == 0 && rm == 0 -> {
                        adrpPages.clear()
                        return Instruction(addr, offset, rawBytes, "ret", if (rn == 30) "" else reg64(rn), isReturn = true)
                    }
                    opc == 2 && op3 == 2 && rn == 31 && rm == 31 -> {
                        adrpPages.clear()
                        return Instruction(addr, offset, rawBytes, "retaa", "", isReturn = true)
                    }
                    opc == 2 && op3 == 3 && rn == 31 && rm == 31 -> {
                        adrpPages.clear()
                        return Instruction(addr, offset, rawBytes, "retab", "", isReturn = true)
                    }
                    opc == 4 && op3 == 0 && rn == 31 && rm == 0 -> return Instruction(addr, offset, rawBytes, "eret", "", isReturn = true)
                    opc == 4 && op3 == 2 && rn == 31 && rm == 31 -> return Instruction(addr, offset, rawBytes, "eretaa", "", isReturn = true)
                    opc == 4 && op3 == 3 && rn == 31 && rm == 31 -> return Instruction(addr, offset, rawBytes, "eretab", "", isReturn = true)
                    opc == 0 && op3 == 2 && rm == 31 -> return Instruction(addr, offset, rawBytes, "braaz", reg64(rn), isBranch = true)
                    opc == 0 && op3 == 3 && rm == 31 -> return Instruction(addr, offset, rawBytes, "brabz", reg64(rn), isBranch = true)
                    opc == 1 && op3 == 2 && rm == 31 -> {
                        clearCallerSavedAdrp(adrpPages)
                        return Instruction(addr, offset, rawBytes, "blraaz", reg64(rn), isCall = true)
                    }
                    opc == 1 && op3 == 3 && rm == 31 -> {
                        clearCallerSavedAdrp(adrpPages)
                        return Instruction(addr, offset, rawBytes, "blrabz", reg64(rn), isCall = true)
                    }
                    opc == 8 && op3 == 2 -> return Instruction(addr, offset, rawBytes, "braa", "${reg64(rn)}, ${reg64(rm, true)}", isBranch = true)
                    opc == 8 && op3 == 3 -> return Instruction(addr, offset, rawBytes, "brab", "${reg64(rn)}, ${reg64(rm, true)}", isBranch = true)
                    opc == 9 && op3 == 2 -> {
                        clearCallerSavedAdrp(adrpPages)
                        return Instruction(addr, offset, rawBytes, "blraa", "${reg64(rn)}, ${reg64(rm, true)}", isCall = true)
                    }
                    opc == 9 && op3 == 3 -> {
                        clearCallerSavedAdrp(adrpPages)
                        return Instruction(addr, offset, rawBytes, "blrab", "${reg64(rn)}, ${reg64(rm, true)}", isCall = true)
                    }
                }
            }
        }

        // Exception generation: SVC / HVC / SMC / BRK / HLT
        if ((insn and 0xFF000000.toInt()) == 0xD4000000.toInt()) {
            val opc = (insn ushr 21) and 7
            val ll = insn and 3
            val imm = (insn ushr 5) and 0xFFFF
            val mnem = when {
                opc == 0 && ll == 1 -> "svc"
                opc == 0 && ll == 2 -> "hvc"
                opc == 0 && ll == 3 -> "smc"
                opc == 1 && ll == 0 -> "brk"
                opc == 2 && ll == 0 -> "hlt"
                else -> null
            }
            if (mnem != null) {
                return Instruction(addr, offset, rawBytes, mnem, "#0x${imm.toString(16)}")
            }
        }

        // Unconditional B / BL
        val op26 = (insn ushr 26) and 0x3F
        if (op26 == 0b000101 || op26 == 0b100101) {
            val isBl = op26 == 0b100101
            if (isBl) clearCallerSavedAdrp(adrpPages)
            val imm26 = signExtend(u and 0x03FFFFFFL, 26) shl 2
            val target = addr + imm26
            val mnemonic = if (isBl) "bl" else "b"
            return Instruction(
                addr = addr,
                offset = offset,
                bytes = rawBytes,
                mnemonic = mnemonic,
                operands = "0x${target.toString(16)}",
                targetAddr = target,
                isBranch = !isBl,
                isCall = isBl
            )
        }

        // B.cond
        if ((insn and 0xFF000010.toInt()) == 0x54000000) {
            val imm19 = signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2
            val cond = insn and 0xF
            val target = addr + imm19
            return Instruction(
                addr = addr,
                offset = offset,
                bytes = rawBytes,
                mnemonic = "b.${COND_NAMES[cond]}",
                operands = "0x${target.toString(16)}",
                targetAddr = target,
                isBranch = true,
                isCondBranch = true
            )
        }

        // CBZ / CBNZ (bits 30..25 = 011010)
        if (((insn ushr 25) and 0x3F) == 0b011010) {
            val is64 = (insn ushr 31) != 0
            val isNz = ((insn ushr 24) and 1) != 0
            val imm19 = signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2
            val rt = insn and 0x1F
            val target = addr + imm19
            return Instruction(
                addr = addr,
                offset = offset,
                bytes = rawBytes,
                mnemonic = if (isNz) "cbnz" else "cbz",
                operands = "${regSized(is64, rt)}, 0x${target.toString(16)}",
                targetAddr = target,
                isBranch = true,
                isCondBranch = true
            )
        }

        // TBZ / TBNZ (bits 30..25 = 011011)
        if (((insn ushr 25) and 0x3F) == 0b011011) {
            val b5 = (insn ushr 31) and 1
            val isNz = ((insn ushr 24) and 1) != 0
            val b40 = (insn ushr 19) and 0x1F
            val bit = (b5 shl 5) or b40
            val imm14 = signExtend((u ushr 5) and 0x3FFFL, 14) shl 2
            val rt = insn and 0x1F
            val reg = if (b5 == 1) reg64(rt) else reg32(rt)
            val target = addr + imm14
            return Instruction(
                addr = addr,
                offset = offset,
                bytes = rawBytes,
                mnemonic = if (isNz) "tbnz" else "tbz",
                operands = "$reg, #$bit, 0x${target.toString(16)}",
                targetAddr = target,
                isBranch = true,
                isCondBranch = true
            )
        }

        // ADR / ADRP
        if ((insn and 0x1F000000) == 0x10000000) {
            val isAdrp = (insn ushr 31) != 0
            val immlo = (u ushr 29) and 3L
            val immhi = (u ushr 5) and 0x7FFFFL
            val imm21 = signExtend((immhi shl 2) or immlo, 21)
            val rd = insn and 0x1F
            val target = if (isAdrp) (addr and -4096L) + (imm21 shl 12) else addr + imm21
            if (isAdrp) {
                adrpPages[rd] = target
            } else {
                adrpPages.remove(rd)
            }
            val strHit = stringsByAddr[target]
            val comment = if (strHit != null) "\"${strHit.value.take(56)}\"" else ""
            return Instruction(
                addr = addr,
                offset = offset,
                bytes = rawBytes,
                mnemonic = if (isAdrp) "adrp" else "adr",
                operands = "${reg64(rd)}, 0x${target.toString(16)}",
                targetAddr = if (strHit != null || !isAdrp) target else null,
                autoComment = comment
            )
        }

        // ADD / ADDS / SUB / SUBS (immediate)
        if (((insn ushr 24) and 0x1F) == 0b10001) {
            val is64 = (insn ushr 31) != 0
            val isSub = ((insn ushr 30) and 1) != 0
            val setFlags = ((insn ushr 29) and 1) != 0
            val shift = ((insn ushr 22) and 1) * 12
            val imm12 = ((insn ushr 10) and 0xFFF).toLong()
            val imm = imm12 shl shift
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F

            var resolvedTarget: Long? = null
            var comment = ""
            if (!isSub && !setFlags && is64) {
                val page = adrpPages[rn]
                if (page != null) {
                    val full = page + imm
                    resolvedTarget = full
                    val strHit = stringsByAddr[full]
                    comment = if (strHit != null) {
                        "\"${strHit.value.take(56)}\""
                    } else {
                        "off_${full.toString(16).uppercase()}"
                    }
                }
            }
            adrpPages.remove(rd)

            if (setFlags && rd == 31) {
                val mnem = if (isSub) "cmp" else "cmn"
                return Instruction(addr, offset, rawBytes, mnem, "${regSized(is64, rn, true)}, #${hexImm(imm)}")
            }
            if (!isSub && !setFlags && imm == 0L && (rd == 31 || rn == 31)) {
                return Instruction(addr, offset, rawBytes, "mov", "${regSized(is64, rd, true)}, ${regSized(is64, rn, true)}")
            }
            val mnem = when {
                isSub && setFlags -> "subs"
                isSub -> "sub"
                setFlags -> "adds"
                else -> "add"
            }
            return Instruction(
                addr = addr,
                offset = offset,
                bytes = rawBytes,
                mnemonic = mnem,
                operands = "${regSized(is64, rd, !setFlags)}, ${regSized(is64, rn, true)}, #${hexImm(imm)}",
                targetAddr = resolvedTarget,
                autoComment = comment
            )
        }

        // Logical (immediate): AND / ORR / EOR / ANDS (bits 28..23 = 100100)
        if (((insn ushr 23) and 0x3F) == 0b100100) {
            val is64 = (insn ushr 31) != 0
            val opc = (insn ushr 29) and 3
            val n = (insn ushr 22) and 1
            val immr = (insn ushr 16) and 0x3F
            val imms = (insn ushr 10) and 0x3F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            val imm = decodeBitmaskImmediate(is64, n, immr, imms)
            if (imm != null) {
                adrpPages.remove(rd)
                if (opc == 1 && rn == 31) {
                    return Instruction(addr, offset, rawBytes, "mov", "${regSized(is64, rd, true)}, #${hexImmUnsigned(imm)}")
                }
                if (opc == 3 && rd == 31) {
                    return Instruction(addr, offset, rawBytes, "tst", "${regSized(is64, rn)}, #${hexImmUnsigned(imm)}")
                }
                val mnem = when (opc) {
                    0 -> "and"
                    1 -> "orr"
                    2 -> "eor"
                    else -> "ands"
                }
                return Instruction(
                    addr, offset, rawBytes, mnem,
                    "${regSized(is64, rd, opc != 3)}, ${regSized(is64, rn)}, #${hexImmUnsigned(imm)}"
                )
            }
        }

        // MOVZ / MOVN / MOVK (bits 28..23 = 100101) with ARMv8-A MoveWidePreferred aliases
        if (((insn ushr 23) and 0x3F) == 0b100101) {
            val is64 = (insn ushr 31) != 0
            val opc = (insn ushr 29) and 3
            val hw = (insn ushr 21) and 3
            val imm16 = (insn ushr 5) and 0xFFFF
            val rd = insn and 0x1F
            adrpPages.remove(rd)
            val shift = hw * 16
            val lslPart = if (hw > 0) ", lsl #$shift" else ""
            val rdStr = regSized(is64, rd)
            return when (opc) {
                2 -> { // MOVZ -> MOV alias unless imm16 == 0 && hw != 0
                    if (imm16 != 0 || hw == 0) {
                        val fullVal = imm16.toLong() shl shift
                        Instruction(addr, offset, rawBytes, "mov", "$rdStr, #${hexImmUnsigned(fullVal)}")
                    } else {
                        Instruction(addr, offset, rawBytes, "movz", "$rdStr, #0x0$lslPart")
                    }
                }
                0 -> { // MOVN -> MOV alias when not (imm16 == 0 && hw != 0) and not (!is64 && imm16 == 0xFFFF && hw == 0)
                    val isAlias = !(imm16 == 0 && hw != 0) && !(!is64 && imm16 == 0xFFFF && hw == 0)
                    if (isAlias) {
                        val fullVal = (imm16.toLong() shl shift).inv()
                        val display = if (is64) hexImm(fullVal) else hexImm(fullVal.toInt().toLong())
                        Instruction(addr, offset, rawBytes, "mov", "$rdStr, #$display")
                    } else {
                        Instruction(addr, offset, rawBytes, "movn", "$rdStr, #0x${imm16.toString(16)}$lslPart")
                    }
                }
                3 -> Instruction(addr, offset, rawBytes, "movk", "$rdStr, #0x${imm16.toString(16)}$lslPart")
                else -> Instruction(addr, offset, rawBytes, "movz", "$rdStr, #0x${imm16.toString(16)}$lslPart")
            }
        }

        // Bitfield: SBFM / BFM / UBFM (bits 28..23 = 100110) with complete ARMv8-A aliases & legality checks
        if (((insn ushr 23) and 0x3F) == 0b100110) {
            val is64 = (insn ushr 31) != 0
            val opc = (insn ushr 29) and 3
            val n = (insn ushr 22) and 1
            val immr = (insn ushr 16) and 0x3F
            val imms = (insn ushr 10) and 0x3F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            val width = if (is64) 64 else 32
            if (opc != 3 && n == (if (is64) 1 else 0) && immr < width && imms < width) {
                adrpPages.remove(rd)
                val rdS = regSized(is64, rd)
                val rnS = regSized(is64, rn)

                if (opc == 0) { // SBFM
                    if (imms == width - 1) return Instruction(addr, offset, rawBytes, "asr", "$rdS, $rnS, #$immr")
                    if (immr == 0 && imms == 7) return Instruction(addr, offset, rawBytes, "sxtb", "$rdS, ${reg32(rn)}")
                    if (immr == 0 && imms == 15) return Instruction(addr, offset, rawBytes, "sxth", "$rdS, ${reg32(rn)}")
                    if (is64 && immr == 0 && imms == 31) return Instruction(addr, offset, rawBytes, "sxtw", "$rdS, ${reg32(rn)}")
                    if (imms < immr) return Instruction(addr, offset, rawBytes, "sbfiz", "$rdS, $rnS, #${width - immr}, #${imms + 1}")
                    return Instruction(addr, offset, rawBytes, "sbfx", "$rdS, $rnS, #$immr, #${imms - immr + 1}")
                } else if (opc == 2) { // UBFM
                    if (imms == width - 1) return Instruction(addr, offset, rawBytes, "lsr", "$rdS, $rnS, #$immr")
                    if (imms + 1 == immr) return Instruction(addr, offset, rawBytes, "lsl", "$rdS, $rnS, #${width - immr}")
                    if (immr == 0 && imms == 7) return Instruction(addr, offset, rawBytes, "uxtb", "${reg32(rd)}, ${reg32(rn)}")
                    if (immr == 0 && imms == 15) return Instruction(addr, offset, rawBytes, "uxth", "${reg32(rd)}, ${reg32(rn)}")
                    if (imms < immr) return Instruction(addr, offset, rawBytes, "ubfiz", "$rdS, $rnS, #${width - immr}, #${imms + 1}")
                    return Instruction(addr, offset, rawBytes, "ubfx", "$rdS, $rnS, #$immr, #${imms - immr + 1}")
                } else { // BFM (opc == 1)
                    if (imms < immr) {
                        val lsb = (width - immr) and (width - 1)
                        val w = imms + 1
                        if (rn == 31) return Instruction(addr, offset, rawBytes, "bfc", "$rdS, #$lsb, #$w")
                        return Instruction(addr, offset, rawBytes, "bfi", "$rdS, $rnS, #$lsb, #$w")
                    }
                    return Instruction(addr, offset, rawBytes, "bfxil", "$rdS, $rnS, #$immr, #${imms - immr + 1}")
                }
            }
        }

        // EXTR / ROR (bits 28..23 = 100111)
        if (((insn ushr 23) and 0x3F) == 0b100111) {
            val is64 = (insn ushr 31) != 0
            val op21 = (insn ushr 29) and 3
            val n = (insn ushr 22) and 1
            val o0 = (insn ushr 21) and 1
            val rm = (insn ushr 16) and 0x1F
            val imms = (insn ushr 10) and 0x3F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            val width = if (is64) 64 else 32
            if (op21 == 0 && o0 == 0 && n == (if (is64) 1 else 0) && imms < width) {
                adrpPages.remove(rd)
                return if (rn == rm) {
                    Instruction(addr, offset, rawBytes, "ror", "${regSized(is64, rd)}, ${regSized(is64, rn)}, #$imms")
                } else {
                    Instruction(addr, offset, rawBytes, "extr", "${regSized(is64, rd)}, ${regSized(is64, rn)}, ${regSized(is64, rm)}, #$imms")
                }
            }
        }

        // ARMv8.1 LSE Compare-and-Swap: CAS / CASP & Load/Store Exclusive & LDAR/STLR (bits 29..24 = 001000)
        if (((insn ushr 24) and 0x3F) == 0b001000) {
            val size = (insn ushr 30) and 3
            val o2 = (insn ushr 23) and 1
            val lBit = (insn ushr 22) and 1
            val o1 = (insn ushr 21) and 1
            val rs = (insn ushr 16) and 0x1F
            val o0 = (insn ushr 15) and 1
            val rt2 = (insn ushr 10) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rt = insn and 0x1F
            val base = "[${reg64(rn, true)}]"

            // CAS (o2=1, o1=1, rt2=31)
            if (o2 == 1 && o1 == 1 && rt2 == 31) {
                val is64 = size == 3
                val acqRel = (if (lBit == 1) "a" else "") + (if (o0 == 1) "l" else "")
                val szSuf = when (size) { 0 -> "b"; 1 -> "h"; else -> "" }
                adrpPages.remove(rs)
                return Instruction(addr, offset, rawBytes, "cas$acqRel$szSuf", "${regSized(is64, rs)}, ${regSized(is64, rt)}, $base")
            }
            // CASP (bit31=0, o2=0, o1=1, rt2=31)
            if ((insn ushr 31) == 0 && o2 == 0 && o1 == 1 && rt2 == 31) {
                val is64 = size == 1
                val acqRel = (if (lBit == 1) "a" else "") + (if (o0 == 1) "l" else "")
                adrpPages.remove(rs)
                return Instruction(
                    addr, offset, rawBytes, "casp$acqRel",
                    "${regSized(is64, rs)}, ${regSized(is64, (rs + 1) and 31)}, ${regSized(is64, rt)}, ${regSized(is64, (rt + 1) and 31)}, $base"
                )
            }

            val isLoad = lBit != 0
            val is64 = size == 3
            val szSuf = when (size) { 0 -> "b"; 1 -> "h"; else -> "" }
            val mnem = when {
                o2 == 1 && o1 == 0 -> (if (isLoad) (if (o0 == 1) "ldar" else "ldlar") else (if (o0 == 1) "stlr" else "stllr")) + szSuf
                o2 == 0 && o1 == 0 -> (if (isLoad) (if (o0 == 1) "ldaxr" else "ldxr") else (if (o0 == 1) "stlxr" else "stxr")) + szSuf
                else -> if (isLoad) (if (o0 == 1) "ldaxp" else "ldxp") else (if (o0 == 1) "stlxp" else "stxp")
            }
            val ops = when {
                o1 == 1 && isLoad -> "${regSized(is64, rt)}, ${regSized(is64, rt2)}, $base"
                o1 == 1 && !isLoad -> "${reg32(rs)}, ${regSized(is64, rt)}, ${regSized(is64, rt2)}, $base"
                !isLoad && o2 == 0 -> "${reg32(rs)}, ${regSized(is64, rt)}, $base"
                else -> "${regSized(is64, rt)}, $base"
            }
            if (isLoad) adrpPages.remove(rt)
            return Instruction(addr, offset, rawBytes, mnem, ops)
        }

        // ARMv8.1 LSE Atomic Memory Operations (LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP/LDAPR)
        if ((insn and 0x3F200C00) == 0x38200000) {
            val size = (insn ushr 30) and 3
            val is64 = size == 3
            val szSuf = when (size) { 0 -> "b"; 1 -> "h"; else -> "" }
            val aBit = (insn ushr 23) and 1
            val rBit = (insn ushr 22) and 1
            val rs = (insn ushr 16) and 0x1F
            val o3 = (insn ushr 15) and 1
            val opc = (insn ushr 12) and 7
            val rn = (insn ushr 5) and 0x1F
            val rt = insn and 0x1F
            val base = "[${reg64(rn, true)}]"
            val acqRel = (if (aBit == 1) "a" else "") + (if (rBit == 1) "l" else "")

            if (o3 == 1 && opc == 4 && aBit == 1 && rBit == 0 && rs == 31) {
                adrpPages.remove(rt)
                return Instruction(addr, offset, rawBytes, "ldapr$szSuf", "${regSized(is64, rt)}, $base")
            }
            if (o3 == 1 && opc == 0) {
                adrpPages.remove(rt)
                return Instruction(addr, offset, rawBytes, "swp$acqRel$szSuf", "${regSized(is64, rs)}, ${regSized(is64, rt)}, $base")
            }
            if (o3 == 0) {
                val baseOp = when (opc) {
                    0 -> "add"
                    1 -> "clr"
                    2 -> "eor"
                    3 -> "set"
                    4 -> "smax"
                    5 -> "smin"
                    6 -> "umax"
                    else -> "umin"
                }
                if (rt == 31 && aBit == 0) {
                    val stRel = if (rBit == 1) "l" else ""
                    return Instruction(addr, offset, rawBytes, "st$baseOp$stRel$szSuf", "${regSized(is64, rs)}, $base")
                }
                adrpPages.remove(rt)
                return Instruction(addr, offset, rawBytes, "ld$baseOp$acqRel$szSuf", "${regSized(is64, rs)}, ${regSized(is64, rt)}, $base")
            }
        }

        // Load/Store Pair (STP / LDP / STNP / LDNP): bits 29..27 = 101 AND bit 25 = 0 (bit 25 = 1 is Logical Shifted Reg ORR/MOV!)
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
            val r1 = if (isSimd) simdReg(opc, rt) else regSized(is64, rt)
            val r2 = if (isSimd) simdReg(opc, rt2) else regSized(is64, rt2)
            val base = reg64(rn, true)
            val mem = when (mode) {
                1 -> "[$base], #${hexImm(byteOff)}"
                3 -> "[$base, #${hexImm(byteOff)}]!"
                else -> if (byteOff == 0L) "[$base]" else "[$base, #${hexImm(byteOff)}]"
            }
            val mnem = if (mode == 0) (if (isLoad) "ldnp" else "stnp") else (if (isLoad) "ldp" else "stp")
            if (isLoad && !isSimd) {
                adrpPages.remove(rt)
                adrpPages.remove(rt2)
            }
            return Instruction(addr, offset, rawBytes, mnem, "$r1, $r2, $mem")
        }

        // LDR (literal) / PRFM (literal): bits 29..24 = 011000 or 011100 (SIMD)
        if (((insn ushr 24) and 0x3B) == 0b011000) {
            val opc = (insn ushr 30) and 3
            val isSimd = ((insn ushr 26) and 1) != 0
            val imm19 = signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2
            val rt = insn and 0x1F
            val target = addr + imm19
            if (!isSimd && opc == 3) {
                return Instruction(addr, offset, rawBytes, "prfm", "${formatPrfOp(rt)}, 0x${target.toString(16)}", targetAddr = target)
            }
            val reg = if (isSimd) simdReg(opc, rt) else regSized(opc == 1 || opc == 2, rt)
            val strHit = stringsByAddr[target]
            if (!isSimd) adrpPages.remove(rt)
            return Instruction(
                addr = addr,
                offset = offset,
                bytes = rawBytes,
                mnemonic = if (!isSimd && opc == 2) "ldrsw" else "ldr",
                operands = "$reg, 0x${target.toString(16)}",
                targetAddr = target,
                autoComment = if (strHit != null) "\"${strHit.value.take(56)}\"" else ""
            )
        }

        // LDR / STR / PRFM (unsigned immediate, GP + SIMD)
        if (((insn ushr 24) and 0x3B) == 0x39) {
            val size = (insn ushr 30) and 3
            val isSimd = ((insn ushr 26) and 1) != 0
            val opc = (insn ushr 22) and 3
            val imm12 = ((insn ushr 10) and 0xFFF).toLong()
            val rn = (insn ushr 5) and 0x1F
            val rt = insn and 0x1F

            if (!isSimd && size == 3 && opc == 2) {
                val byteOff = imm12 shl 3
                val base = reg64(rn, true)
                val mem = if (byteOff == 0L) "[$base]" else "[$base, #${hexImm(byteOff)}]"
                return Instruction(addr, offset, rawBytes, "prfm", "${formatPrfOp(rt)}, $mem")
            }

            val scale = if (isSimd && size == 0 && (opc and 2) != 0) 4 else size
            val byteOff = imm12 shl scale
            val isLoad = (opc and 1) != 0 || (!isSimd && opc >= 2)
            val mnem = if (isSimd) {
                if ((opc and 1) != 0) "ldr" else "str"
            } else {
                when (size) {
                    0 -> if (isLoad) (if (opc == 1) "ldrb" else "ldrsb") else "strb"
                    1 -> if (isLoad) (if (opc == 1) "ldrh" else "ldrsh") else "strh"
                    2 -> if (opc == 2) "ldrsw" else if (isLoad) "ldr" else "str"
                    else -> if (isLoad) "ldr" else "str"
                }
            }
            val reg = if (isSimd) {
                val fSize = if (size == 0 && (opc and 2) != 0) 4 else size
                simdScalarReg(fSize, rt)
            } else {
                val is64 = size == 3 || (size <= 2 && opc == 2)
                regSized(is64, rt)
            }
            val base = reg64(rn, true)
            val mem = if (byteOff == 0L) "[$base]" else "[$base, #${hexImm(byteOff)}]"

            var resolvedTarget: Long? = null
            var comment = ""
            if (isLoad && !isSimd) {
                val page = adrpPages[rn]
                if (page != null) {
                    val full = page + byteOff
                    resolvedTarget = full
                    val strHit = stringsByAddr[full]
                    comment = if (strHit != null) {
                        "\"${strHit.value.take(56)}\""
                    } else {
                        "[off_${full.toString(16).uppercase()}]"
                    }
                }
                adrpPages.remove(rt)
            }
            return Instruction(addr, offset, rawBytes, mnem, "$reg, $mem", targetAddr = resolvedTarget, autoComment = comment)
        }

        // LDR / STR / PRFM (register offset / pre-post / unscaled, GP + SIMD)
        if (((insn ushr 24) and 0x3B) == 0x38) {
            val size = (insn ushr 30) and 3
            val isSimd = ((insn ushr 26) and 1) != 0
            val opc = (insn ushr 22) and 3
            val isLoad = (opc and 1) != 0 || (!isSimd && opc >= 2)
            val rn = (insn ushr 5) and 0x1F
            val rt = insn and 0x1F
            val base = reg64(rn, true)
            val bit21 = (insn ushr 21) and 1
            val mode = (insn ushr 10) and 3
            val imm9 = signExtend((u ushr 12) and 0x1FFL, 9)

            if (!isSimd && size == 3 && opc == 2) {
                val mem = if (bit21 == 1 && mode == 2) {
                    val rm = (insn ushr 16) and 0x1F
                    "[$base, ${reg64(rm)}]"
                } else {
                    if (imm9 == 0L) "[$base]" else "[$base, #${hexImm(imm9)}]"
                }
                return Instruction(addr, offset, rawBytes, if (bit21 == 0 && mode == 0) "prfum" else "prfm", "${formatPrfOp(rt)}, $mem")
            }

            val scale = if (isSimd && size == 0 && (opc and 2) != 0) 4 else size
            val reg = if (isSimd) {
                simdScalarReg(scale, rt)
            } else {
                regSized(size == 3 || (size <= 2 && opc == 2), rt)
            }
            val prefix = if (isSimd) {
                if ((opc and 1) != 0) "ldr" else "str"
            } else {
                when (size) {
                    0 -> if (isLoad) (if (opc == 1) "ldrb" else "ldrsb") else "strb"
                    1 -> if (isLoad) (if (opc == 1) "ldrh" else "ldrsh") else "strh"
                    2 -> if (opc == 2) "ldrsw" else if (isLoad) "ldr" else "str"
                    else -> if (isLoad) "ldr" else "str"
                }
            }
            val mem = when {
                bit21 == 1 && mode == 2 -> {
                    val rm = (insn ushr 16) and 0x1F
                    val opt = (insn ushr 13) and 7
                    val sBit = (insn ushr 12) and 1
                    val idxReg = if ((opt and 1) != 0) reg64(rm) else reg32(rm)
                    val extSuffix = when (opt) {
                        2 -> if (sBit != 0 && scale > 0) ", uxtw #$scale" else ", uxtw"
                        3 -> if (sBit != 0 && scale > 0) ", lsl #$scale" else ""
                        6 -> if (sBit != 0 && scale > 0) ", sxtw #$scale" else ", sxtw"
                        7 -> if (sBit != 0 && scale > 0) ", sxtx #$scale" else ", sxtx"
                        else -> ""
                    }
                    "[$base, $idxReg$extSuffix]"
                }
                mode == 1 -> "[$base], #${hexImm(imm9)}"
                mode == 3 -> "[$base, #${hexImm(imm9)}]!"
                else -> if (imm9 == 0L) "[$base]" else "[$base, #${hexImm(imm9)}]"
            }
            val mnem = if (bit21 == 0 && mode == 0) {
                if (isSimd) {
                    if (isLoad) "ldur" else "stur"
                } else {
                    when (size) {
                        0 -> if (isLoad) (if (opc == 1) "ldurb" else "ldursb") else "sturb"
                        1 -> if (isLoad) (if (opc == 1) "ldurh" else "ldursh") else "sturh"
                        2 -> if (opc == 2) "ldursw" else if (isLoad) "ldur" else "stur"
                        else -> if (isLoad) "ldur" else "stur"
                    }
                }
            } else prefix
            if (isLoad && !isSimd) adrpPages.remove(rt)
            return Instruction(addr, offset, rawBytes, mnem, "$reg, $mem")
        }

        // ADD / ADDS / SUB / SUBS (shifted OR extended register: bits 28..24 = 01011)
        if (((insn ushr 24) and 0x1F) == 0b01011) {
            val is64 = (insn ushr 31) != 0
            val isSub = ((insn ushr 30) and 1) != 0
            val setFlags = ((insn ushr 29) and 1) != 0
            val isExt = ((insn ushr 21) and 1) != 0
            val rm = (insn ushr 16) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpPages.remove(rd)

            val rhs = if (isExt) {
                val opt = (insn ushr 13) and 7
                val imm3 = (insn ushr 10) and 7
                val extReg = if (opt == 3 || opt == 7) reg64(rm) else reg32(rm)
                val sh = if (imm3 > 0) " #$imm3" else ""
                "$extReg, ${EXTEND_NAMES[opt]}$sh"
            } else {
                val shiftType = (insn ushr 22) and 3
                val imm6 = (insn ushr 10) and 0x3F
                if (imm6 > 0) "${regSized(is64, rm)}, ${SHIFT_NAMES[shiftType]} #$imm6" else regSized(is64, rm)
            }

            if (setFlags && rd == 31) {
                val mnem = if (isSub) "cmp" else "cmn"
                return Instruction(addr, offset, rawBytes, mnem, "${regSized(is64, rn, isExt)}, $rhs")
            }
            if (isSub && !isExt && rn == 31) {
                val mnem = if (setFlags) "negs" else "neg"
                return Instruction(addr, offset, rawBytes, mnem, "${regSized(is64, rd)}, $rhs")
            }
            val mnem = when {
                isSub && setFlags -> "subs"
                isSub -> "sub"
                setFlags -> "adds"
                else -> "add"
            }
            return Instruction(addr, offset, rawBytes, mnem, "${regSized(is64, rd, isExt && !setFlags)}, ${regSized(is64, rn, isExt)}, $rhs")
        }

        // Add/Subtract with Carry: ADC / ADCS / SBC / SBCS (bits 28..21 = 11010000, bits 15..10 = 000000)
        if (((insn ushr 21) and 0xFF) == 0b11010000 && ((insn ushr 10) and 0x3F) == 0) {
            val is64 = (insn ushr 31) != 0
            val isSub = ((insn ushr 30) and 1) != 0
            val setFlags = ((insn ushr 29) and 1) != 0
            val rm = (insn ushr 16) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpPages.remove(rd)
            if (isSub && rn == 31) {
                return Instruction(addr, offset, rawBytes, if (setFlags) "ngcs" else "ngc", "${regSized(is64, rd)}, ${regSized(is64, rm)}")
            }
            val mnem = when {
                isSub && setFlags -> "sbcs"
                isSub -> "sbc"
                setFlags -> "adcs"
                else -> "adc"
            }
            return Instruction(addr, offset, rawBytes, mnem, "${regSized(is64, rd)}, ${regSized(is64, rn)}, ${regSized(is64, rm)}")
        }

        // Logical shifted register (AND, ORR/MOV, EOR, ANDS/TST)
        if (((insn ushr 24) and 0x1F) == 0b01010) {
            val is64 = (insn ushr 31) != 0
            val opc = (insn ushr 29) and 3
            val shiftType = (insn ushr 22) and 3
            val n = (insn ushr 21) and 1
            val rm = (insn ushr 16) and 0x1F
            val imm6 = (insn ushr 10) and 0x3F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpPages.remove(rd)
            val rmStr = if (imm6 > 0) "${regSized(is64, rm)}, ${SHIFT_NAMES[shiftType]} #$imm6" else regSized(is64, rm)
            if (opc == 1 && n == 0 && rn == 31 && imm6 == 0) {
                return Instruction(addr, offset, rawBytes, "mov", "${regSized(is64, rd)}, ${regSized(is64, rm)}")
            }
            if (opc == 1 && n == 1 && rn == 31) {
                return Instruction(addr, offset, rawBytes, "mvn", "${regSized(is64, rd)}, $rmStr")
            }
            if (opc == 3 && n == 0 && rd == 31) {
                return Instruction(addr, offset, rawBytes, "tst", "${regSized(is64, rn)}, $rmStr")
            }
            val mnem = when (opc) {
                0 -> if (n == 1) "bic" else "and"
                1 -> if (n == 1) "orn" else "orr"
                2 -> if (n == 1) "eon" else "eor"
                else -> if (n == 1) "bics" else "ands"
            }
            return Instruction(addr, offset, rawBytes, mnem, "${regSized(is64, rd)}, ${regSized(is64, rn)}, $rmStr")
        }

        // Conditional select: CSEL / CSINC / CSINV / CSNEG (bits 28..21 = 11010100)
        if (((insn ushr 21) and 0xFF) == 0b11010100 && ((insn ushr 11) and 1) == 0) {
            val is64 = (insn ushr 31) != 0
            val op = (insn ushr 30) and 1
            val o2 = (insn ushr 10) and 1
            val rm = (insn ushr 16) and 0x1F
            val cond = (insn ushr 12) and 0xF
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpPages.remove(rd)
            val rdS = regSized(is64, rd)
            val rnS = regSized(is64, rn)
            val rmS = regSized(is64, rm)
            if (op == 0 && o2 == 1 && rn == 31 && rm == 31) {
                return Instruction(addr, offset, rawBytes, "cset", "$rdS, ${COND_NAMES[cond xor 1]}")
            }
            if (op == 1 && o2 == 0 && rn == 31 && rm == 31) {
                return Instruction(addr, offset, rawBytes, "csetm", "$rdS, ${COND_NAMES[cond xor 1]}")
            }
            if (rn == rm && rn != 31 && (cond and 0xE) != 0xE) {
                val alias = when {
                    op == 0 && o2 == 1 -> "cinc"
                    op == 1 && o2 == 0 -> "cinv"
                    op == 1 && o2 == 1 -> "cneg"
                    else -> null
                }
                if (alias != null) {
                    return Instruction(addr, offset, rawBytes, alias, "$rdS, $rnS, ${COND_NAMES[cond xor 1]}")
                }
            }
            val mnem = when {
                op == 0 && o2 == 0 -> "csel"
                op == 0 && o2 == 1 -> "csinc"
                op == 1 && o2 == 0 -> "csinv"
                else -> "csneg"
            }
            return Instruction(addr, offset, rawBytes, mnem, "$rdS, $rnS, $rmS, ${COND_NAMES[cond]}")
        }

        // Conditional compare: CCMP / CCMN (bits 28..21 = 11010010)
        if (((insn ushr 21) and 0xFF) == 0b11010010 && ((insn ushr 10) and 1) == 0) {
            val is64 = (insn ushr 31) != 0
            val isCcmp = ((insn ushr 30) and 1) != 0
            val isImm = ((insn ushr 11) and 1) != 0
            val rmOrImm = (insn ushr 16) and 0x1F
            val cond = (insn ushr 12) and 0xF
            val rn = (insn ushr 5) and 0x1F
            val nzcv = insn and 0xF
            val rhs = if (isImm) "#0x${rmOrImm.toString(16)}" else regSized(is64, rmOrImm)
            return Instruction(addr, offset, rawBytes, if (isCcmp) "ccmp" else "ccmn", "${regSized(is64, rn)}, $rhs, #0x${nzcv.toString(16)}, ${COND_NAMES[cond]}")
        }

        // Data-processing 3-source: MADD/MUL, MSUB/MNEG, SMADDL/SMULL, UMADDL/UMULL
        if (((insn ushr 24) and 0x1F) == 0b11011) {
            val is64 = (insn ushr 31) != 0
            val op31 = (insn ushr 21) and 7
            val o0 = (insn ushr 15) and 1
            val rm = (insn ushr 16) and 0x1F
            val ra = (insn ushr 10) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpPages.remove(rd)
            return when (op31) {
                0 -> {
                    val rD = regSized(is64, rd); val rN = regSized(is64, rn); val rM = regSized(is64, rm); val rA = regSized(is64, ra)
                    if (ra == 31) Instruction(addr, offset, rawBytes, if (o0 == 0) "mul" else "mneg", "$rD, $rN, $rM")
                    else Instruction(addr, offset, rawBytes, if (o0 == 0) "madd" else "msub", "$rD, $rN, $rM, $rA")
                }
                1 -> {
                    if (ra == 31) Instruction(addr, offset, rawBytes, if (o0 == 0) "smull" else "smnegl", "${reg64(rd)}, ${reg32(rn)}, ${reg32(rm)}")
                    else Instruction(addr, offset, rawBytes, if (o0 == 0) "smaddl" else "smsubl", "${reg64(rd)}, ${reg32(rn)}, ${reg32(rm)}, ${reg64(ra)}")
                }
                2 -> Instruction(addr, offset, rawBytes, "smulh", "${reg64(rd)}, ${reg64(rn)}, ${reg64(rm)}")
                5 -> {
                    if (ra == 31) Instruction(addr, offset, rawBytes, if (o0 == 0) "umull" else "umnegl", "${reg64(rd)}, ${reg32(rn)}, ${reg32(rm)}")
                    else Instruction(addr, offset, rawBytes, if (o0 == 0) "umaddl" else "umsubl", "${reg64(rd)}, ${reg32(rn)}, ${reg32(rm)}, ${reg64(ra)}")
                }
                6 -> Instruction(addr, offset, rawBytes, "umulh", "${reg64(rd)}, ${reg64(rn)}, ${reg64(rm)}")
                else -> Instruction(addr, offset, rawBytes, "dcd", "0x${u.toString(16).padStart(8, '0')}")
            }
        }

        // Data-processing 1-source: RBIT, REV16, REV32, REV, CLZ, CLS, PAC/AUT/XPAC (bits 30..21 = 1011010110)
        if (((insn ushr 21) and 0x3FF) == 0b1011010110) {
            val is64 = (insn ushr 31) != 0
            val opcode2 = (insn ushr 16) and 0x1F
            val opcode = (insn ushr 10) and 0x3F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpPages.remove(rd)
            if (opcode2 == 0) {
                val mnem = when (opcode) {
                    0 -> "rbit"
                    1 -> "rev16"
                    2 -> if (is64) "rev32" else "rev"
                    3 -> "rev"
                    4 -> "clz"
                    5 -> "cls"
                    else -> null
                }
                if (mnem != null) {
                    return Instruction(addr, offset, rawBytes, mnem, "${regSized(is64, rd)}, ${regSized(is64, rn)}")
                }
            } else if (opcode2 == 1 && is64) {
                val pacMnem = when (opcode) {
                    0 -> "pacia"
                    1 -> "pacib"
                    2 -> "pacda"
                    3 -> "pacdb"
                    4 -> "autia"
                    5 -> "autib"
                    6 -> "autda"
                    7 -> "autdb"
                    8 -> if (rn == 31) "paciza" else null
                    9 -> if (rn == 31) "pacizb" else null
                    10 -> if (rn == 31) "pacdza" else null
                    11 -> if (rn == 31) "pacdzb" else null
                    12 -> if (rn == 31) "autiza" else null
                    13 -> if (rn == 31) "autizb" else null
                    14 -> if (rn == 31) "autdza" else null
                    15 -> if (rn == 31) "autdzb" else null
                    16 -> if (rn == 31) "xpaci" else null
                    17 -> if (rn == 31) "xpacd" else null
                    else -> null
                }
                if (pacMnem != null) {
                    val ops = if (opcode >= 8) reg64(rd) else "${reg64(rd)}, ${reg64(rn, true)}"
                    return Instruction(addr, offset, rawBytes, pacMnem, ops)
                }
            }
        }

        // Data-processing 2-source (UDIV, SDIV, LSLV, LSRV, ASRV, RORV, CRC32)
        if (((insn ushr 21) and 0x3FF) == 0b0011010110) {
            val is64 = (insn ushr 31) != 0
            val opcode = (insn ushr 10) and 0x3F
            val rm = (insn ushr 16) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            adrpPages.remove(rd)
            val mnem = when (opcode) {
                2 -> "udiv"
                3 -> "sdiv"
                8 -> "lsl"
                9 -> "lsr"
                10 -> "asr"
                11 -> "ror"
                16 -> "crc32b"
                17 -> "crc32h"
                18 -> "crc32w"
                19 -> "crc32x"
                20 -> "crc32cb"
                21 -> "crc32ch"
                22 -> "crc32cw"
                23 -> "crc32cx"
                else -> null
            }
            if (mnem != null) {
                val ops = if (opcode in 16..23) {
                    val rmStr = if (opcode == 19 || opcode == 23) reg64(rm) else reg32(rm)
                    "${reg32(rd)}, ${reg32(rn)}, $rmStr"
                } else {
                    "${regSized(is64, rd)}, ${regSized(is64, rn)}, ${regSized(is64, rm)}"
                }
                return Instruction(addr, offset, rawBytes, mnem, ops)
            }
        }

        // 3-Source Scalar Floating-Point: FMADD / FMSUB / FNMADD / FNMSUB
        if ((insn and 0xFF200000.toInt()) == 0x1F000000) {
            val ftype = (insn ushr 22) and 3
            val fpPrefix = fpRegPrefix(ftype)
            val o1 = (insn ushr 21) and 1
            val o0 = (insn ushr 15) and 1
            val rm = (insn ushr 16) and 0x1F
            val ra = (insn ushr 10) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            val mnem = when ((o1 shl 1) or o0) {
                0 -> "fmadd"
                1 -> "fmsub"
                2 -> "fnmadd"
                else -> "fnmsub"
            }
            return Instruction(addr, offset, rawBytes, mnem, "$fpPrefix$rd, $fpPrefix$rn, $fpPrefix$rm, $fpPrefix$ra")
        }

        // Scalar Floating-Point data processing (bits 28..24 = 11110, bit 21 = 1)
        if (((insn ushr 24) and 0x1F) == 0b11110 && ((insn ushr 21) and 1) == 1) {
            val ftype = (insn ushr 22) and 3
            val fpPrefix = fpRegPrefix(ftype)
            val rm = (insn ushr 16) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            val low12 = (insn ushr 10) and 0x3F

            // FCSEL (bits 11..10 = 11)
            if ((insn and 0x00000C00) == 0x00000C00) {
                val cond = (insn ushr 12) and 0xF
                return Instruction(addr, offset, rawBytes, "fcsel", "$fpPrefix$rd, $fpPrefix$rn, $fpPrefix$rm, ${COND_NAMES[cond]}")
            }
            // FCCMP / FCCMPE (bits 11..10 = 01)
            if ((insn and 0x00000C00) == 0x00000400) {
                val cond = (insn ushr 12) and 0xF
                val isE = ((insn ushr 4) and 1) != 0
                val nzcv = insn and 0xF
                return Instruction(addr, offset, rawBytes, if (isE) "fccmpe" else "fccmp", "$fpPrefix$rn, $fpPrefix$rm, #0x${nzcv.toString(16)}, ${COND_NAMES[cond]}")
            }
            // FMOV (immediate): bits 12..5 = 10000000
            if ((insn and 0x00001FE0) == 0x00001000) {
                val imm8 = (insn ushr 13) and 0xFF
                return Instruction(addr, offset, rawBytes, "fmov", "$fpPrefix$rd, ${decodeFpImm8(imm8)}")
            }
            // 2-source FP: FMUL, FDIV, FADD, FSUB, FMAX, FMIN, FMAXNM, FMINNM, FNMUL
            if ((low12 and 3) == 2) {
                val op = (low12 ushr 2) and 0xF
                val mnem = when (op) {
                    0 -> "fmul"
                    1 -> "fdiv"
                    2 -> "fadd"
                    3 -> "fsub"
                    4 -> "fmax"
                    5 -> "fmin"
                    6 -> "fmaxnm"
                    7 -> "fminnm"
                    8 -> "fnmul"
                    else -> null
                }
                if (mnem != null) {
                    return Instruction(addr, offset, rawBytes, mnem, "$fpPrefix$rd, $fpPrefix$rn, $fpPrefix$rm")
                }
            }
            // FCMP / FCMPE
            if ((insn and 0x0000FC07) == 0x00002000) {
                val isZero = ((insn ushr 3) and 1) != 0
                val isE = ((insn ushr 4) and 1) != 0
                val rhs = if (isZero) "#0.0" else "$fpPrefix$rm"
                return Instruction(addr, offset, rawBytes, if (isE) "fcmpe" else "fcmp", "$fpPrefix$rn, $rhs")
            }
            // 1-source FP: FMOV, FABS, FNEG, FSQRT, FCVT, FRINT*
            if ((insn and 0x001F7C00) == 0x00004000) {
                val op = (insn ushr 15) and 0x3F
                val mnem = when (op) {
                    0 -> "fmov"
                    1 -> "fabs"
                    2 -> "fneg"
                    3 -> "fsqrt"
                    4, 5, 7 -> "fcvt"
                    8 -> "frintn"
                    9 -> "frintp"
                    10 -> "frintm"
                    11 -> "frintz"
                    12 -> "frinta"
                    14 -> "frintx"
                    15 -> "frinti"
                    else -> null
                }
                if (mnem != null) {
                    val dst = when (op) {
                        4 -> "s$rd"
                        5 -> "d$rd"
                        7 -> "h$rd"
                        else -> "$fpPrefix$rd"
                    }
                    return Instruction(addr, offset, rawBytes, mnem, "$dst, $fpPrefix$rn")
                }
            }
            // Conversion between GP and FP (SCVTF, UCVTF, FCVTZS, FCVTZU, FMOV)
            if ((insn and 0x0000FC00) == 0) {
                val sf = (insn ushr 31) != 0
                val opcode = (insn ushr 16) and 7
                val rmode = (insn ushr 19) and 3
                val gpRd = regSized(sf, rd)
                val gpRn = regSized(sf, rn)
                return when {
                    rmode == 0 && opcode == 2 -> Instruction(addr, offset, rawBytes, "scvtf", "$fpPrefix$rd, $gpRn")
                    rmode == 0 && opcode == 3 -> Instruction(addr, offset, rawBytes, "ucvtf", "$fpPrefix$rd, $gpRn")
                    rmode == 3 && opcode == 0 -> {
                        adrpPages.remove(rd)
                        Instruction(addr, offset, rawBytes, "fcvtzs", "$gpRd, $fpPrefix$rn")
                    }
                    rmode == 3 && opcode == 1 -> {
                        adrpPages.remove(rd)
                        Instruction(addr, offset, rawBytes, "fcvtzu", "$gpRd, $fpPrefix$rn")
                    }
                    rmode == 0 && opcode == 6 -> {
                        adrpPages.remove(rd)
                        Instruction(addr, offset, rawBytes, "fmov", "$gpRd, $fpPrefix$rn")
                    }
                    rmode == 0 && opcode == 7 -> Instruction(addr, offset, rawBytes, "fmov", "$fpPrefix$rd, $gpRn")
                    else -> Instruction(addr, offset, rawBytes, "fcvt", "$fpPrefix$rd, $fpPrefix$rn")
                }
            }
        }

        // ARMv8 Cryptography Extensions (AES, SHA-1, SHA-256, PMULL) — MUST run before generic NEON to avoid AESD/CNT collision
        decodeArmv8Crypto(insn, addr, offset, rawBytes)?.let { return it }

        // NEON SIMD: Load/Store Multiple Structures (LD1..LD4 / ST1..ST4)
        decodeNeonLoadStore(insn, addr, offset, rawBytes)?.let { return it }

        // NEON SIMD: Modified immediate (MOVI / MVNI / ORR / BIC / FMOV vector)
        if ((insn and 0x9FF80C00.toInt()) == 0x0F000400) {
            val isQ = ((insn ushr 30) and 1) != 0
            val op = (insn ushr 29) and 1
            val cmode = (insn ushr 12) and 0xF
            val imm8 = (((insn ushr 16) and 7) shl 5) or ((insn ushr 5) and 0x1F)
            val rd = insn and 0x1F
            val arr = when {
                cmode == 0xE && op == 1 -> if (isQ) "2d" else "d"
                cmode == 0xE && op == 0 -> if (isQ) "16b" else "8b"
                cmode == 0xF -> if (op == 1) "2d" else (if (isQ) "4s" else "2s")
                (cmode and 0x8) == 0 -> if (isQ) "4s" else "2s"
                (cmode and 0xC) == 0x8 -> if (isQ) "8h" else "4h"
                else -> if (isQ) "4s" else "2s"
            }
            val mnem = when {
                cmode == 0xF -> "fmov"
                op == 1 && cmode == 0xE -> "movi"
                op == 0 && (cmode == 0x1 || cmode == 0x3 || cmode == 0x5 || cmode == 0x7 || cmode == 0x9 || cmode == 0xB) -> "orr"
                op == 1 && (cmode == 0x1 || cmode == 0x3 || cmode == 0x5 || cmode == 0x7 || cmode == 0x9 || cmode == 0xB) -> "bic"
                op == 1 -> "mvni"
                else -> "movi"
            }
            val dst = if (arr == "d") "d$rd" else "v$rd.$arr"
            val immStr = if (mnem == "fmov") decodeFpImm8(imm8) else "#0x${imm8.toString(16)}"
            return Instruction(addr, offset, rawBytes, mnem, "$dst, $immStr")
        }

        // NEON SIMD: Copy (DUP, INS, UMOV, SMOV)
        decodeNeonCopy(insn, addr, offset, rawBytes, adrpPages)?.let { return it }

        // NEON SIMD: Three-Same integer & floating-point vector ops
        decodeNeonThreeSame(insn, addr, offset, rawBytes)?.let { return it }

        // NEON SIMD: Shift by immediate (SHL / SSHR / USHR)
        if ((insn and 0x9F800400.toInt()) == 0x0F000400) {
            val isQ = ((insn ushr 30) and 1) != 0
            val uBit = (insn ushr 29) and 1
            val immh = (insn ushr 19) and 0xF
            val immb = (insn ushr 16) and 7
            val opcode = (insn ushr 11) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            if (immh != 0) {
                val (esize, arr) = when {
                    (immh and 8) != 0 -> 64 to "2d"
                    (immh and 4) != 0 -> 32 to (if (isQ) "4s" else "2s")
                    (immh and 2) != 0 -> 16 to (if (isQ) "8h" else "4h")
                    else -> 8 to (if (isQ) "16b" else "8b")
                }
                val immhb = (immh shl 3) or immb
                val mnem = when (opcode) {
                    0 -> if (uBit == 0) "sshr" else "ushr"
                    10 -> if (uBit == 0) "shl" else null
                    else -> null
                }
                if (mnem != null) {
                    val shift = if (mnem == "shl") immhb - esize else (esize * 2) - immhb
                    return Instruction(addr, offset, rawBytes, mnem, "v$rd.$arr, v$rn.$arr, #$shift")
                }
            }
        }

        // NEON SIMD: Two-register misc (MVN/NOT, CNT, ABS, NEG, FABS, FNEG, FSQRT, REV64/32/16, FCVTZS/SCVTF)
        if ((insn and 0x9F3E0C00.toInt()) == 0x0E200800) {
            val isQ = ((insn ushr 30) and 1) != 0
            val uBit = (insn ushr 29) and 1
            val size = (insn ushr 22) and 3
            val opcode = (insn ushr 12) and 0x1F
            val rn = (insn ushr 5) and 0x1F
            val rd = insn and 0x1F
            val arr = neonArr(size, isQ)
            val fpArr = if ((size and 1) == 1) "2d" else (if (isQ) "4s" else "2s")
            val (mnem, useFp) = when {
                uBit == 1 && opcode == 5 && size == 0 -> "mvn" to false
                uBit == 0 && opcode == 5 && size == 0 -> "cnt" to false
                uBit == 0 && opcode == 11 -> "abs" to false
                uBit == 1 && opcode == 11 -> "neg" to false
                uBit == 0 && opcode == 0 -> "rev64" to false
                uBit == 1 && opcode == 0 -> "rev32" to false
                uBit == 0 && opcode == 1 -> "rev16" to false
                uBit == 0 && opcode == 15 && (size and 2) != 0 -> "fabs" to true
                uBit == 1 && opcode == 15 && (size and 2) != 0 -> "fneg" to true
                uBit == 1 && opcode == 31 && (size and 2) != 0 -> "fsqrt" to true
                uBit == 0 && opcode == 27 && (size and 2) != 0 -> "fcvtzs" to true
                uBit == 1 && opcode == 27 && (size and 2) != 0 -> "fcvtzu" to true
                uBit == 0 && opcode == 29 && (size and 2) == 0 -> "scvtf" to true
                uBit == 1 && opcode == 29 && (size and 2) == 0 -> "ucvtf" to true
                else -> null to false
            }
            if (mnem != null) {
                val a = if (useFp) fpArr else arr
                return Instruction(addr, offset, rawBytes, mnem, "v$rd.$a, v$rn.$a")
            }
        }

        return Instruction(
            addr = addr,
            offset = offset,
            bytes = rawBytes,
            mnemonic = "dcd",
            operands = "0x${u.toString(16).padStart(8, '0')}"
        )
    }

    private fun decodeArmv8Crypto(insn: Int, addr: Long, offset: Long, rawBytes: ByteArray): Instruction? {
        val rd = insn and 0x1F
        val rn = (insn ushr 5) and 0x1F
        val rm = (insn ushr 16) and 0x1F
        // Crypto AES (01001110 00101000 0 op 10 Rn Rd)
        if ((insn and 0xFFFF0C00.toInt()) == 0x4E280800) {
            val op = (insn ushr 12) and 0x1F
            val mnem = when (op) {
                0x04 -> "aese"
                0x05 -> "aesd"
                0x06 -> "aesmc"
                0x07 -> "aesimc"
                else -> null
            }
            if (mnem != null) {
                return Instruction(addr, offset, rawBytes, mnem, "v$rd.16b, v$rn.16b", autoComment = "ARMv8 AES")
            }
        }
        // Crypto two-register SHA (01011110 00101000 0 op 10 Rn Rd)
        if ((insn and 0xFFFF0C00.toInt()) == 0x5E280800) {
            val op = (insn ushr 12) and 0x1F
            return when (op) {
                0x00 -> Instruction(addr, offset, rawBytes, "sha1h", "s$rd, s$rn", autoComment = "ARMv8 SHA-1")
                0x01 -> Instruction(addr, offset, rawBytes, "sha1su1", "v$rd.4s, v$rn.4s", autoComment = "ARMv8 SHA-1")
                0x02 -> Instruction(addr, offset, rawBytes, "sha256su0", "v$rd.4s, v$rn.4s", autoComment = "ARMv8 SHA-256")
                else -> null
            }
        }
        // Crypto three-register SHA (01011110 000 Rm 0 op 00 Rn Rd)
        if ((insn and 0xFFE08C00.toInt()) == 0x5E000000) {
            val op = (insn ushr 12) and 7
            return when (op) {
                0 -> Instruction(addr, offset, rawBytes, "sha1c", "q$rd, s$rn, v$rm.4s", autoComment = "ARMv8 SHA-1")
                1 -> Instruction(addr, offset, rawBytes, "sha1p", "q$rd, s$rn, v$rm.4s", autoComment = "ARMv8 SHA-1")
                2 -> Instruction(addr, offset, rawBytes, "sha1m", "q$rd, s$rn, v$rm.4s", autoComment = "ARMv8 SHA-1")
                3 -> Instruction(addr, offset, rawBytes, "sha1su0", "v$rd.4s, v$rn.4s, v$rm.4s", autoComment = "ARMv8 SHA-1")
                4 -> Instruction(addr, offset, rawBytes, "sha256h", "q$rd, q$rn, v$rm.4s", autoComment = "ARMv8 SHA-256")
                5 -> Instruction(addr, offset, rawBytes, "sha256h2", "q$rd, q$rn, v$rm.4s", autoComment = "ARMv8 SHA-256")
                6 -> Instruction(addr, offset, rawBytes, "sha256su1", "v$rd.4s, v$rn.4s, v$rm.4s", autoComment = "ARMv8 SHA-256")
                else -> null
            }
        }
        // Polynomial Multiply Long: PMULL / PMULL2 (0 Q 001110 size 1 Rm 111000 Rn Rd)
        if ((insn and 0xBF20FC00.toInt()) == 0x0E20E000) {
            val isQ = ((insn ushr 30) and 1) != 0
            val size = (insn ushr 22) and 3
            if (size == 0 || size == 3) {
                val mnem = if (isQ) "pmull2" else "pmull"
                val dstArr = if (size == 3) "1q" else "8h"
                val srcArr = if (size == 3) (if (isQ) "2d" else "1d") else (if (isQ) "16b" else "8b")
                return Instruction(addr, offset, rawBytes, mnem, "v$rd.$dstArr, v$rn.$srcArr, v$rm.$srcArr", autoComment = "ARMv8 GHASH/PMULL")
            }
        }
        return null
    }

    private fun decodeNeonLoadStore(insn: Int, addr: Long, offset: Long, rawBytes: ByteArray): Instruction? {
        val noOff = (insn and 0xBFBF0000.toInt()) == 0x0C000000
        val postIdx = (insn and 0xBFA00000.toInt()) == 0x0C800000
        if (!noOff && !postIdx) return null
        val isQ = ((insn ushr 30) and 1) != 0
        val isLoad = ((insn ushr 22) and 1) != 0
        val rm = (insn ushr 16) and 0x1F
        val opcode = (insn ushr 12) and 0xF
        val size = (insn ushr 10) and 3
        val rn = (insn ushr 5) and 0x1F
        val rt = insn and 0x1F
        val (baseMnem, regCount) = when (opcode) {
            0x7 -> (if (isLoad) "ld1" else "st1") to 1
            0xA -> (if (isLoad) "ld1" else "st1") to 2
            0x6 -> (if (isLoad) "ld1" else "st1") to 3
            0x2 -> (if (isLoad) "ld1" else "st1") to 4
            0x8 -> (if (isLoad) "ld2" else "st2") to 2
            0x4 -> (if (isLoad) "ld3" else "st3") to 3
            0x0 -> (if (isLoad) "ld4" else "st4") to 4
            else -> return null
        }
        val arr = neonArr(size, isQ)
        val regList = (0 until regCount).joinToString(", ") { "v${(rt + it) and 31}.$arr" }
        val base = "[${reg64(rn, true)}]"
        val mem = if (postIdx) {
            if (rm == 31) "$base, #0x${(regCount * (if (isQ) 16 else 8)).toString(16)}"
            else "$base, ${reg64(rm)}"
        } else {
            base
        }
        return Instruction(addr, offset, rawBytes, baseMnem, "{$regList}, $mem")
    }

    private fun decodeNeonCopy(
        insn: Int,
        addr: Long,
        offset: Long,
        rawBytes: ByteArray,
        adrpPages: MutableMap<Int, Long>
    ): Instruction? {
        if ((insn and 0x9FE08400.toInt()) != 0x0E000400) return null
        val isQ = ((insn ushr 30) and 1) != 0
        val op = (insn ushr 29) and 1
        val imm5 = (insn ushr 16) and 0x1F
        val imm4 = (insn ushr 11) and 0xF
        val rn = (insn ushr 5) and 0x1F
        val rd = insn and 0x1F
        if (imm5 == 0) return null

        val tz = Integer.numberOfTrailingZeros(imm5)
        if (tz > 3) return null
        val elemSize = tz // 0=b, 1=h, 2=s, 3=d
        val ts = when (elemSize) { 0 -> "b"; 1 -> "h"; 2 -> "s"; else -> "d" }
        val idx = imm5 ushr (tz + 1)
        val arr = neonArr(elemSize, isQ)

        if (op == 1) {
            val srcIdx = imm4 ushr elemSize
            return Instruction(addr, offset, rawBytes, "ins", "v$rd.$ts[$idx], v$rn.$ts[$srcIdx]")
        }
        return when (imm4) {
            0 -> Instruction(addr, offset, rawBytes, "dup", "v$rd.$arr, v$rn.$ts[$idx]")
            1 -> Instruction(addr, offset, rawBytes, "dup", "v$rd.$arr, ${regSized(elemSize == 3, rn)}")
            3 -> Instruction(addr, offset, rawBytes, "ins", "v$rd.$ts[$idx], ${regSized(elemSize == 3, rn)}")
            5 -> {
                adrpPages.remove(rd)
                Instruction(addr, offset, rawBytes, "smov", "${regSized(isQ, rd)}, v$rn.$ts[$idx]")
            }
            7 -> {
                adrpPages.remove(rd)
                val isMovAlias = (isQ && elemSize == 3) || (!isQ && elemSize == 2)
                Instruction(addr, offset, rawBytes, if (isMovAlias) "mov" else "umov", "${regSized(isQ, rd)}, v$rn.$ts[$idx]")
            }
            else -> null
        }
    }

    private fun decodeNeonThreeSame(insn: Int, addr: Long, offset: Long, rawBytes: ByteArray): Instruction? {
        if ((insn and 0x9F200400.toInt()) != 0x0E200400) return null
        val isQ = ((insn ushr 30) and 1) != 0
        val uBit = (insn ushr 29) and 1
        val size = (insn ushr 22) and 3
        val rm = (insn ushr 16) and 0x1F
        val opcode = (insn ushr 11) and 0x1F
        val rn = (insn ushr 5) and 0x1F
        val rd = insn and 0x1F

        // Bitwise logical vector ops (opcode == 3)
        if (opcode == 3) {
            val arr = if (isQ) "16b" else "8b"
            val mnem = when ((uBit shl 2) or size) {
                0 -> "and"
                1 -> "bic"
                2 -> if (rn == rm) "mov" else "orr"
                3 -> "orn"
                4 -> "eor"
                5 -> "bsl"
                6 -> "bit"
                else -> "bif"
            }
            val ops = if (mnem == "mov") "v$rd.$arr, v$rn.$arr" else "v$rd.$arr, v$rn.$arr, v$rm.$arr"
            return Instruction(addr, offset, rawBytes, mnem, ops)
        }

        // Integer Three-Same ops
        val intMnem = when (opcode) {
            0x10 -> if (uBit == 0) "add" else "sub"
            0x13 -> if (uBit == 0) "mul" else "pmul"
            0x12 -> if (uBit == 0) "mla" else "mls"
            0x11 -> if (uBit == 0) "cmtst" else "cmeq"
            0x06 -> if (uBit == 0) "cmgt" else "cmhi"
            0x07 -> if (uBit == 0) "cmge" else "cmhs"
            0x08 -> if (uBit == 0) "sshl" else "ushl"
            0x0C -> if (uBit == 0) "smax" else "umax"
            0x0D -> if (uBit == 0) "smin" else "umin"
            else -> null
        }
        if (intMnem != null) {
            val arr = neonArr(size, isQ)
            return Instruction(addr, offset, rawBytes, intMnem, "v$rd.$arr, v$rn.$arr, v$rm.$arr")
        }

        // Floating-point Three-Same ops
        val fpArr = if ((size and 1) == 1) "2d" else (if (isQ) "4s" else "2s")
        val szHi = (size ushr 1) and 1
        val fpMnem = when (opcode) {
            0x1A -> when {
                uBit == 0 && szHi == 0 -> "fadd"
                uBit == 0 && szHi == 1 -> "fsub"
                else -> null
            }
            0x1B -> if (uBit == 1 && szHi == 0) "fmul" else null
            0x1F -> if (uBit == 1 && szHi == 0) "fdiv" else null
            0x19 -> when {
                uBit == 0 && szHi == 0 -> "fmla"
                uBit == 0 && szHi == 1 -> "fmls"
                else -> null
            }
            0x1E -> when {
                uBit == 0 && szHi == 0 -> "fmax"
                uBit == 0 && szHi == 1 -> "fmin"
                else -> null
            }
            0x1C -> when {
                uBit == 0 && szHi == 0 -> "fcmeq"
                uBit == 1 && szHi == 0 -> "fcmge"
                uBit == 1 && szHi == 1 -> "fcmgt"
                else -> null
            }
            else -> null
        }
        if (fpMnem != null) {
            return Instruction(addr, offset, rawBytes, fpMnem, "v$rd.$fpArr, v$rn.$fpArr, v$rm.$fpArr")
        }
        return null
    }

    private fun neonArr(size: Int, isQ: Boolean): String = when (size and 3) {
        0 -> if (isQ) "16b" else "8b"
        1 -> if (isQ) "8h" else "4h"
        2 -> if (isQ) "4s" else "2s"
        else -> "2d"
    }

    private fun fpRegPrefix(ftype: Int): String = when (ftype) {
        1 -> "d"
        3 -> "h"
        else -> "s"
    }

    private fun simdReg(opc: Int, r: Int): String = when (opc) {
        0 -> "s$r"
        1 -> "d$r"
        else -> "q$r"
    }

    private fun simdScalarReg(size: Int, r: Int): String = when (size) {
        0 -> "b$r"
        1 -> "h$r"
        2 -> "s$r"
        3 -> "d$r"
        else -> "q$r"
    }

    private val SYSREGS: Map<Int, String> = mapOf(
        // (o0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
        ((3 shl 14) or (3 shl 11) or (13 shl 7) or (0 shl 3) or 2) to "tpidr_el0",
        ((3 shl 14) or (3 shl 11) or (13 shl 7) or (0 shl 3) or 3) to "tpidrro_el0",
        ((3 shl 14) or (3 shl 11) or (4 shl 7) or (2 shl 3) or 0) to "nzcv",
        ((3 shl 14) or (3 shl 11) or (4 shl 7) or (2 shl 3) or 1) to "daif",
        ((3 shl 14) or (3 shl 11) or (4 shl 7) or (4 shl 3) or 0) to "fpcr",
        ((3 shl 14) or (3 shl 11) or (4 shl 7) or (4 shl 3) or 1) to "fpsr",
        ((3 shl 14) or (3 shl 11) or (14 shl 7) or (0 shl 3) or 0) to "cntfrq_el0",
        ((3 shl 14) or (3 shl 11) or (14 shl 7) or (0 shl 3) or 1) to "cntpct_el0",
        ((3 shl 14) or (3 shl 11) or (14 shl 7) or (0 shl 3) or 2) to "cntvct_el0",
        ((3 shl 14) or (3 shl 11) or (0 shl 7) or (0 shl 3) or 1) to "ctr_el0",
        ((3 shl 14) or (3 shl 11) or (0 shl 7) or (0 shl 3) or 7) to "dczid_el0",
        ((3 shl 14) or (0 shl 11) or (0 shl 7) or (0 shl 3) or 0) to "midr_el1",
        ((3 shl 14) or (0 shl 11) or (0 shl 7) or (0 shl 3) or 5) to "mpidr_el1",
        ((3 shl 14) or (0 shl 11) or (4 shl 7) or (2 shl 3) or 2) to "currentel",
        ((3 shl 14) or (0 shl 11) or (4 shl 7) or (2 shl 3) or 0) to "spsel"
    )
}
