package com.droidlens.app

import java.io.ByteArrayOutputStream

/**
 * Generates a valid ELF64 AArch64 shared library (`libmain.so`) in memory
 * containing real ARM64 instructions, .plt stubs, .dynsym/.dynstr/.rela.plt,
 * .rodata strings, and section/program headers so the full ELF + Disassembler
 * pipeline works out of the box without needing an external file first.
 */
object SampleBinary {

    fun buildSampleSo(): ByteArray {
        val totalSize = 0x5600
        val buf = ByteArray(totalSize)

        fun writeU16(off: Int, v: Int) {
            buf[off] = (v and 0xFF).toByte()
            buf[off + 1] = ((v ushr 8) and 0xFF).toByte()
        }

        fun writeU32(off: Int, v: Int) {
            buf[off] = (v and 0xFF).toByte()
            buf[off + 1] = ((v ushr 8) and 0xFF).toByte()
            buf[off + 2] = ((v ushr 16) and 0xFF).toByte()
            buf[off + 3] = ((v ushr 24) and 0xFF).toByte()
        }

        fun writeU64(off: Int, v: Long) {
            for (i in 0 until 8) {
                buf[off + i] = ((v ushr (8 * i)) and 0xFF).toByte()
            }
        }

        fun writeBytes(off: Int, data: ByteArray) {
            System.arraycopy(data, 0, buf, off, data.size)
        }

        fun writeCStr(off: Int, s: String): Int {
            val b = s.toByteArray(Charsets.US_ASCII)
            System.arraycopy(b, 0, buf, off, b.size)
            buf[off + b.size] = 0
            return b.size + 1
        }

        // ELF64 Header (64 bytes)
        buf[0] = 0x7F
        buf[1] = 'E'.code.toByte()
        buf[2] = 'L'.code.toByte()
        buf[3] = 'F'.code.toByte()
        buf[4] = 2 // 64-bit
        buf[5] = 1 // little-endian
        buf[6] = 1 // EV_CURRENT
        writeU16(16, 3)   // ET_DYN
        writeU16(18, 183) // EM_AARCH64
        writeU32(20, 1)
        writeU64(24, 0x4A80L) // e_entry -> JNI_OnLoad
        writeU64(32, 0x40L)   // e_phoff
        writeU64(40, 0x5000L) // e_shoff
        writeU16(52, 64)      // e_ehsize
        writeU16(54, 56)      // e_phentsize
        writeU16(56, 3)       // e_phnum
        writeU16(58, 64)      // e_shentsize
        writeU16(60, 9)       // e_shnum
        writeU16(62, 8)       // e_shstrndx

        // Program Headers at 0x40 (3 * 56)
        // 0: PT_LOAD R-X (0x0000 .. 0x5000)
        writeU32(0x40, 1)
        writeU32(0x44, 5) // R|X
        writeU64(0x48, 0L)
        writeU64(0x50, 0L)
        writeU64(0x58, 0L)
        writeU64(0x60, 0x5000L)
        writeU64(0x68, 0x5000L)
        writeU64(0x70, 0x1000L)
        // 1: PT_LOAD RW- (0x4F00 .. 0x5000)
        val ph1 = 0x40 + 56
        writeU32(ph1, 1)
        writeU32(ph1 + 4, 6) // R|W
        writeU64(ph1 + 8, 0x4F00L)
        writeU64(ph1 + 16, 0x4F00L)
        writeU64(ph1 + 24, 0x4F00L)
        writeU64(ph1 + 32, 0x100L)
        writeU64(ph1 + 40, 0x100L)
        writeU64(ph1 + 48, 0x1000L)
        // 2: PT_DYNAMIC
        val ph2 = 0x40 + 112
        writeU32(ph2, 2)
        writeU32(ph2 + 4, 6)
        writeU64(ph2 + 8, 0x4F00L)
        writeU64(ph2 + 16, 0x4F00L)
        writeU64(ph2 + 24, 0x4F00L)
        writeU64(ph2 + 32, 0x80L)
        writeU64(ph2 + 40, 0x80L)
        writeU64(ph2 + 48, 8L)

        // .rodata at 0x0800 (size 0x0600)
        var roCursor = 0x0800
        val loaderStrOff = roCursor // 0x0800
        roCursor += writeCStr(roCursor, "com/unity3d/player/NativeLoader")
        val unityMsgOff = roCursor
        roCursor += writeCStr(roCursor, "libunity.so")
        val il2cppMsgOff = roCursor
        roCursor += writeCStr(roCursor, "libil2cpp.so")
        val errLoadOff = roCursor
        roCursor += writeCStr(roCursor, "Unable to load library: %s [%s]")
        val extraStrings = listOf(
            "JNI_OnLoad",
            "load",
            "unload",
            "(Ljava/lang/String;)Z",
            "()Z",
            "libmain.so",
            "android_main",
            "UnityPlayer",
            "il2cpp_init",
            "dlopen failed: %s",
            "dlsym failed for %s",
            "/data/local/tmp"
        )
        for (s in extraStrings) {
            roCursor += writeCStr(roCursor, s)
        }
        // Put "Java_com_unity3d_player_NativeLoader_load" near 0x0D50 so ADR x2, 0xd50 resolves cleanly
        writeCStr(0x0D50, "Java_com_unity3d_player_NativeLoader_load")

        // .dynstr at 0x1000 (size 0x0400)
        val dynStrOffsets = HashMap<String, Int>()
        var dsCursor = 1 // byte 0 is '\0'
        val dynNames = listOf(
            "JNI_OnLoad",
            "__cxa_finalize",
            "__cxa_atexit",
            "__register_atfork",
            "malloc",
            "memcpy",
            "free",
            "dlsym",
            "dlclose",
            "snprintf",
            "dlopen",
            "dlerror",
            "__stack_chk_fail",
            "liblog.so",
            "libc.so",
            "libdl.so"
        )
        for (n in dynNames) {
            dynStrOffsets[n] = dsCursor
            dsCursor += writeCStr(0x1000 + dsCursor, n)
        }

        // .dynsym at 0x1400 (14 entries * 24 bytes)
        // Entry 0: NULL
        // Entry 1: JNI_OnLoad (STT_FUNC = 2, STB_GLOBAL = 1 -> st_info = 0x12, st_shndx = 5 (.text), value = 0x4A80, size = 0x8C)
        val sym1 = 0x1400 + 24
        writeU32(sym1, dynStrOffsets["JNI_OnLoad"]!!)
        buf[sym1 + 4] = 0x12
        writeU16(sym1 + 6, 5)
        writeU64(sym1 + 8, 0x4A80L)
        writeU64(sym1 + 16, 0x8CL)

        val pltNames = listOf(
            "__cxa_finalize",
            "__cxa_atexit",
            "__register_atfork",
            "malloc",
            "memcpy",
            "free",
            "dlsym",
            "dlclose",
            "snprintf",
            "dlopen",
            "dlerror",
            "__stack_chk_fail"
        )
        for ((idx, pName) in pltNames.withIndex()) {
            val sOff = 0x1400 + (idx + 2) * 24
            writeU32(sOff, dynStrOffsets[pName]!!)
            buf[sOff + 4] = 0x12 // STB_GLOBAL | STT_FUNC
            writeU16(sOff + 6, 0) // SHN_UNDEF
            writeU64(sOff + 8, 0L)
            writeU64(sOff + 16, 0L)
        }

        // .rela.plt at 0x1600 (12 entries * 24 bytes) -> links PLT stubs at 0x4E60..0x4F10
        for (idx in pltNames.indices) {
            val rOff = 0x1600 + idx * 24
            writeU64(rOff, 0x4F80L + idx * 8L)
            val symIndex = (idx + 2).toLong()
            writeU64(rOff + 8, (symIndex shl 32) or 1026L) // R_AARCH64_JUMP_SLOT
            writeU64(rOff + 16, 0L)
        }

        // .text at 0x4A70 (size 0x03D0)
        // Small helper stub before JNI_OnLoad
        fun adrInsn(rd: Int, pc: Long, target: Long): Int {
            val diff = (target - pc).toInt()
            val immlo = diff and 3
            val immhi = (diff ushr 2) and 0x7FFFF
            return (0x10 shl 24) or (immlo shl 29) or (immhi shl 5) or (rd and 0x1F)
        }

        fun branchInsn(isBl: Boolean, pc: Long, target: Long): Int {
            val imm26 = ((target - pc) ushr 2).toInt() and 0x03FFFFFF
            val op = if (isBl) 0x94000000.toInt() else 0x14000000
            return op or imm26
        }

        fun tbnzInsn(rt: Int, bit: Int, pc: Long, target: Long): Int {
            val b5 = (bit ushr 5) and 1
            val b40 = bit and 0x1F
            val imm14 = ((target - pc) ushr 2).toInt() and 0x3FFF
            return (b5 shl 31) or (0b0110111 shl 24) or (b40 shl 19) or (imm14 shl 5) or (rt and 0x1F)
        }

        fun cbzInsn(is64: Boolean, isNz: Boolean, rt: Int, pc: Long, target: Long): Int {
            val sf = if (is64) 1 else 0
            val op = if (isNz) 1 else 0
            val imm19 = ((target - pc) ushr 2).toInt() and 0x7FFFF
            return (sf shl 31) or (0b011010 shl 25) or (op shl 24) or (imm19 shl 5) or (rt and 0x1F)
        }

        // 0x4A74: adr x3, 0x8f20 ; b __register_atfork@plt (0x4E80)
        writeU32(0x4A74, adrInsn(3, 0x4A74, 0x0800L))
        writeU32(0x4A78, adrInsn(3, 0x4A78, 0x0820L))
        writeU32(0x4A7C, branchInsn(false, 0x4A7C, 0x4E80L))

        // 0x4A80: JNI_OnLoad (matches screenshot layout & control flow)
        val jniInsns = intArrayOf(
            0xA9BF7FFE.toInt(), // 4A80: stp x30, xzr, [sp, #-0x10]!
            0xF9400008.toInt(), // 4A84: ldr x8, [x0]
            0x910023E1.toInt(), // 4A88: add x1, sp, #0x8
            0xAA1F03E2.toInt(), // 4A8C: mov x2, xzr
            0xF9401108.toInt(), // 4A90: ldr x8, [x8, #0x20]
            0xD63F0100.toInt(), // 4A94: blr x8
            0xF94003E0.toInt(), // 4A98: ldr x0, [sp, #0x8]
            0xD503201F.toInt(), // 4A9C: nop
            adrInsn(1, 0x4AA0L, loaderStrOff.toLong()), // 4AA0: adr x1, 0x800 ; "com/unity3d/player/NativeLoader"
            0xF9400008.toInt(), // 4AA4: ldr x8, [x0]
            0xF9401908.toInt(), // 4AA8: ldr x8, [x8, #0x30]
            0xD63F0100.toInt(), // 4AAC: blr x8
            0xF94003E8.toInt(), // 4AB0: ldr x8, [sp, #0x8]
            0xAA0003E1.toInt(), // 4AB4: mov x1, x0
            0xD503201F.toInt(), // 4AB8: nop
            adrInsn(2, 0x4ABCL, 0x0D50L), // 4ABC: adr x2, 0xd50
            0x52800043.toInt(), // 4AC0: mov w3, #0x2
            0xF9400109.toInt(), // 4AC4: ldr x9, [x8]
            0xAA0803E0.toInt(), // 4AC8: mov x0, x8
            0xF9435D29.toInt(), // 4ACC: ldr x9, [x9, #0x6b8]
            0xD63F0120.toInt(), // 4AD0: blr x9
            tbnzInsn(0, 31, 0x4AD4L, 0x4AE8L), // 4AD4: tbnz w0, #31, 0x4AE8
            0x528000C0.toInt(), // 4AD8: mov w0, #0x6
            0x72A00020.toInt(), // 4ADC: movk w0, #0x1, lsl #16 (0x00010006 = JNI_VERSION_1_6)
            0xF84107FE.toInt(), // 4AE0: ldr x30, [sp], #0x10
            0xD65F03C0.toInt(), // 4AE4: ret
            // 4AE8: loc_4AE8
            0xF94003E0.toInt(), // 4AE8: ldr x0, [sp, #0x8]
            0xD503201F.toInt(), // 4AEC: nop
            adrInsn(1, 0x4AF0L, loaderStrOff.toLong()), // 4AF0: adr x1, 0x800
            0xF9400008.toInt(), // 4AF4: ldr x8, [x0]
            0xF9404908.toInt(), // 4AF8: ldr x8, [x8, #0x90]
            0xD63F0100.toInt(), // 4AFC: blr x8
            0x12800000.toInt(), // 4B00: mov w0, #-1
            0xF84107FE.toInt(), // 4B04: ldr x30, [sp], #0x10
            0xD65F03C0.toInt()  // 4B08: ret
        )
        for ((i, w) in jniInsns.withIndex()) {
            writeU32(0x4A80 + i * 4, w)
        }

        // 0x4CE4: sub_4CE4 (dlopen + dlsym helper function)
        val subInsns = intArrayOf(
            0xA9BE7BFD.toInt(), // 4CE4: stp x29, x30, [sp, #-0x20]!
            0x910003FD.toInt(), // 4CE8: mov x29, sp
            0xF9000BF3.toInt(), // 4CEC: str x19, [sp, #0x10]
            0xAA0003F3.toInt(), // 4CF0: mov x19, x0
            adrInsn(0, 0x4CF4L, unityMsgOff.toLong()), // 4CF4: adr x0, "libunity.so"
            0x52800041.toInt(), // 4CF8: mov w1, #0x2
            branchInsn(true, 0x4CFCL, 0x4EF0L), // 4CFC: bl dlopen@plt
            cbzInsn(true, false, 0, 0x4D00L, 0x4D20L), // 4D00: cbz x0, 0x4D20
            adrInsn(1, 0x4D04L, il2cppMsgOff.toLong()), // 4D04: adr x1, "libil2cpp.so"
            branchInsn(true, 0x4D08L, 0x4ED0L), // 4D08: bl dlsym/dlclose
            0x52800020.toInt(), // 4D0C: mov w0, #0x1
            0xF9400BF3.toInt(), // 4D10: ldr x19, [sp, #0x10]
            0xA8C27BFD.toInt(), // 4D14: ldp x29, x30, [sp], #0x20
            0xD65F03C0.toInt(), // 4D18: ret
            0xD503201F.toInt(), // 4D1C: nop
            // 4D20: error path
            branchInsn(true, 0x4D20L, 0x4F00L), // 4D20: bl dlerror@plt
            adrInsn(1, 0x4D24L, errLoadOff.toLong()), // 4D24: adr x1, "Unable to load library..."
            branchInsn(true, 0x4D28L, 0x4EE0L), // 4D28: bl snprintf@plt
            0x52800000.toInt(), // 4D2C: mov w0, #0x0
            0xF9400BF3.toInt(), // 4D30: ldr x19, [sp, #0x10]
            0xA8C27BFD.toInt(), // 4D34: ldp x29, x30, [sp], #0x20
            0xD65F03C0.toInt()  // 4D38: ret
        )
        for ((i, w) in subInsns.withIndex()) {
            writeU32(0x4CE4 + i * 4, w)
        }

        // .plt at 0x4E40 (32-byte header + 12 * 16-byte stubs -> 0x4E60 .. 0x4F20)
        // Each stub: nop, nop, nop, ret
        for (off in 0x4E40 until 0x4F20 step 4) {
            val w = if ((off - 0x4E40) >= 32 && ((off - 0x4E60) % 16 == 12)) 0xD65F03C0.toInt() else 0xD503201F.toInt()
            writeU32(off, w)
        }

        // .dynamic at 0x4F20
        writeU64(0x4F20, 1L); writeU64(0x4F28, dynStrOffsets["liblog.so"]!!.toLong())
        writeU64(0x4F30, 1L); writeU64(0x4F38, dynStrOffsets["libc.so"]!!.toLong())
        writeU64(0x4F40, 1L); writeU64(0x4F48, dynStrOffsets["libdl.so"]!!.toLong())
        writeU64(0x4F50, 0L); writeU64(0x4F58, 0L)

        // .shstrtab at 0x4D80
        val shNames = listOf(
            "",
            ".rodata",
            ".dynstr",
            ".dynsym",
            ".rela.plt",
            ".text",
            ".plt",
            ".dynamic",
            ".shstrtab"
        )
        val shNameOffs = IntArray(shNames.size)
        var snCursor = 1
        for (i in 1 until shNames.size) {
            shNameOffs[i] = snCursor
            snCursor += writeCStr(0x4D80 + snCursor, shNames[i])
        }

        // Section Headers at 0x5000 (9 * 64 bytes)
        fun writeSh(
            idx: Int,
            nameOff: Int,
            type: Int,
            flags: Long,
            addr: Long,
            off: Long,
            size: Long,
            link: Int = 0,
            info: Int = 0,
            entSize: Long = 0L
        ) {
            val b = 0x5000 + idx * 64
            writeU32(b, nameOff)
            writeU32(b + 4, type)
            writeU64(b + 8, flags)
            writeU64(b + 16, addr)
            writeU64(b + 24, off)
            writeU64(b + 32, size)
            writeU32(b + 40, link)
            writeU32(b + 44, info)
            writeU64(b + 48, 16L)
            writeU64(b + 56, entSize)
        }

        writeSh(0, 0, 0, 0L, 0L, 0L, 0L)
        writeSh(1, shNameOffs[1], 1, 2L, 0x0800L, 0x0800L, 0x0600L) // .rodata (A)
        writeSh(2, shNameOffs[2], 3, 2L, 0x1000L, 0x1000L, 0x0400L) // .dynstr
        writeSh(3, shNameOffs[3], 11, 2L, 0x1400L, 0x1400L, 14L * 24L, link = 2, info = 1, entSize = 24L) // .dynsym
        writeSh(4, shNameOffs[4], 4, 2L, 0x1600L, 0x1600L, 12L * 24L, link = 3, info = 6, entSize = 24L) // .rela.plt
        writeSh(5, shNameOffs[5], 1, 6L, 0x4A70L, 0x4A70L, 0x03D0L) // .text (AX)
        writeSh(6, shNameOffs[6], 1, 6L, 0x4E40L, 0x4E40L, 0x00E0L) // .plt (AX)
        writeSh(7, shNameOffs[7], 6, 3L, 0x4F20L, 0x4F20L, 0x0040L, link = 2, entSize = 16L) // .dynamic
        writeSh(8, shNameOffs[8], 3, 0L, 0L, 0x4D80L, 0x0080L) // .shstrtab

        return buf
    }
}
