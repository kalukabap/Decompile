package com.droidlens.app

enum class Arch {
    ARM64,
    ARM32,
    X86_64,
    X86,
    UNKNOWN
}

data class CodeRegion(
    val name: String,
    val vaddr: Long,
    val fileOffset: Int,
    val byteSize: Int,
    val insnStartIndex: Int
) {
    val insnCount: Int get() = byteSize / 4
    val endAddr: Long get() = vaddr + (insnCount.toLong() * 4L)
}

data class ElfSegment(
    val type: String,
    val flags: String,
    val offset: Long,
    val vaddr: Long,
    val filesz: Long,
    val memsz: Long,
    val align: Long = 0L
)

data class ElfSection(
    val name: String,
    val type: String,
    val flags: String,
    val addr: Long,
    val offset: Long,
    val size: Long
)

data class ElfFunction(
    val addr: Long,
    val size: Long,
    val rawName: String,
    val isPlt: Boolean = false,
    val isNamed: Boolean = false,
    val hasStrRef: Boolean = false,
    val returnHint: String = ""
)

data class ElfString(
    val addr: Long,
    val offset: Long,
    val value: String,
    val section: String
)

data class ElfImport(
    val name: String,
    val addr: Long,
    val type: String,
    val library: String = ""
)

data class Instruction(
    val addr: Long,
    val offset: Long,
    val bytes: ByteArray,
    val mnemonic: String,
    val operands: String,
    val targetAddr: Long? = null,
    val isBranch: Boolean = false,
    val isCondBranch: Boolean = false,
    val isCall: Boolean = false,
    val isReturn: Boolean = false,
    val autoComment: String = ""
)

data class XrefEntry(
    val fromAddr: Long,
    val toAddr: Long,
    val type: String, // "CALL", "JUMP", "DATA", "STR"
    val fromFunc: String
)

data class BasicBlock(
    val id: Int,
    val label: String,
    val startAddr: Long,
    val endAddr: Long,
    val instructions: List<Instruction>,
    val trueTarget: Long? = null,
    val falseTarget: Long? = null,
    val fallthroughTarget: Long? = null
)

data class GraphEdge(
    val fromBlockId: Int,
    val toBlockId: Int,
    val kind: String // "TRUE", "FALSE", "UNCOND"
)

data class Il2CppClassInfo(
    val name: String,
    val namespace: String,
    val methodCount: Int,
    val fieldCount: Int,
    val firstMethodIndex: Int
)

data class Il2CppMethodInfo(
    val name: String,
    val className: String,
    val rva: Long = 0L
)

data class Il2CppData(
    val version: Int,
    val classes: List<Il2CppClassInfo>,
    val methods: List<Il2CppMethodInfo>,
    val stringCount: Int
)

data class LoadedBinary(
    val fileName: String,
    val sha256: String,
    val buffer: BinaryBuffer,
    val is64Bit: Boolean,
    val isLittleEndian: Boolean,
    val arch: Arch,
    val machineName: String,
    val elfType: String,
    val entryPoint: Long,
    val neededLibs: List<String>,
    val segments: List<ElfSegment>,
    val sections: List<ElfSection>,
    val codeRegions: List<CodeRegion>,
    val totalInsnCount: Int,
    val functions: List<ElfFunction>,
    val funcByAddr: Map<Long, ElfFunction>,
    val strings: List<ElfString>,
    val stringsByAddr: Map<Long, ElfString>,
    val imports: List<ElfImport>,
    val xrefsTo: Map<Long, List<XrefEntry>>,
    val xrefsPrecomputed: Boolean,
    val cppClassCount: Int,
    val analysisMs: Long,
    val ehFrameFuncCount: Int = 0,
    val relrCount: Int = 0,
    val isFlutterDartAot: Boolean = false,
    val goFuncCount: Int = 0,
    val sectionHeadersStripped: Boolean = false,
    val has16KbPageCompat: Boolean = true,
    val relroOverlapWarning: Boolean = false,
    val isZeroCopyMapped: Boolean = false
) {
    val fileSize: Int get() = buffer.size

    fun findRegionForAddr(addr: Long): CodeRegion? {
        for (r in codeRegions) {
            if (addr >= r.vaddr && addr < r.endAddr) return r
        }
        return null
    }

    fun addrToInsnIndex(addr: Long): Int? {
        val r = findRegionForAddr(addr) ?: return null
        val diff = addr - r.vaddr
        if (diff < 0 || (diff and 3L) != 0L) return null
        return r.insnStartIndex + (diff ushr 2).toInt()
    }

    fun insnIndexToRegionAndLocal(globalIdx: Int): Pair<CodeRegion, Int>? {
        var lo = 0
        var hi = codeRegions.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val r = codeRegions[mid]
            if (globalIdx < r.insnStartIndex) {
                hi = mid - 1
            } else if (globalIdx >= r.insnStartIndex + r.insnCount) {
                lo = mid + 1
            } else {
                return r to (globalIdx - r.insnStartIndex)
            }
        }
        return null
    }

    /**
     * Decodes a single instruction on-demand by global instruction index, peeking up to 8
     * preceding instructions for ADRP page context so ADRP+ADD / ADRP+LDR string comments resolve
     * reliably even when Clang schedules intervening instructions.
     */
    fun decodeInsnAtIndex(globalIdx: Int): Instruction? {
        val (region, localIdx) = insnIndexToRegionAndLocal(globalIdx) ?: return null
        val adrpPages = HashMap<Int, Long>(6)
        val lookbackStart = maxOf(0, localIdx - 8)
        for (k in lookbackStart until localIdx) {
            val kOff = region.fileOffset + k * 4
            val kAddr = region.vaddr + k.toLong() * 4L
            val raw = buffer.getU32(kOff, isLittleEndian)
            ArmDisassembler.trackAdrpQuick(raw, kAddr, arch, adrpPages)
        }
        val off = region.fileOffset + localIdx * 4
        val addr = region.vaddr + localIdx.toLong() * 4L
        return ArmDisassembler.decodeSingle(
            buffer = buffer,
            fileOffset = off,
            addr = addr,
            arch = arch,
            littleEndian = isLittleEndian,
            adrpPages = adrpPages,
            stringsByAddr = stringsByAddr
        )
    }

    fun decodeInsnAtAddr(addr: Long): Instruction? {
        val idx = addrToInsnIndex(addr) ?: return null
        return decodeInsnAtIndex(idx)
    }

    fun decodeFunctionInsns(func: ElfFunction, maxInsns: Int = 8192): List<Instruction> {
        val r = findRegionForAddr(func.addr) ?: return emptyList()
        val startLocal = ((func.addr - r.vaddr) ushr 2).toInt()
        val countBySize = maxOf(1, (func.size / 4L).toInt())
        val avail = minOf(countBySize, r.insnCount - startLocal, maxInsns)
        if (avail <= 0) return emptyList()
        return ArmDisassembler.decodeRange(
            buffer = buffer,
            fileOffset = r.fileOffset + startLocal * 4,
            baseAddr = func.addr,
            byteLength = avail * 4,
            arch = arch,
            littleEndian = isLittleEndian,
            stringsByAddr = stringsByAddr
        )
    }

    fun decodeRangeFromAddr(addr: Long, count: Int): List<Instruction> {
        val r = findRegionForAddr(addr) ?: return emptyList()
        val startLocal = ((addr - r.vaddr) ushr 2).toInt()
        val avail = minOf(count, r.insnCount - startLocal)
        if (avail <= 0) return emptyList()
        return ArmDisassembler.decodeRange(
            buffer = buffer,
            fileOffset = r.fileOffset + startLocal * 4,
            baseAddr = addr,
            byteLength = avail * 4,
            arch = arch,
            littleEndian = isLittleEndian,
            stringsByAddr = stringsByAddr
        )
    }

    fun findContainingFunc(addr: Long): ElfFunction? {
        if (functions.isEmpty()) return null
        var lo = 0
        var hi = functions.size - 1
        var best: ElfFunction? = null
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            if (functions[mid].addr <= addr) {
                best = functions[mid]
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }
        return best
    }

    /**
     * Returns xrefs pointing to [addr]. For small/medium binaries this is an O(1) precomputed lookup;
     * for huge 100+ MB binaries where global xref indexing was deferred to avoid OOM, runs a fast
     * zero-allocation on-demand scan across all executable code regions.
     */
    fun getXrefsTo(addr: Long, maxHits: Int = 200): List<XrefEntry> {
        if (xrefsPrecomputed) return xrefsTo[addr].orEmpty()
        return BinaryAnalytics.findXrefsOnDemand(this, addr, maxHits)
    }
}
