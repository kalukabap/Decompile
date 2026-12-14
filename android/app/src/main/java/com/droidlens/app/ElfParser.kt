package com.droidlens.app

import java.io.File
import java.util.Arrays

/**
 * High-speed, OOM-proof ELF64 AArch64 (64-bit ARM64) parser and static auto-analyzer.
 * Operates over memory-mapped [BinaryBuffer] in 64 KB chunks so even 100+ MB Unity `libil2cpp.so`
 * libraries open smoothly in ~1–3 seconds with low Java heap usage and zero 1 MB truncation cap.
 */
object ElfParser {

    // Above 8 MB of executable code (2M+ instructions), switch to low-memory primitive indexing
    // and on-demand Xref scanning so huge 100+ MB libil2cpp.so binaries never trigger OOM.
    private const val LARGE_CODE_THRESHOLD_BYTES = 8 * 1024 * 1024
    private const val MAX_STRINGS_SMALL = 150_000
    private const val MAX_STRINGS_LARGE = 100_000
    private const val MAX_AUTO_FUNCS_LARGE = 1_200_000

    fun parse(fileName: String, bytes: ByteArray, onProgress: ((String) -> Unit)? = null): LoadedBinary =
        parse(fileName, BinaryBuffer.fromBytes(bytes), onProgress)

    fun parseFile(fileName: String, file: File, onProgress: ((String) -> Unit)? = null): LoadedBinary {
        onProgress?.invoke("Mapping ${file.length() / (1024 * 1024)} MB binary...")
        val buffer = BinaryBuffer.fromFile(file)
        return try {
            parse(fileName, buffer, onProgress, isZeroCopyMapped = false)
        } catch (t: Throwable) {
            buffer.closeQuietly()
            throw t
        }
    }

    fun parseFileSlice(
        fileName: String,
        file: File,
        sliceOffset: Long,
        sliceLength: Long,
        onProgress: ((String) -> Unit)? = null
    ): LoadedBinary {
        onProgress?.invoke("Zero-copy mapping ${sliceLength / (1024 * 1024)} MB directly from APK...")
        val buffer = BinaryBuffer.fromFileSlice(file, sliceOffset, sliceLength)
        return try {
            parse(fileName, buffer, onProgress, isZeroCopyMapped = true)
        } catch (t: Throwable) {
            buffer.closeQuietly()
            throw t
        }
    }

    fun parse(
        fileName: String,
        buffer: BinaryBuffer,
        onProgress: ((String) -> Unit)? = null,
        isZeroCopyMapped: Boolean = false
    ): LoadedBinary {
        val startMs = System.currentTimeMillis()
        require(buffer.size >= 64) { "File too small to be a valid 64-bit ELF binary (${buffer.size} bytes)." }
        require(
            buffer.getU8(0) == 0x7F &&
                buffer.getU8(1) == 'E'.code &&
                buffer.getU8(2) == 'L'.code &&
                buffer.getU8(3) == 'F'.code
        ) { "Not an ELF binary (missing 7F 45 4C 46 header)." }

        val eiClass = buffer.getU8(4)
        val is64 = when (eiClass) {
            2 -> true
            1 -> false
            else -> throw IllegalArgumentException("Unsupported ELF class: $eiClass")
        }
        val eiData = buffer.getU8(5)
        val le = eiData != 2

        val eType = buffer.getU16(16, le)
        val eMachine = buffer.getU16(18, le)
        val elfType = when (eType) {
            1 -> "ET_REL (Relocatable)"
            2 -> "ET_EXEC (Executable)"
            3 -> "ET_DYN (Shared Object)"
            4 -> "ET_CORE (Core)"
            else -> "Type 0x${eType.toString(16)}"
        }
        val arch = when (eMachine) {
            183 -> Arch.ARM64
            40 -> Arch.ARM32
            62 -> Arch.X86_64
            3 -> Arch.X86
            else -> Arch.UNKNOWN
        }
        val machineName = when (arch) {
            Arch.ARM64 -> "AArch64 (ARM64)"
            Arch.ARM32 -> "ARM32 (armeabi-v7a)"
            Arch.X86_64 -> "x86_64"
            Arch.X86 -> "x86"
            Arch.UNKNOWN -> "Machine $eMachine"
        }

        require(is64 && arch == Arch.ARM64) {
            "DroidLens supports 64-bit ARM64 (ELF64 / AArch64) binaries only. " +
                "Opened: ${if (is64) "ELF64" else "ELF32"} $machineName."
        }

        onProgress?.invoke("Computing fingerprint & ELF headers...")
        val sha256 = buffer.computeSha256()

        val entryPoint = buffer.getU64(24, le)
        val phOff = buffer.getU64(32, le)
        val shOff = buffer.getU64(40, le)
        val phEntSize = buffer.getU16(54, le)
        val phNum = buffer.getU16(56, le)
        val shEntSize = buffer.getU16(58, le)
        val shNum = buffer.getU16(60, le)
        val shStrNdx = buffer.getU16(62, le)

        // Program Headers (Segments)
        val segments = ArrayList<ElfSegment>()
        if (phOff > 0 && phNum > 0 && phEntSize > 0) {
            for (i in 0 until phNum) {
                val base = (phOff + i.toLong() * phEntSize).toInt()
                if (base < 0 || base + phEntSize > buffer.size) break
                val pType = buffer.getU32(base, le)
                val pFlags = buffer.getU32(base + 4, le)
                val pOff = buffer.getU64(base + 8, le)
                val pVaddr = buffer.getU64(base + 16, le)
                val pFilesz = buffer.getU64(base + 32, le)
                val pMemsz = buffer.getU64(base + 40, le)
                val pAlign = if (phEntSize >= 56) buffer.getU64(base + 48, le) else 0L
                segments.add(ElfSegment(phTypeName(pType), phFlagsStr(pFlags), pOff, pVaddr, pFilesz, pMemsz, pAlign))
            }
        }

        // Android 15 16 KB page alignment & PT_GNU_RELRO compatibility audit
        val loadSegs = segments.filter { it.type == "PT_LOAD" }
        val has16KbPageCompat = loadSegs.isEmpty() || loadSegs.all { it.align == 0L || it.align >= 0x4000L }
        var relroOverlapWarning = false
        val relroSeg = segments.firstOrNull { it.type == "PT_GNU_RELRO" }
        if (relroSeg != null && loadSegs.size >= 2) {
            val relroEndPage = (relroSeg.vaddr + relroSeg.memsz) and -0x4000L
            for (seg in loadSegs) {
                if (seg.flags.contains("X")) {
                    val segEndPage = (seg.vaddr + seg.memsz) and -0x4000L
                    if (segEndPage == (relroSeg.vaddr and -0x4000L) && (seg.vaddr + seg.memsz) < relroSeg.vaddr + relroSeg.memsz && relroEndPage >= segEndPage) {
                        relroOverlapWarning = true
                    }
                }
            }
        }

        // Section Headers
        data class RawSh(
            val nameIdx: Int,
            val type: Int,
            val flags: Long,
            val addr: Long,
            val offset: Long,
            val size: Long,
            val link: Int,
            val info: Int,
            val entSize: Long
        )

        val rawSections = ArrayList<RawSh>()
        if (shOff > 0 && shNum > 0 && shEntSize > 0) {
            for (i in 0 until shNum) {
                val base = (shOff + i.toLong() * shEntSize).toInt()
                if (base < 0 || base + shEntSize > buffer.size) break
                rawSections.add(
                    RawSh(
                        nameIdx = buffer.getU32(base, le),
                        type = buffer.getU32(base + 4, le),
                        flags = buffer.getU64(base + 8, le),
                        addr = buffer.getU64(base + 16, le),
                        offset = buffer.getU64(base + 24, le),
                        size = buffer.getU64(base + 32, le),
                        link = buffer.getU32(base + 40, le),
                        info = buffer.getU32(base + 44, le),
                        entSize = buffer.getU64(base + 56, le)
                    )
                )
            }
        }

        val shStrSection = rawSections.getOrNull(shStrNdx)
        val sections = rawSections.map { sh ->
            val sName = if (shStrSection != null) {
                readCString(buffer, (shStrSection.offset + sh.nameIdx).toInt())
            } else ""
            ElfSection(
                name = sName.ifEmpty { "(null)" },
                type = shTypeName(sh.type),
                flags = shFlagsStr(sh.flags),
                addr = sh.addr,
                offset = sh.offset,
                size = sh.size
            )
        }

        // DT_NEEDED
        val neededLibs = ArrayList<String>()
        val dynIdx = sections.indexOfFirst { it.name == ".dynamic" }
        if (dynIdx >= 0) {
            val dynSh = rawSections[dynIdx]
            val strSh = rawSections.getOrNull(dynSh.link)
            if (strSh != null) {
                val entSize = 16
                val count = (dynSh.size / entSize).toInt()
                for (i in 0 until count) {
                    val b = (dynSh.offset + i.toLong() * entSize).toInt()
                    if (b < 0 || b + entSize > buffer.size) break
                    val tag = buffer.getU64(b, le)
                    val valOrPtr = buffer.getU64(b + 8, le)
                    if (tag == 0L) break
                    if (tag == 1L) {
                        val libName = readCString(buffer, (strSh.offset + valOrPtr).toInt())
                        if (libName.isNotEmpty()) neededLibs.add(libName)
                    }
                }
            }
        }

        // Symbols (.symtab and .dynsym)
        onProgress?.invoke("Reading symbols & imports...")
        val funcMap = LinkedHashMap<Long, ElfFunction>()
        val imports = ArrayList<ElfImport>()
        val dynsymNamesByIdx = HashMap<Int, String>()
        val cppClasses = HashSet<String>()

        for (sh in rawSections) {
            if (sh.type != 2 && sh.type != 11) continue
            val strSh = rawSections.getOrNull(sh.link) ?: continue
            val entSize = if (sh.entSize > 0) sh.entSize.toInt() else 24
            val count = (sh.size / entSize).toInt()
            val isDynsym = sh.type == 11

            for (symIdx in 0 until count) {
                val base = (sh.offset + symIdx.toLong() * entSize).toInt()
                if (base < 0 || base + entSize > buffer.size) break
                val stName = buffer.getU32(base, le)
                val stInfo = buffer.getU8(base + 4)
                val stShndx = buffer.getU16(base + 6, le)
                val stValue = buffer.getU64(base + 8, le)
                val stSize = buffer.getU64(base + 16, le)

                val name = readCString(buffer, (strSh.offset + stName).toInt())
                if (isDynsym && name.isNotEmpty()) dynsymNamesByIdx[symIdx] = name
                if (name.isEmpty()) continue

                if (name.startsWith("_Z") || name.startsWith("_R")) {
                    val dem = CppDemangler.demangle(name)
                    val sep = dem.indexOf("::")
                    if (sep > 0) {
                        val cls = dem.substring(0, sep).substringAfterLast(' ')
                        if (cls.isNotEmpty()) cppClasses.add(cls)
                    }
                }

                val symType = stInfo and 0xF
                if (stShndx == 0 && isDynsym) {
                    val typeLabel = when (symType) {
                        2 -> "FUNC"
                        1 -> "OBJECT"
                        else -> "IMPORT"
                    }
                    imports.add(ElfImport(name = name, addr = stValue, type = typeLabel))
                } else if (symType == 2 && stValue > 0) {
                    funcMap[stValue] = ElfFunction(
                        addr = stValue,
                        size = if (stSize > 0) stSize else 16L,
                        rawName = name,
                        isPlt = false,
                        isNamed = true
                    )
                }
            }
        }

        // PT_DYNAMIC Program Header fallback (critical when e_shnum == 0 / section headers stripped!)
        val sectionHeadersStripped = rawSections.isEmpty()
        var dtRelrVaddr = 0L
        var dtRelrSize = 0L
        val ptDynamic = segments.firstOrNull { it.type == "PT_DYNAMIC" }
        if (ptDynamic != null) {
            var dtStrtab = 0L
            var dtSymtab = 0L
            var dtSyment = 24L
            var dtHash = 0L
            var dtGnuHash = 0L
            val dtNeededOffsets = ArrayList<Long>()
            val dynOff = ptDynamic.offset.toInt()
            val dynCount = (ptDynamic.filesz / 16L).toInt().coerceAtMost(4096)
            for (i in 0 until dynCount) {
                val b = dynOff + i * 16
                if (b < 0 || b + 16 > buffer.size) break
                val tag = buffer.getU64(b, le)
                val v = buffer.getU64(b + 8, le)
                if (tag == 0L) break
                when (tag) {
                    1L -> dtNeededOffsets.add(v)
                    4L -> dtHash = v
                    5L -> dtStrtab = v
                    6L -> dtSymtab = v
                    11L -> if (v > 0L) dtSyment = v
                    35L -> dtRelrSize = v
                    36L -> dtRelrVaddr = v
                    0x6ffffef5L -> dtGnuHash = v
                }
            }
            val strtabFileOff = vaddrToSegOffset(segments, dtStrtab)
            if (neededLibs.isEmpty() && strtabFileOff != null) {
                for (off in dtNeededOffsets) {
                    val libName = readCString(buffer, strtabFileOff + off.toInt())
                    if (libName.isNotEmpty()) neededLibs.add(libName)
                }
            }
            if ((sectionHeadersStripped || dynsymNamesByIdx.isEmpty()) && dtSymtab > 0L && strtabFileOff != null) {
                val symtabFileOff = vaddrToSegOffset(segments, dtSymtab)
                if (symtabFileOff != null) {
                    val symCount = estimateDynSymCount(buffer, segments, dtHash, dtGnuHash, le)
                        .coerceIn(0, 200_000)
                    val entSize = dtSyment.toInt().coerceAtLeast(24)
                    for (symIdx in 0 until symCount) {
                        val base = symtabFileOff + symIdx * entSize
                        if (base < 0 || base + entSize > buffer.size) break
                        val stName = buffer.getU32(base, le)
                        val stInfo = buffer.getU8(base + 4)
                        val stShndx = buffer.getU16(base + 6, le)
                        val stValue = buffer.getU64(base + 8, le)
                        val stSize = buffer.getU64(base + 16, le)
                        val name = readCString(buffer, strtabFileOff + stName)
                        if (name.isEmpty()) continue
                        dynsymNamesByIdx[symIdx] = name
                        if (name.startsWith("_Z") || name.startsWith("_R")) {
                            val dem = CppDemangler.demangle(name)
                            val sep = dem.indexOf("::")
                            if (sep > 0) {
                                val cls = dem.substring(0, sep).substringAfterLast(' ')
                                if (cls.isNotEmpty()) cppClasses.add(cls)
                            }
                        }
                        val symType = stInfo and 0xF
                        if (stShndx == 0) {
                            val typeLabel = when (symType) { 2 -> "FUNC"; 1 -> "OBJECT"; else -> "IMPORT" }
                            imports.add(ElfImport(name = name, addr = stValue, type = typeLabel))
                        } else if (symType == 2 && stValue > 0 && !funcMap.containsKey(stValue)) {
                            funcMap[stValue] = ElfFunction(stValue, if (stSize > 0) stSize else 16L, name, isPlt = false, isNamed = true)
                        }
                    }
                }
            }
        }

        // Count Android RELR packed relocations (.relr.dyn / DT_RELR)
        val relrCount = countRelrEntries(buffer, sections, segments, dtRelrVaddr, dtRelrSize, le)

        // Resolve .plt stubs via .rela.plt
        val pltIdx = sections.indexOfFirst { it.name == ".plt" }
        val relaPltIdx = sections.indexOfFirst { it.name == ".rela.plt" || it.name == ".rel.plt" }
        if (pltIdx >= 0 && relaPltIdx >= 0) {
            val pltSec = sections[pltIdx]
            val relaSh = rawSections[relaPltIdx]
            val isRela = sections[relaPltIdx].name.startsWith(".rela")
            val entSize = if (relaSh.entSize > 0) relaSh.entSize.toInt() else (if (isRela) 24 else 16)
            val count = (relaSh.size / entSize).toInt()
            val headerSize = 32L
            val stubSize = 16L
            for (i in 0 until count) {
                val base = (relaSh.offset + i.toLong() * entSize).toInt()
                if (base < 0 || base + entSize > buffer.size) break
                val rInfo = buffer.getU64(base + 8, le)
                val symIdx = (rInfo ushr 32).toInt()
                val symName = dynsymNamesByIdx[symIdx] ?: continue
                val stubAddr = pltSec.addr + headerSize + i.toLong() * stubSize
                if (stubAddr < pltSec.addr + pltSec.size) {
                    funcMap[stubAddr] = ElfFunction(
                        addr = stubAddr,
                        size = stubSize,
                        rawName = "${symName}@plt",
                        isPlt = true,
                        isNamed = true
                    )
                }
            }
        }

        // Build ZERO-CAP executable CodeRegions covering 100% of .text, .plt, and executable sections
        val execSections = sections
            .filter { (it.name == ".text" || it.name == ".plt" || it.flags.contains("X")) && it.size >= 4 && it.type != "NOBITS" }
            .sortedBy { it.addr }

        val codeRegions = ArrayList<CodeRegion>()
        var runningInsnStart = 0
        var totalCodeBytes = 0L
        if (execSections.isNotEmpty()) {
            for (sec in execSections) {
                val off = sec.offset.toInt()
                if (off < 0 || off >= buffer.size) continue
                val avail = minOf(sec.size.toInt(), buffer.size - off) and -4
                if (avail < 4) continue
                codeRegions.add(CodeRegion(sec.name, sec.addr, off, avail, runningInsnStart))
                runningInsnStart += (avail ushr 2)
                totalCodeBytes += avail.toLong()
            }
        } else {
            for (seg in segments.filter { it.type == "PT_LOAD" && it.flags.contains("X") }.sortedBy { it.vaddr }) {
                val off = seg.offset.toInt()
                if (off < 0 || off >= buffer.size) continue
                val avail = minOf(seg.filesz.toInt(), buffer.size - off) and -4
                if (avail < 4) continue
                codeRegions.add(CodeRegion("PT_LOAD_X", seg.vaddr, off, avail, runningInsnStart))
                runningInsnStart += (avail ushr 2)
                totalCodeBytes += avail.toLong()
            }
        }
        val totalInsnCount = runningInsnStart
        val isLargeBinary = totalCodeBytes > LARGE_CODE_THRESHOLD_BYTES

        // Extract printable ASCII strings in 64 KB chunks
        onProgress?.invoke("Scanning ASCII strings...")
        val strings = ArrayList<ElfString>()
        val stringsByAddr = HashMap<Long, ElfString>()
        val maxStrings = if (isLargeBinary) MAX_STRINGS_LARGE else MAX_STRINGS_SMALL
        val strTargetSections = sections.filter {
            it.name.startsWith(".rodata") || it.name == ".cstring" || it.name == ".data.rel.ro" || it.name == ".data"
        }.sortedBy {
            when {
                it.name.startsWith(".rodata") -> 0
                it.name == ".cstring" -> 1
                it.name == ".data.rel.ro" -> 2
                else -> 3
            }
        }
        val scanRanges = if (strTargetSections.isNotEmpty()) {
            strTargetSections.map { Triple(it.name, it.offset.toInt(), it.size.toInt()) to it.addr }
        } else {
            segments.filter { it.type == "PT_LOAD" && !it.flags.contains("X") }.ifEmpty {
                segments.filter { it.type == "PT_LOAD" }
            }.map {
                Triple("LOAD", it.offset.toInt(), it.filesz.toInt()) to it.vaddr
            }
        }
        for ((range, baseVaddr) in scanRanges) {
            if (strings.size >= maxStrings) break
            val (secName, startOff, len) = range
            extractStringsInRange(buffer, startOff, len, baseVaddr, secName, maxStrings, strings, stringsByAddr)
        }

        val nonPltExecRegions = codeRegions.filter { it.name != ".plt" }.ifEmpty { codeRegions }
        val textStart = nonPltExecRegions.minOfOrNull { it.vaddr } ?: 0L
        val textEnd = nonPltExecRegions.maxOfOrNull { it.endAddr } ?: 0L

        if (entryPoint in textStart until textEnd && !funcMap.containsKey(entryPoint)) {
            funcMap[entryPoint] = ElfFunction(entryPoint, 16L, "_start", isNamed = true)
        }

        // Parse PT_GNU_EH_FRAME (.eh_frame_hdr) binary search table for 95-99% accurate stripped function starts
        onProgress?.invoke("Parsing .eh_frame_hdr unwind tables...")
        val ehFrameStarts = parseEhFrameHdrStarts(buffer, segments, sections, textStart, textEnd, le)
        val ehFrameFuncCount = ehFrameStarts.size
        if (!isLargeBinary) {
            for (addr in ehFrameStarts) {
                if (!funcMap.containsKey(addr)) {
                    funcMap[addr] = ElfFunction(addr, 16L, "sub_${addr.toString(16).uppercase()}")
                }
            }
        }

        // Branch/Function/Xref scan: two tailored paths so huge 100+ MB libil2cpp.so stays fast & OOM-free
        val finalFunctions: ArrayList<ElfFunction>
        val xrefsTo: Map<Long, List<XrefEntry>>
        val xrefsPrecomputed: Boolean

        if (isLargeBinary) {
            // FAST LOW-MEMORY PATH FOR 100+ MB BINARIES (e.g. Unity libil2cpp.so)
            // Uses a primitive LongArray (8 bytes per function start) with in-place dedup compaction
            // so 1M+ duplicate BL call sites never exhaust the cap before reaching the end of il2cpp.
            onProgress?.invoke("Fast-scanning ${totalInsnCount / 1_000_000}M ARM64 instructions...")
            var discoveredCap = 131072
            var discovered = LongArray(discoveredCap)
            var discoveredLen = 0

            fun compactDiscovered() {
                if (discoveredLen <= 1) return
                Arrays.sort(discovered, 0, discoveredLen)
                var w = 1
                var prev = discovered[0]
                for (i in 1 until discoveredLen) {
                    val v = discovered[i]
                    if (v != prev) {
                        discovered[w++] = v
                        prev = v
                    }
                }
                discoveredLen = w
            }

            fun pushFuncAddr(a: Long) {
                if (discoveredLen == discoveredCap) {
                    compactDiscovered()
                    if (discoveredLen >= discoveredCap * 3 / 4) {
                        if (discoveredCap >= MAX_AUTO_FUNCS_LARGE) return
                        val newCap = minOf(MAX_AUTO_FUNCS_LARGE, discoveredCap * 2)
                        discovered = Arrays.copyOf(discovered, newCap)
                        discoveredCap = newCap
                    }
                }
                if (discoveredLen < discoveredCap) {
                    discovered[discoveredLen++] = a
                }
            }

            // Seed exact .eh_frame_hdr function boundaries first (super fast, zero guesswork)
            for (ehAddr in ehFrameStarts) {
                pushFuncAddr(ehAddr)
            }

            val chunk = ByteArray(65536) // 16384 instructions per chunk
            for (region in codeRegions) {
                val isPltRegion = region.name == ".plt"
                var localOff = 0
                var prevWasRet = false
                var maxActiveBranch = 0L

                while (localOff < region.byteSize) {
                    val toRead = minOf(chunk.size, region.byteSize - localOff) and -4
                    if (toRead < 4) break
                    val n = buffer.readChunk(region.fileOffset + localOff, chunk, toRead)
                    val insns = n ushr 2
                    var addr = region.vaddr + localOff.toLong()
                    var bi = 0

                    for (k in 0 until insns) {
                        val raw = if (le) {
                            (chunk[bi].toInt() and 0xFF) or
                                ((chunk[bi + 1].toInt() and 0xFF) shl 8) or
                                ((chunk[bi + 2].toInt() and 0xFF) shl 16) or
                                ((chunk[bi + 3].toInt() and 0xFF) shl 24)
                        } else {
                            ((chunk[bi].toInt() and 0xFF) shl 24) or
                                ((chunk[bi + 1].toInt() and 0xFF) shl 16) or
                                ((chunk[bi + 2].toInt() and 0xFF) shl 8) or
                                (chunk[bi + 3].toInt() and 0xFF)
                        }
                        val u = raw.toLong() and 0xFFFFFFFFL
                        var isRet = false
                        val op26 = (raw ushr 26) and 0x3F

                        if (op26 == 0b100101) { // BL
                            val target = addr + (signExtend(u and 0x03FFFFFFL, 26) shl 2)
                            if (target in textStart until textEnd) {
                                pushFuncAddr(target)
                            }
                        } else if (op26 == 0b000101) { // B
                            val target = addr + (signExtend(u and 0x03FFFFFFL, 26) shl 2)
                            if (target > addr && target < region.endAddr && target > maxActiveBranch) {
                                maxActiveBranch = target
                            }
                        } else if ((raw and 0xFF000010.toInt()) == 0x54000000 || ((raw ushr 25) and 0x3F) == 0b011010) {
                            val target = addr + (signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2)
                            if (target > addr && target < region.endAddr && target > maxActiveBranch) {
                                maxActiveBranch = target
                            }
                        } else if (((raw ushr 25) and 0x3F) == 0b011011) {
                            val target = addr + (signExtend((u ushr 5) and 0x3FFFL, 14) shl 2)
                            if (target > addr && target < region.endAddr && target > maxActiveBranch) {
                                maxActiveBranch = target
                            }
                        } else if ((raw and 0xFFFFFC1F.toInt()) == 0xD65F0000.toInt() ||
                            raw == 0xD65F0BFF.toInt() || raw == 0xD65F0FFF.toInt()
                        ) {
                            isRet = true
                        } else if (!isPltRegion && (raw == 0xD503233F.toInt() || raw == 0xD503237F.toInt() ||
                                raw == 0xD503245F.toInt() || raw == 0xD50324DF.toInt())
                        ) {
                            if (addr > maxActiveBranch) {
                                pushFuncAddr(addr)
                                maxActiveBranch = addr
                            }
                        } else if (!isPltRegion && ((raw ushr 27) and 0x7) == 0b101 && ((raw ushr 25) and 1) == 0 && ((raw ushr 22) and 1) == 0) {
                            val mode = (raw ushr 23) and 3
                            val rn = (raw ushr 5) and 0x1F
                            val rt = raw and 0x1F
                            val rt2 = (raw ushr 10) and 0x1F
                            val imm7 = signExtend((u ushr 15) and 0x7FL, 7)
                            if (rn == 31 && mode == 3 && imm7 < 0 && ((rt == 29 && rt2 == 30) || rt == 30)) {
                                pushFuncAddr(addr)
                                maxActiveBranch = addr
                            }
                        } else if (!isPltRegion && (raw and 0xFFE00FFF.toInt()) == 0xF8000FFE.toInt() && ((raw ushr 20) and 1) != 0) {
                            // STR X30, [SP, #-imm]! leaf/thin-frame prologue
                            if (addr > maxActiveBranch) {
                                pushFuncAddr(addr)
                                maxActiveBranch = addr
                            }
                        }

                        if (!isPltRegion && prevWasRet && !isRet && raw != 0 && raw != 0xD503201F.toInt()) {
                            if (addr > maxActiveBranch) {
                                pushFuncAddr(addr)
                                maxActiveBranch = addr
                            }
                        }

                        prevWasRet = isRet
                        bi += 4
                        addr += 4L
                    }
                    localOff += toRead
                }
            }

            onProgress?.invoke("Sorting discovered functions...")
            // Merge symbol map + sorted unique primitive addresses
            Arrays.sort(discovered, 0, discoveredLen)
            var lastPushed = -1L
            for (i in 0 until discoveredLen) {
                val a = discovered[i]
                if (a == lastPushed) continue
                lastPushed = a
                if (!funcMap.containsKey(a)) {
                    funcMap[a] = ElfFunction(a, 16L, "sub_${a.toString(16).uppercase()}")
                }
            }

            val sortedAddrs = funcMap.keys.sorted()
            finalFunctions = ArrayList(sortedAddrs.size)
            for (idx in sortedAddrs.indices) {
                val addr = sortedAddrs[idx]
                val f = funcMap[addr]!!
                val region = codeRegions.firstOrNull { addr >= it.vaddr && addr < it.endAddr }
                val nextAddr = if (idx + 1 < sortedAddrs.size) sortedAddrs[idx + 1] else (region?.endAddr ?: (addr + f.size))
                val computedSize = if (!f.isPlt && region != null && nextAddr > addr) {
                    maxOf(4L, minOf(nextAddr, region.endAddr) - addr)
                } else {
                    f.size
                }
                finalFunctions.add(f.copy(size = computedSize))
            }
            xrefsTo = emptyMap()
            xrefsPrecomputed = false
        } else {
            // FULL PRECOMPUTED XREF PATH FOR SMALL / MEDIUM BINARIES (<= 8 MB code)
            onProgress?.invoke("Indexing functions & xrefs...")
            val branchTargets = HashSet<Long>()
            val rawXrefs = ArrayList<Triple<Long, Long, String>>()
            val strRefAddrs = HashSet<Long>()
            val adrpRegs = LongArray(32)
            val adrpValid = BooleanArray(32)
            val chunk = ByteArray(65536)

            for (region in codeRegions) {
                val isPltRegion = region.name == ".plt"
                adrpValid.fill(false)
                var localOff = 0
                var prevWasRet = false
                var maxActiveBranchTarget = 0L

                while (localOff < region.byteSize) {
                    val toRead = minOf(chunk.size, region.byteSize - localOff) and -4
                    if (toRead < 4) break
                    val n = buffer.readChunk(region.fileOffset + localOff, chunk, toRead)
                    val insns = n ushr 2
                    var addr = region.vaddr + localOff.toLong()
                    var bi = 0

                    for (k in 0 until insns) {
                        val raw = if (le) {
                            (chunk[bi].toInt() and 0xFF) or
                                ((chunk[bi + 1].toInt() and 0xFF) shl 8) or
                                ((chunk[bi + 2].toInt() and 0xFF) shl 16) or
                                ((chunk[bi + 3].toInt() and 0xFF) shl 24)
                        } else {
                            ((chunk[bi].toInt() and 0xFF) shl 24) or
                                ((chunk[bi + 1].toInt() and 0xFF) shl 16) or
                                ((chunk[bi + 2].toInt() and 0xFF) shl 8) or
                                (chunk[bi + 3].toInt() and 0xFF)
                        }
                        val u = raw.toLong() and 0xFFFFFFFFL
                        var isRet = false

                        val op26 = (raw ushr 26) and 0x3F
                        if (op26 == 0b000101 || op26 == 0b100101) {
                            val isBl = op26 == 0b100101
                            val imm26 = signExtend(u and 0x03FFFFFFL, 26) shl 2
                            val target = addr + imm26
                            if (isBl) {
                                if (target in textStart until textEnd && !funcMap.containsKey(target)) {
                                    funcMap[target] = ElfFunction(target, 16L, "sub_${target.toString(16).uppercase()}")
                                }
                                // BL clobbers caller-saved X0..X18, preserves callee-saved X19..X28
                                for (r in 0..18) adrpValid[r] = false
                                rawXrefs.add(Triple(addr, target, "CALL"))
                            } else {
                                branchTargets.add(target)
                                if (target > addr && target < region.endAddr && target > maxActiveBranchTarget) {
                                    maxActiveBranchTarget = target
                                }
                                rawXrefs.add(Triple(addr, target, "JUMP"))
                            }
                        } else if ((raw and 0xFF000010.toInt()) == 0x54000000) {
                            val target = addr + (signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2)
                            branchTargets.add(target)
                            if (target > addr && target < region.endAddr && target > maxActiveBranchTarget) {
                                maxActiveBranchTarget = target
                            }
                            rawXrefs.add(Triple(addr, target, "JUMP"))
                        } else if (((raw ushr 25) and 0x3F) == 0b011010) {
                            val target = addr + (signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2)
                            branchTargets.add(target)
                            if (target > addr && target < region.endAddr && target > maxActiveBranchTarget) {
                                maxActiveBranchTarget = target
                            }
                            rawXrefs.add(Triple(addr, target, "JUMP"))
                        } else if (((raw ushr 25) and 0x3F) == 0b011011) {
                            val target = addr + (signExtend((u ushr 5) and 0x3FFFL, 14) shl 2)
                            branchTargets.add(target)
                            if (target > addr && target < region.endAddr && target > maxActiveBranchTarget) {
                                maxActiveBranchTarget = target
                            }
                            rawXrefs.add(Triple(addr, target, "JUMP"))
                        } else if ((raw and 0x1F000000) == 0x10000000) {
                            val isAdrp = (raw ushr 31) != 0
                            val immlo = (u ushr 29) and 3L
                            val immhi = (u ushr 5) and 0x7FFFFL
                            val imm21 = signExtend((immhi shl 2) or immlo, 21)
                            val rd = raw and 0x1F
                            val target = if (isAdrp) (addr and -4096L) + (imm21 shl 12) else addr + imm21
                            if (isAdrp) {
                                adrpRegs[rd] = target
                                adrpValid[rd] = true
                            } else {
                                adrpValid[rd] = false
                                if (stringsByAddr.containsKey(target)) {
                                    strRefAddrs.add(addr)
                                    rawXrefs.add(Triple(addr, target, "STR"))
                                }
                            }
                        } else if (((raw ushr 24) and 0x1F) == 0b10001) {
                            val is64BitInsn = (raw ushr 31) != 0
                            val isSub = ((raw ushr 30) and 1) != 0
                            val setFlags = ((raw ushr 29) and 1) != 0
                            val rn = (raw ushr 5) and 0x1F
                            val rd = raw and 0x1F
                            if (!isSub && !setFlags && is64BitInsn && adrpValid[rn]) {
                                val shift = ((raw ushr 22) and 1) * 12
                                val imm = (((raw ushr 10) and 0xFFF).toLong()) shl shift
                                val full = adrpRegs[rn] + imm
                                if (stringsByAddr.containsKey(full)) {
                                    strRefAddrs.add(addr)
                                    rawXrefs.add(Triple(addr, full, "STR"))
                                }
                            }
                            adrpValid[rd] = false
                        } else if (((raw ushr 24) and 0x3B) == 0x39 && ((raw ushr 26) and 1) == 0) {
                            val size = (raw ushr 30) and 3
                            val opc = (raw ushr 22) and 3
                            val isLoad = (opc and 1) != 0 || opc >= 2
                            val rn = (raw ushr 5) and 0x1F
                            val rt = raw and 0x1F
                            if (isLoad && adrpValid[rn]) {
                                val byteOff = (((raw ushr 10) and 0xFFF).toLong()) shl size
                                val full = adrpRegs[rn] + byteOff
                                if (stringsByAddr.containsKey(full)) {
                                    strRefAddrs.add(addr)
                                    rawXrefs.add(Triple(addr, full, "STR"))
                                }
                            }
                            if (isLoad) adrpValid[rt] = false
                        } else if ((raw and 0xFFFFFC1F.toInt()) == 0xD65F0000.toInt() ||
                            raw == 0xD65F0BFF.toInt() || raw == 0xD65F0FFF.toInt()
                        ) {
                            isRet = true
                            adrpValid.fill(false)
                        } else if (!isPltRegion && (raw == 0xD503233F.toInt() || raw == 0xD503237F.toInt() ||
                                raw == 0xD503245F.toInt() || raw == 0xD50324DF.toInt())
                        ) {
                            val insideBranch = addr <= maxActiveBranchTarget || branchTargets.contains(addr)
                            if (!insideBranch && !funcMap.containsKey(addr)) {
                                funcMap[addr] = ElfFunction(addr, 16L, "sub_${addr.toString(16).uppercase()}")
                                maxActiveBranchTarget = addr
                            }
                        } else if (!isPltRegion && ((raw ushr 27) and 0x7) == 0b101 && ((raw ushr 25) and 1) == 0 && ((raw ushr 22) and 1) == 0) {
                            val mode = (raw ushr 23) and 3
                            val rn = (raw ushr 5) and 0x1F
                            val rt = raw and 0x1F
                            val rt2 = (raw ushr 10) and 0x1F
                            val imm7 = signExtend((u ushr 15) and 0x7FL, 7)
                            if (rn == 31 && mode == 3 && imm7 < 0 && ((rt == 29 && rt2 == 30) || rt == 30)) {
                                val prevAddr = addr - 4L
                                if (!funcMap.containsKey(addr) && !funcMap.containsKey(prevAddr)) {
                                    funcMap[addr] = ElfFunction(addr, 16L, "sub_${addr.toString(16).uppercase()}")
                                }
                                maxActiveBranchTarget = addr
                            }
                        }

                        if (!isPltRegion && prevWasRet && !isRet && raw != 0 && raw != 0xD503201F.toInt()) {
                            val insideBranch = addr <= maxActiveBranchTarget || branchTargets.contains(addr)
                            if (!insideBranch && !funcMap.containsKey(addr)) {
                                funcMap[addr] = ElfFunction(addr, 16L, "sub_${addr.toString(16).uppercase()}")
                                maxActiveBranchTarget = addr
                            }
                        }

                        prevWasRet = isRet
                        bi += 4
                        addr += 4L
                    }
                    localOff += toRead
                }
            }

            val sortedAddrs = funcMap.keys.sorted()
            finalFunctions = ArrayList(sortedAddrs.size)
            val sortedStrRefs = strRefAddrs.sorted()

            for (idx in sortedAddrs.indices) {
                val addr = sortedAddrs[idx]
                val f = funcMap[addr]!!
                val region = codeRegions.firstOrNull { addr >= it.vaddr && addr < it.endAddr }
                val nextAddr = if (idx + 1 < sortedAddrs.size) sortedAddrs[idx + 1] else (region?.endAddr ?: (addr + f.size))
                var computedSize = f.size
                var hasStr = false

                if (!f.isPlt && region != null && nextAddr > addr) {
                    val boundedNext = minOf(nextAddr, region.endAddr)
                    var endScan = boundedNext
                    while (endScan - 4L > addr) {
                        val fileOff = region.fileOffset + (endScan - 4L - region.vaddr).toInt()
                        val word = buffer.getU32(fileOff, le)
                        if (word == 0) endScan -= 4L else break
                    }
                    computedSize = maxOf(4L, endScan - addr)
                    hasStr = hasAnyInRange(sortedStrRefs, addr, addr + computedSize)
                }
                finalFunctions.add(f.copy(size = computedSize, hasStrRef = hasStr))
            }

            val xrefsMap = HashMap<Long, MutableList<XrefEntry>>(rawXrefs.size / 2 + 16)
            val sortedFuncStarts = finalFunctions.map { it.addr to it.rawName }
            for ((fromAddr, toAddr, kind) in rawXrefs) {
                val fromFunc = findContainingFuncName(sortedFuncStarts, fromAddr)
                xrefsMap.getOrPut(toAddr) { ArrayList(2) }
                    .add(XrefEntry(fromAddr = fromAddr, toAddr = toAddr, type = kind, fromFunc = fromFunc))
            }
            xrefsTo = xrefsMap
            xrefsPrecomputed = true
        }

        val funcByAddr = HashMap<Long, ElfFunction>(finalFunctions.size)
        for (f in finalFunctions) funcByAddr[f.addr] = f

        // Detect Flutter/Dart AOT snapshots & Go .gopclntab binaries
        val isFlutterDartAot = finalFunctions.any {
            it.rawName == "_kDartIsolateSnapshotInstructions" || it.rawName == "_kDartVmSnapshotInstructions"
        } || (fileName.equals("libapp.so", ignoreCase = true) && strings.any {
            it.value.contains("package:flutter") || it.value.contains("dart:core")
        })
        val goFuncCount = detectGoPclntabFuncCount(buffer, sections, le)

        val elapsed = maxOf(1L, System.currentTimeMillis() - startMs)
        return LoadedBinary(
            fileName = fileName,
            sha256 = sha256,
            buffer = buffer,
            is64Bit = true,
            isLittleEndian = le,
            arch = Arch.ARM64,
            machineName = machineName,
            elfType = elfType,
            entryPoint = entryPoint,
            neededLibs = neededLibs,
            segments = segments,
            sections = sections,
            codeRegions = codeRegions,
            totalInsnCount = totalInsnCount,
            functions = finalFunctions,
            funcByAddr = funcByAddr,
            strings = strings,
            stringsByAddr = stringsByAddr,
            imports = imports,
            xrefsTo = xrefsTo,
            xrefsPrecomputed = xrefsPrecomputed,
            cppClassCount = cppClasses.size,
            analysisMs = elapsed,
            ehFrameFuncCount = ehFrameFuncCount,
            relrCount = relrCount,
            isFlutterDartAot = isFlutterDartAot,
            goFuncCount = goFuncCount,
            sectionHeadersStripped = sectionHeadersStripped,
            has16KbPageCompat = has16KbPageCompat,
            relroOverlapWarning = relroOverlapWarning,
            isZeroCopyMapped = isZeroCopyMapped
        )
    }

    private fun vaddrToSegOffset(segments: List<ElfSegment>, vaddr: Long): Int? {
        if (vaddr <= 0L) return null
        for (seg in segments) {
            if (seg.type == "PT_LOAD" && vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.filesz) {
                val rawOff = seg.offset + (vaddr - seg.vaddr)
                if (rawOff in 0L..Int.MAX_VALUE.toLong()) return rawOff.toInt()
            }
        }
        return null
    }

    private fun estimateDynSymCount(
        buffer: BinaryBuffer,
        segments: List<ElfSegment>,
        dtHash: Long,
        dtGnuHash: Long,
        le: Boolean
    ): Int {
        // SysV DT_HASH: [nbucket:u32][nchain:u32] -> nchain == exact dynsym count
        vaddrToSegOffset(segments, dtHash)?.let { off ->
            if (off + 8 <= buffer.size) {
                val nchain = buffer.getU32(off + 4, le)
                if (nchain in 1..250_000) return nchain
            }
        }
        // DT_GNU_HASH: [nbuckets:u32][symoffset:u32][bloom_size:u32][bloom_shift:u32]
        vaddrToSegOffset(segments, dtGnuHash)?.let { off ->
            if (off + 16 <= buffer.size) {
                val nbuckets = buffer.getU32(off, le)
                val symoffset = buffer.getU32(off + 4, le)
                val bloomSize = buffer.getU32(off + 8, le)
                if (nbuckets in 1..100_000 && bloomSize in 1..100_000) {
                    val bucketsOff = off + 16 + bloomSize * 8
                    var maxSym = symoffset
                    for (i in 0 until nbuckets) {
                        val bo = bucketsOff + i * 4
                        if (bo + 4 > buffer.size) break
                        val idx = buffer.getU32(bo, le)
                        if (idx > maxSym) maxSym = idx
                    }
                    val chainsOff = bucketsOff + nbuckets * 4
                    var idx = maxSym
                    if (idx >= symoffset && chainsOff < buffer.size) {
                        var guard = 0
                        while (guard++ < 4096) {
                            val co = chainsOff + (idx - symoffset) * 4
                            if (co + 4 > buffer.size) break
                            val word = buffer.getU32(co, le)
                            idx++
                            if ((word and 1) != 0) break
                        }
                    }
                    return idx
                }
            }
        }
        return 0
    }

    /**
     * Parses ELF64 PT_GNU_EH_FRAME (.eh_frame_hdr) binary search table to extract exact stripped
     * function entry addresses with zero false positives.
     */
    private fun parseEhFrameHdrStarts(
        buffer: BinaryBuffer,
        segments: List<ElfSegment>,
        sections: List<ElfSection>,
        textStart: Long,
        textEnd: Long,
        le: Boolean
    ): LongArray {
        val ehSeg = segments.firstOrNull { it.type == "PT_GNU_EH_FRAME" }
        val ehSec = sections.firstOrNull { it.name == ".eh_frame_hdr" }
        val hdrOff = ehSeg?.offset?.toInt() ?: ehSec?.offset?.toInt() ?: return LongArray(0)
        val hdrVaddr = ehSeg?.vaddr ?: ehSec?.addr ?: return LongArray(0)
        if (hdrOff < 0 || hdrOff + 12 > buffer.size) return LongArray(0)

        val version = buffer.getU8(hdrOff)
        if (version != 1) return LongArray(0)
        val ehFramePtrEnc = buffer.getU8(hdrOff + 1)
        val fdeCountEnc = buffer.getU8(hdrOff + 2)
        val tableEnc = buffer.getU8(hdrOff + 3)

        var pos = hdrOff + 4
        fun skipEncoded(enc: Int): Long? {
            if (enc == 0xFF) return 0L
            return when (enc and 0x0F) {
                0x02 -> { val v = buffer.getU16(pos, le).toLong(); pos += 2; v }
                0x0A -> { val v = buffer.getU16(pos, le).toShort().toLong(); pos += 2; v }
                0x03 -> { val v = buffer.getU32Long(pos, le); pos += 4; v }
                0x0B -> { val v = buffer.getU32(pos, le).toLong(); pos += 4; v }
                0x04, 0x0C -> { val v = buffer.getU64(pos, le); pos += 8; v }
                else -> null
            }
        }

        skipEncoded(ehFramePtrEnc) ?: return LongArray(0)
        val rawCount = skipEncoded(fdeCountEnc) ?: return LongArray(0)
        if (rawCount <= 0L || rawCount > 400_000L) return LongArray(0)

        // Standard Linux/Android NDK format: DW_EH_PE_datarel (0x30) | DW_EH_PE_sdata4 (0x0B) = 0x3B
        val fmt = tableEnc and 0x0F
        val app = tableEnc and 0x70
        if (fmt != 0x0B && fmt != 0x03) return LongArray(0)
        val count = rawCount.toInt()
        val out = LongArray(count)
        var outLen = 0
        for (i in 0 until count) {
            val entryOff = pos + i * 8
            if (entryOff + 8 > buffer.size) break
            val initLoc = if (fmt == 0x0B) buffer.getU32(entryOff, le).toLong() else buffer.getU32Long(entryOff, le)
            val addr = when (app) {
                0x30 -> hdrVaddr + initLoc // DW_EH_PE_datarel
                0x10 -> (hdrVaddr + (entryOff - hdrOff)) + initLoc // DW_EH_PE_pcrel
                0x00 -> initLoc // DW_EH_PE_absptr
                else -> hdrVaddr + initLoc
            }
            if ((addr and 3L) == 0L && addr in textStart until textEnd) {
                out[outLen++] = addr
            }
        }
        return if (outLen == out.size) out else Arrays.copyOf(out, outLen)
    }

    private fun countRelrEntries(
        buffer: BinaryBuffer,
        sections: List<ElfSection>,
        segments: List<ElfSegment>,
        dtRelrVaddr: Long,
        dtRelrSize: Long,
        le: Boolean
    ): Int {
        val sec = sections.firstOrNull { it.name == ".relr.dyn" || it.type == "RELR" }
        val fileOff = sec?.offset?.toInt() ?: vaddrToSegOffset(segments, dtRelrVaddr) ?: return 0
        val byteLen = sec?.size?.toInt() ?: dtRelrSize.toInt()
        if (fileOff < 0 || byteLen < 8 || fileOff + byteLen > buffer.size) return 0
        val wordCount = (byteLen / 8).coerceAtMost(500_000)
        var relocCount = 0
        for (i in 0 until wordCount) {
            val entry = buffer.getU64(fileOff + i * 8, le)
            if ((entry and 1L) == 0L) {
                relocCount++
            } else {
                relocCount += java.lang.Long.bitCount(entry ushr 1)
            }
        }
        return relocCount
    }

    private fun detectGoPclntabFuncCount(
        buffer: BinaryBuffer,
        sections: List<ElfSection>,
        le: Boolean
    ): Int {
        val sec = sections.firstOrNull { it.name == ".gopclntab" } ?: return 0
        val off = sec.offset.toInt()
        if (off < 0 || off + 24 > buffer.size) return 0
        val magic = buffer.getU32Long(off, le)
        return when (magic) {
            0xFFFFFFF0L, 0xFFFFFFF1L -> buffer.getU64(off + 8, le).toInt().coerceIn(0, 500_000)
            0xFFFFFFFAL, 0xFFFFFFFBL -> buffer.getU32(off + 8, le).coerceIn(0, 500_000)
            else -> 0
        }
    }

    private fun hasAnyInRange(sorted: List<Long>, start: Long, endExclusive: Long): Boolean {
        if (sorted.isEmpty()) return false
        var lo = 0
        var hi = sorted.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val v = sorted[mid]
            if (v < start) lo = mid + 1
            else if (v >= endExclusive) hi = mid - 1
            else return true
        }
        return false
    }

    private fun signExtend(value: Long, bits: Int): Long {
        val shift = 64 - bits
        return (value shl shift) shr shift
    }

    private fun findContainingFuncName(funcs: List<Pair<Long, String>>, addr: Long): String {
        var lo = 0
        var hi = funcs.size - 1
        var best = "0x${addr.toString(16)}"
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            if (funcs[mid].first <= addr) {
                best = funcs[mid].second
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }
        return best
    }

    private fun extractStringsInRange(
        buffer: BinaryBuffer,
        startOff: Int,
        length: Int,
        baseVaddr: Long,
        sectionName: String,
        maxStrings: Int,
        out: MutableList<ElfString>,
        byAddr: MutableMap<Long, ElfString>
    ) {
        if (startOff < 0 || startOff >= buffer.size || length <= 0 || out.size >= maxStrings) return
        val end = minOf(buffer.size, startOff + length)
        val chunk = ByteArray(65536)
        val sb = StringBuilder(128)
        var strStart = -1
        var pos = startOff

        while (pos < end && out.size < maxStrings) {
            val n = buffer.readChunk(pos, chunk, minOf(chunk.size, end - pos))
            if (n <= 0) break
            for (k in 0 until n) {
                val i = pos + k
                val b = chunk[k].toInt() and 0xFF
                if (b in 0x20..0x7E) {
                    if (strStart == -1) strStart = i
                    if (sb.length < 240) sb.append(b.toChar())
                } else {
                    if (b == 0 && strStart != -1 && sb.length >= 4) {
                        val vaddr = baseVaddr + (strStart - startOff)
                        val s = ElfString(vaddr, strStart.toLong(), sb.toString(), sectionName)
                        out.add(s)
                        byAddr[vaddr] = s
                        if (out.size >= maxStrings) return
                    }
                    sb.setLength(0)
                    strStart = -1
                }
            }
            pos += n
        }
        if (strStart != -1 && sb.length >= 4 && out.size < maxStrings) {
            val vaddr = baseVaddr + (strStart - startOff)
            val s = ElfString(vaddr, strStart.toLong(), sb.toString(), sectionName)
            out.add(s)
            byAddr[vaddr] = s
        }
    }

    private fun readCString(buffer: BinaryBuffer, offset: Int): String {
        if (offset < 0 || offset >= buffer.size) return ""
        val sb = StringBuilder()
        var i = offset
        while (i < buffer.size && sb.length < 256) {
            val b = buffer.getU8(i)
            if (b == 0) break
            sb.append(if (b in 0x20..0x7E) b.toChar() else '.')
            i++
        }
        return sb.toString()
    }

    private fun phTypeName(t: Int): String = when (t) {
        0 -> "PT_NULL"
        1 -> "PT_LOAD"
        2 -> "PT_DYNAMIC"
        3 -> "PT_INTERP"
        4 -> "PT_NOTE"
        6 -> "PT_PHDR"
        7 -> "PT_TLS"
        0x6474e550 -> "PT_GNU_EH_FRAME"
        0x6474e551 -> "PT_GNU_STACK"
        0x6474e552 -> "PT_GNU_RELRO"
        else -> "0x${t.toString(16)}"
    }

    private fun phFlagsStr(f: Int): String {
        val sb = StringBuilder()
        sb.append(if ((f and 4) != 0) 'R' else '-')
        sb.append(if ((f and 2) != 0) 'W' else '-')
        sb.append(if ((f and 1) != 0) 'X' else '-')
        return sb.toString()
    }

    private fun shTypeName(t: Int): String = when (t) {
        0 -> "NULL"
        1 -> "PROGBITS"
        2 -> "SYMTAB"
        3 -> "STRTAB"
        4 -> "RELA"
        5 -> "HASH"
        6 -> "DYNAMIC"
        7 -> "NOTE"
        8 -> "NOBITS"
        9 -> "REL"
        11 -> "DYNSYM"
        14 -> "INIT_ARRAY"
        15 -> "FINI_ARRAY"
        19, 0x6fffff00 -> "RELR"
        else -> "0x${t.toString(16)}"
    }

    private fun shFlagsStr(f: Long): String {
        val sb = StringBuilder()
        if ((f and 1L) != 0L) sb.append('W')
        if ((f and 2L) != 0L) sb.append('A')
        if ((f and 4L) != 0L) sb.append('X')
        return sb.toString().ifEmpty { "-" }
    }
}
