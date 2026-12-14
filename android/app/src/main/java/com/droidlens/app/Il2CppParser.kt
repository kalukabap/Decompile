package com.droidlens.app

import java.io.File

/**
 * Memory-safe parser for Unity IL2CPP `global-metadata.dat` files (sanity 0xFAB11BAF).
 * Supports memory-mapped reading via [BinaryBuffer] so even 50+ MB metadata files load cleanly
 * without Java heap OOM, and handles Unity IL2CPP v24 through v31 struct layouts.
 */
object Il2CppParser {

    fun parse(bytes: ByteArray): Il2CppData = parse(BinaryBuffer.fromBytes(bytes))

    fun parseFile(file: File): Il2CppData {
        val buf = BinaryBuffer.fromFile(file)
        return try {
            parse(buf)
        } finally {
            buf.closeQuietly()
        }
    }

    fun parse(buf: BinaryBuffer): Il2CppData {
        require(buf.size >= 256) { "File too small for global-metadata.dat (${buf.size} bytes)" }
        val sanity = buf.getU32(0, true)
        if (sanity != 0xFAB11BAF.toInt()) {
            val ent = BinaryAnalytics.computeEntropy(buf, 0, minOf(buf.size, 65536))
            val hint = if (ent > 7.2) {
                " (high entropy %.2f — metadata appears encrypted or XOR-obfuscated)".format(ent)
            } else {
                " (expected 0xFAB11BAF)"
            }
            throw IllegalArgumentException(
                "Invalid global-metadata.dat magic: 0x${(sanity.toLong() and 0xFFFFFFFFL).toString(16)}$hint"
            )
        }
        val version = buf.getU32(4, true)
        require(version in 16..40) { "Unsupported IL2CPP metadata version: $version" }

        val stringLiteralSize = buf.getU32(12, true)
        val stringLiteralCount = if (version >= 29) stringLiteralSize / 8 else stringLiteralSize / 8
        val stringOffset = buf.getU32(24, true)
        val stringSize = buf.getU32(28, true)

        val methodsOffset = buf.getU32(48, true)
        val methodsSize = buf.getU32(52, true)
        val typeDefsOffset = buf.getU32(160, true)
        val typeDefsSize = buf.getU32(164, true)

        val strLimit = minOf(buf.size, maxOf(0, stringOffset) + maxOf(0, stringSize))

        fun readStr(strIdx: Int): String {
            if (strIdx < 0 || stringOffset < 0) return ""
            val start = stringOffset + strIdx
            if (start < 0 || start >= strLimit) return ""
            val sb = StringBuilder()
            var p = start
            while (p < strLimit && sb.length < 180) {
                val c = buf.getU8(p)
                if (c == 0) break
                sb.append(if (c in 0x20..0x7E) c.toChar() else '.')
                p++
            }
            return sb.toString()
        }

        // Auto-detect TypeDefinition entry size across Unity v24..v31 by checking divisibility & valid string indices
        val typeEntrySize = detectEntrySize(
            buf = buf,
            tableOffset = typeDefsOffset,
            tableSize = typeDefsSize,
            stringSize = stringSize,
            candidates = when {
                version >= 29 -> intArrayOf(88, 92, 84, 96, 100, 104)
                version >= 27 -> intArrayOf(92, 88, 96, 100, 104)
                else -> intArrayOf(104, 100, 96, 92, 88)
            }
        )

        val methodEntrySize = detectEntrySize(
            buf = buf,
            tableOffset = methodsOffset,
            tableSize = methodsSize,
            stringSize = stringSize,
            candidates = when {
                version >= 29 -> intArrayOf(32, 36, 40, 28, 44)
                version >= 24 -> intArrayOf(40, 36, 32, 44, 48)
                else -> intArrayOf(44, 48, 40, 32)
            }
        )

        // Parse TypeDefinitions (nameIndex at +0, namespaceIndex at +4)
        val classes = ArrayList<Il2CppClassInfo>()
        if (typeDefsOffset > 0 && typeDefsSize > 0 && typeDefsOffset.toLong() + typeDefsSize.toLong() <= buf.size.toLong()) {
            val count = minOf(typeDefsSize / typeEntrySize, 60_000)
            for (i in 0 until count) {
                val base = typeDefsOffset + i * typeEntrySize
                val nameIdx = buf.getU32(base, true)
                val nsIdx = buf.getU32(base + 4, true)
                val name = readStr(nameIdx)
                if (name.isEmpty()) continue
                val ns = readStr(nsIdx)
                classes.add(
                    Il2CppClassInfo(
                        name = name,
                        namespace = ns,
                        methodCount = 0,
                        fieldCount = 0,
                        firstMethodIndex = 0
                    )
                )
            }
        }

        // Parse MethodDefinitions (nameIndex at +0, declaringType at +4 in v24+)
        val methods = ArrayList<Il2CppMethodInfo>()
        if (methodsOffset > 0 && methodsSize > 0 && methodsOffset.toLong() + methodsSize.toLong() <= buf.size.toLong()) {
            val count = minOf(methodsSize / methodEntrySize, 120_000)
            for (i in 0 until count) {
                val base = methodsOffset + i * methodEntrySize
                val nameIdx = buf.getU32(base, true)
                val declTypeIdx = buf.getU32(base + 4, true)
                val name = readStr(nameIdx)
                if (name.isEmpty()) continue
                val clsName = if (declTypeIdx in classes.indices) {
                    val c = classes[declTypeIdx]
                    if (c.namespace.isNotEmpty()) "${c.namespace}.${c.name}" else c.name
                } else ""
                methods.add(Il2CppMethodInfo(name = name, className = clsName))
            }
        }

        return Il2CppData(
            version = version,
            classes = classes,
            methods = methods,
            stringCount = maxOf(0, stringLiteralCount)
        )
    }

    private fun detectEntrySize(
        buf: BinaryBuffer,
        tableOffset: Int,
        tableSize: Int,
        stringSize: Int,
        candidates: IntArray
    ): Int {
        if (tableOffset <= 0 || tableSize <= 0 || tableOffset.toLong() + tableSize.toLong() > buf.size.toLong()) {
            return candidates[0]
        }
        var bestSize = candidates[0]
        var bestScore = -1
        for (sz in candidates) {
            if (sz <= 0 || tableSize % sz != 0) continue
            val entries = minOf(16, tableSize / sz)
            var valid = 0
            for (i in 0 until entries) {
                val nameIdx = buf.getU32(tableOffset + i * sz, true)
                if (nameIdx in 0 until stringSize) valid++
            }
            if (valid > bestScore) {
                bestScore = valid
                bestSize = sz
            }
        }
        return bestSize
    }

    /**
     * Lightweight PlusSearch heuristic: locates Il2CppCodeGenModule structs in stripped `libil2cpp.so`
     * by anchoring on `"mscorlib.dll"` / `"Assembly-CSharp.dll"` string pointers inside `.data.rel.ro`,
     * then verifies the adjacent `methodPointerCount` + `methodPointers[]` table pointing into `.text`.
     * Returns discovered (rva -> "Class.Method") symbol mappings when tables align cleanly.
     */
    fun linkCodeGenModules(bin: LoadedBinary, data: Il2CppData): Pair<Int, Map<Long, String>> {
        val execRegions = bin.codeRegions.filter { it.name != ".plt" }.ifEmpty { bin.codeRegions }
        if (execRegions.isEmpty()) return 0 to emptyMap()
        val textStart = execRegions.minOf { it.vaddr }
        val textEnd = execRegions.maxOf { it.endAddr }
        val anchorStrings = bin.strings.filter {
            it.value == "mscorlib.dll" || it.value == "Assembly-CSharp.dll" || it.value == "UnityEngine.CoreModule.dll"
        }
        if (anchorStrings.isEmpty()) return 0 to emptyMap()

        val anchorAddrs = anchorStrings.map { it.addr }.toHashSet()
        val dataSecs = bin.sections.filter {
            (it.name == ".data.rel.ro" || it.name == ".data") && it.type != "NOBITS" && it.size >= 24L
        }
        var modulesFound = 0
        val mapped = LinkedHashMap<Long, String>()
        val le = bin.isLittleEndian

        for (sec in dataSecs) {
            val startOff = sec.offset.toInt()
            val endOff = minOf(bin.fileSize - 24, startOff + sec.size.toInt() - 24)
            var off = startOff
            while (off <= endOff) {
                val ptr = bin.buffer.getU64(off, le)
                if (anchorAddrs.contains(ptr)) {
                    val count = bin.buffer.getU32Long(off + 8, le)
                    val tablePtr = bin.buffer.getU64(off + 16, le)
                    val tableOff = BinaryAnalytics.vaddrToFileOffset(bin, tablePtr)
                    if (count in 16L..250_000L && tableOff != null && tableOff + 32 <= bin.fileSize) {
                        var validCodePtrs = 0
                        for (k in 0 until minOf(8, count.toInt())) {
                            val fnPtr = bin.buffer.getU64(tableOff + k * 8, le)
                            if (fnPtr == 0L || (fnPtr in textStart until textEnd && (fnPtr and 3L) == 0L)) {
                                validCodePtrs++
                            }
                        }
                        if (validCodePtrs >= 6) {
                            modulesFound++
                            val modName = bin.stringsByAddr[ptr]?.value?.removeSuffix(".dll") ?: "Module"
                            val take = minOf(count.toInt(), 2000)
                            for (k in 0 until take) {
                                val entryOff = tableOff + k * 8
                                if (entryOff + 8 > bin.fileSize) break
                                val fnPtr = bin.buffer.getU64(entryOff, le)
                                if (fnPtr in textStart until textEnd && (fnPtr and 3L) == 0L && !mapped.containsKey(fnPtr)) {
                                    val mInfo = data.methods.getOrNull(k)
                                    val label = if (mInfo != null && modName == "mscorlib") {
                                        if (mInfo.className.isNotEmpty()) "${mInfo.className}::${mInfo.name}" else mInfo.name
                                    } else {
                                        "${modName}::Method_$k"
                                    }
                                    mapped[fnPtr] = label
                                }
                            }
                        }
                    }
                }
                off += 8
            }
        }
        return modulesFound to mapped
    }
}
