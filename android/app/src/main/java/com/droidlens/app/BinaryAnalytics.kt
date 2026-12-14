package com.droidlens.app

import kotlin.math.ln

/**
 * Static binary analytics helpers operating on memory-mapped [BinaryBuffer] in 64 KB chunks:
 * - Shannon entropy (whole file or per-section)
 * - Wildcard AOB hex & case-insensitive text search with cancellation
 * - Fast zero-allocation on-demand ARM64 Xref scanner for 100+ MB binaries
 * - JNI method discovery and virtual-address <-> file-offset translation
 */
object BinaryAnalytics {

    data class SectionEntropy(
        val name: String,
        val addr: Long,
        val offset: Long,
        val size: Long,
        val flags: String,
        val entropy: Double
    )

    data class JniMethodHit(
        val addr: Long,
        val symbol: String,
        val javaClass: String,
        val javaMethod: String,
        val kind: String // "JNI_ONLOAD", "JAVA_EXPORT", "REGISTER_NATIVES", "JNI_TABLE"
    )

    data class AuditHit(
        val addr: Long,
        val category: String, // "CRYPTO", "ANTI_DEBUG", "SECURITY"
        val title: String,
        val detail: String
    )

    /**
     * Strips Android 14+ Arm64 Top-Byte Ignore (TBI) / MTE memory tags (bits 63..56)
     * so pasted runtime pointers like 0xB400007A12345678 resolve cleanly to raw addresses.
     */
    fun untagArm64Pointer(addr: Long): Long {
        val topByte = (addr ushr 56) and 0xFFL
        return if (topByte != 0L && topByte != 0xFFL) {
            addr and 0x00FFFFFFFFFFFFFFL
        } else {
            addr
        }
    }

    /**
     * Computes Shannon entropy in bits per byte [0.0 .. 8.0] using 64 KB chunked reads.
     * For very large ranges (>8 MB), stride-samples blocks so even a 200 MB file finishes in <50ms.
     */
    fun computeEntropy(buffer: BinaryBuffer, offset: Int = 0, length: Int = buffer.size): Double {
        if (buffer.size <= 0 || offset < 0 || offset >= buffer.size || length <= 0) return 0.0
        val end = minOf(buffer.size, offset + length)
        val total = end - offset
        if (total <= 0) return 0.0

        val freq = IntArray(256)
        val chunk = ByteArray(65536)
        var samples = 0L

        if (total <= 8 * 1024 * 1024) {
            var pos = offset
            while (pos < end) {
                val n = buffer.readChunk(pos, chunk, minOf(chunk.size, end - pos))
                if (n <= 0) break
                for (i in 0 until n) {
                    freq[chunk[i].toInt() and 0xFF]++
                }
                samples += n
                pos += n
            }
        } else {
            // Sample 128 evenly spaced 32 KB windows (~4 MB total) across huge sections/files
            val windowSize = 32768
            val windows = 128
            val stride = maxOf(windowSize, total / windows)
            var pos = offset
            while (pos < end) {
                val n = buffer.readChunk(pos, chunk, minOf(windowSize, end - pos))
                if (n <= 0) break
                for (i in 0 until n) {
                    freq[chunk[i].toInt() and 0xFF]++
                }
                samples += n
                pos += stride
            }
        }

        if (samples <= 0L) return 0.0
        val invTotal = 1.0 / samples.toDouble()
        val invLn2 = 1.0 / ln(2.0)
        var h = 0.0
        for (c in freq) {
            if (c > 0) {
                val p = c * invTotal
                h -= p * ln(p) * invLn2
            }
        }
        return h.coerceIn(0.0, 8.0)
    }

    fun sectionEntropies(bin: LoadedBinary): List<SectionEntropy> {
        val out = ArrayList<SectionEntropy>(bin.sections.size)
        for (sec in bin.sections) {
            if (sec.type == "NULL" || sec.type == "NOBITS" || sec.size <= 0L) {
                out.add(SectionEntropy(sec.name, sec.addr, sec.offset, sec.size, sec.flags, 0.0))
            } else {
                val off = sec.offset.toInt()
                val sz = sec.size.toInt().coerceAtMost(bin.fileSize - off)
                val h = if (off >= 0 && sz > 0) computeEntropy(bin.buffer, off, sz) else 0.0
                out.add(SectionEntropy(sec.name, sec.addr, sec.offset, sec.size, sec.flags, h))
            }
        }
        return out
    }

    /**
     * Searches raw binary bytes in 64 KB sliding chunks for either:
     *  - An AOB hex pattern with optional wildcards ("FD 7B ?? A9 ?? ?? ?? 91" or "7F 45 4C 46")
     *  - Plain UTF-8 text (optional case-insensitive matching).
     */
    fun searchPattern(
        buffer: BinaryBuffer,
        query: String,
        maxHits: Int = 200,
        forceText: Boolean = false,
        ignoreCase: Boolean = false,
        cancelCheck: () -> Boolean = { false }
    ): List<Int> = buffer.withReadLease {
        val trimmed = query.trim()
        if (trimmed.isEmpty() || buffer.size <= 0 || maxHits <= 0) return@withReadLease emptyList()

        val tokens = trimmed.split(Regex("\\s+")).filter { it.isNotEmpty() }
        val isAob = !forceText && (
            (tokens.size >= 2 && tokens.all { isHexOrWildcardToken(it) }) ||
                (tokens.size == 1 && tokens[0].length == 2 && tokens[0].toIntOrNull(16) != null)
            )

        val hits = ArrayList<Int>()

        if (isAob) {
            val m = tokens.size
            if (m == 0 || m > buffer.size) return@withReadLease emptyList()
            val patVals = IntArray(m)
            val patMasks = IntArray(m)
            for (idx in 0 until m) {
                val tok = tokens[idx]
                when {
                    tok == "?" || tok == "??" || tok == "*" || tok == "**" -> {
                        patVals[idx] = 0; patMasks[idx] = 0x00
                    }
                    tok.length == 2 && tok[0] == '?' && tok[1].digitToIntOrNull(16) != null -> {
                        patVals[idx] = tok[1].digitToInt(16); patMasks[idx] = 0x0F
                    }
                    tok.length == 2 && tok[1] == '?' && tok[0].digitToIntOrNull(16) != null -> {
                        patVals[idx] = tok[0].digitToInt(16) shl 4; patMasks[idx] = 0xF0
                    }
                    else -> {
                        patVals[idx] = tok.toInt(16); patMasks[idx] = 0xFF
                    }
                }
            }

            // Pick rarest exact byte as anchor (skip 0x00 and 0xFF which are overly common in ARM64)
            var anchorIdx = -1
            for (k in 0 until m) {
                if (patMasks[k] == 0xFF) {
                    if (anchorIdx == -1 || patVals[anchorIdx] == 0x00 || patVals[anchorIdx] == 0xFF) {
                        anchorIdx = k
                        if (patVals[k] != 0x00 && patVals[k] != 0xFF) break
                    }
                }
            }
            val anchorByte = if (anchorIdx >= 0) patVals[anchorIdx].toByte() else 0

            val chunkSize = 65536
            val overlap = m - 1
            val buf = ByteArray(chunkSize + overlap)
            // Reuse one direct transfer buffer; readChunk includes the live patch overlay.
            var nativeInput: java.nio.ByteBuffer? = null
            val nativeHits = if (NativeCore.available) IntArray(minOf(maxHits, chunkSize)) else null
            var filePos = 0
            while (filePos < buffer.size) {
                if (cancelCheck()) break
                val toRead = minOf(buf.size, buffer.size - filePos)
                if (toRead < m) break
                val mappedCount = nativeHits?.let {
                    buffer.scanMappedChunk(filePos, toRead, patVals, patMasks, it)
                }
                if (mappedCount != null && nativeHits != null) {
                    check(mappedCount >= 0 && mappedCount <= nativeHits.size) { "Native mapped AOB scan failed" }
                    for (hit in 0 until mappedCount) {
                        hits.add(filePos + nativeHits[hit])
                        if (hits.size >= maxHits) return@withReadLease hits
                    }
                    if (filePos + toRead >= buffer.size) break
                    filePos += chunkSize
                    continue
                }
                val readLen = buffer.readChunk(filePos, buf, toRead)
                if (readLen < m) break
                if (nativeHits != null) {
                    val input = nativeInput ?: java.nio.ByteBuffer.allocateDirect(buf.size).also { nativeInput = it }
                    input.clear()
                    input.put(buf, 0, readLen)
                    val count = NativeCore.scanChunk(input, readLen, patVals, patMasks, nativeHits)
                    check(count >= 0 && count <= nativeHits.size) { "Native AOB scan failed" }
                    for (hit in 0 until count) {
                        hits.add(filePos + nativeHits[hit])
                        if (hits.size >= maxHits) return@withReadLease hits
                    }
                    if (filePos + readLen >= buffer.size) break
                    filePos += chunkSize
                    continue
                }
                val scanLimit = readLen - m
                var i = 0
                while (i <= scanLimit) {
                    if (anchorIdx >= 0 && buf[i + anchorIdx] != anchorByte) {
                        i++
                        continue
                    }
                    var ok = true
                    for (j in 0 until m) {
                        val mask = patMasks[j]
                        if (mask != 0 && ((buf[i + j].toInt() and 0xFF) and mask) != patVals[j]) {
                            ok = false
                            break
                        }
                    }
                    if (ok) {
                        hits.add(filePos + i)
                        if (hits.size >= maxHits) return@withReadLease hits
                    }
                    i++
                }
                if (filePos + readLen >= buffer.size) break
                filePos += chunkSize
            }
            return@withReadLease hits
        }

        // Plain UTF-8 text search (case-sensitive or case-insensitive)
        val rawPat = (if (ignoreCase) trimmed.lowercase() else trimmed).toByteArray(Charsets.UTF_8)
        val m = rawPat.size
        if (m == 0 || m > buffer.size) return@withReadLease emptyList()
        val firstLower = rawPat[0].toInt() and 0xFF
        val firstUpper = if (ignoreCase && firstLower in 'a'.code..'z'.code) firstLower - 32 else firstLower

        val chunkSize = 65536
        val overlap = m - 1
        val buf = ByteArray(chunkSize + overlap)
        var filePos = 0
        while (filePos < buffer.size) {
            if (cancelCheck()) break
            val toRead = minOf(buf.size, buffer.size - filePos)
            val readLen = buffer.readChunk(filePos, buf, toRead)
            if (readLen < m) break
            val scanLimit = readLen - m
            var i = 0
            while (i <= scanLimit) {
                val b0 = buf[i].toInt() and 0xFF
                if (b0 != firstLower && b0 != firstUpper) {
                    i++
                    continue
                }
                var ok = true
                for (j in 1 until m) {
                    var cb = buf[i + j].toInt() and 0xFF
                    if (ignoreCase && cb in 'A'.code..'Z'.code) cb += 32
                    if (cb != (rawPat[j].toInt() and 0xFF)) {
                        ok = false
                        break
                    }
                }
                if (ok) {
                    hits.add(filePos + i)
                    if (hits.size >= maxHits) return@withReadLease hits
                }
                i++
            }
            if (filePos + readLen >= buffer.size) break
            filePos += chunkSize
        }
        return@withReadLease hits
    }

    private fun isHexOrWildcardToken(tok: String): Boolean {
        if (tok == "?" || tok == "??" || tok == "*" || tok == "**") return true
        if (tok.length != 2) return false
        val c0 = tok[0] == '?' || tok[0].digitToIntOrNull(16) != null
        val c1 = tok[1] == '?' || tok[1].digitToIntOrNull(16) != null
        return c0 && c1
    }

    /**
     * Fast zero-allocation on-demand ARM64 Xref scanner across all CodeRegions in 64 KB chunks.
     * Finds BL calls, B/B.cond/CBZ/TBZ jumps, ADR, and ADRP+ADD / ADRP+LDR references to [targetAddr].
     */
    fun findXrefsOnDemand(
        bin: LoadedBinary,
        targetAddr: Long,
        maxHits: Int = 200,
        cancelCheck: () -> Boolean = { false }
    ): List<XrefEntry> {
        val results = ArrayList<XrefEntry>()
        val targetPage = targetAddr and -4096L
        val targetPageOff = targetAddr and 0xFFFL
        val le = bin.isLittleEndian
        val chunk = ByteArray(65536) // 16384 instructions per chunk
        val adrpRegs = LongArray(32)
        val adrpValid = BooleanArray(32)

        for (region in bin.codeRegions) {
            adrpValid.fill(false)
            var localOff = 0
            while (localOff < region.byteSize) {
                if (cancelCheck()) return results
                val toRead = minOf(chunk.size, region.byteSize - localOff) and -4
                if (toRead < 4) break
                val n = bin.buffer.readChunk(region.fileOffset + localOff, chunk, toRead)
                val insnsInChunk = n ushr 2
                var baseAddr = region.vaddr + localOff.toLong()
                var bi = 0
                for (k in 0 until insnsInChunk) {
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
                    val op26 = (raw ushr 26) and 0x3F
                    var hitKind: String? = null

                    if (op26 == 0b000101 || op26 == 0b100101) {
                        val imm26 = signExtend(u and 0x03FFFFFFL, 26) shl 2
                        if (baseAddr + imm26 == targetAddr) {
                            hitKind = if (op26 == 0b100101) "CALL" else "JUMP"
                        }
                    } else if ((raw and 0xFF000010.toInt()) == 0x54000000 || ((raw ushr 25) and 0x3F) == 0b011010) {
                        val imm19 = signExtend((u ushr 5) and 0x7FFFFL, 19) shl 2
                        if (baseAddr + imm19 == targetAddr) hitKind = "JUMP"
                    } else if (((raw ushr 25) and 0x3F) == 0b011011) {
                        val imm14 = signExtend((u ushr 5) and 0x3FFFL, 14) shl 2
                        if (baseAddr + imm14 == targetAddr) hitKind = "JUMP"
                    } else if ((raw and 0x1F000000) == 0x10000000) {
                        val isAdrp = (raw ushr 31) != 0
                        val immlo = (u ushr 29) and 3L
                        val immhi = (u ushr 5) and 0x7FFFFL
                        val imm21 = signExtend((immhi shl 2) or immlo, 21)
                        val rd = raw and 0x1F
                        if (isAdrp) {
                            val page = (baseAddr and -4096L) + (imm21 shl 12)
                            if (page == targetPage) {
                                adrpRegs[rd] = page
                                adrpValid[rd] = true
                            } else {
                                adrpValid[rd] = false
                            }
                        } else {
                            adrpValid[rd] = false
                            if (baseAddr + imm21 == targetAddr) hitKind = "DATA"
                        }
                    } else if (((raw ushr 24) and 0x1F) == 0b10001) {
                        val is64Bit = (raw ushr 31) != 0
                        val isSub = ((raw ushr 30) and 1) != 0
                        val setFlags = ((raw ushr 29) and 1) != 0
                        val rn = (raw ushr 5) and 0x1F
                        val rd = raw and 0x1F
                        if (!isSub && !setFlags && is64Bit && adrpValid[rn]) {
                            val shift = ((raw ushr 22) and 1) * 12
                            val imm = (((raw ushr 10) and 0xFFF).toLong()) shl shift
                            if (imm == targetPageOff) {
                                hitKind = if (bin.stringsByAddr.containsKey(targetAddr)) "STR" else "DATA"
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
                            if (byteOff == targetPageOff) {
                                hitKind = if (bin.stringsByAddr.containsKey(targetAddr)) "STR" else "DATA"
                            }
                        }
                        if (isLoad) adrpValid[rt] = false
                    } else if ((raw and 0xFFFFFC1F.toInt()) == 0xD65F0000.toInt() ||
                        raw == 0xD65F0BFF.toInt() || raw == 0xD65F0FFF.toInt()
                    ) {
                        adrpValid.fill(false)
                    }

                    if (hitKind != null) {
                        val fromFunc = bin.findContainingFunc(baseAddr)?.rawName ?: "0x${baseAddr.toString(16)}"
                        results.add(XrefEntry(baseAddr, targetAddr, hitKind, fromFunc))
                        if (results.size >= maxHits) return results
                    }

                    bi += 4
                    baseAddr += 4L
                }
                localOff += toRead
            }
        }
        return results
    }

    private fun signExtend(value: Long, bits: Int): Long {
        val shift = 64 - bits
        return (value shl shift) shr shift
    }

    /**
     * Discovers JNI entry points: JNI_OnLoad, JNI_OnUnload, Java_* static bindings, and RegisterNatives sites.
     */
    fun findJniMethods(bin: LoadedBinary, renames: Map<Long, String> = emptyMap()): List<JniMethodHit> {
        val hits = ArrayList<JniMethodHit>()
        for (f in bin.functions) {
            val name = renames[f.addr] ?: f.rawName
            when {
                name == "JNI_OnLoad" || name == "JNI_OnUnload" -> {
                    hits.add(JniMethodHit(f.addr, name, "(JNI lifecycle)", name, "JNI_ONLOAD"))
                }
                name.startsWith("Java_") -> {
                    val body = name.removePrefix("Java_").substringBefore("__")
                    val lastSep = body.lastIndexOf('_')
                    val cls = if (lastSep > 0) body.substring(0, lastSep).replace('_', '.') else body
                    val meth = if (lastSep > 0) body.substring(lastSep + 1) else name
                    hits.add(JniMethodHit(f.addr, name, cls, meth, "JAVA_EXPORT"))
                }
            }
        }
        for (s in bin.strings) {
            if (s.value.contains("RegisterNatives", ignoreCase = true)) {
                val refs = if (bin.xrefsPrecomputed) bin.xrefsTo[s.addr].orEmpty() else emptyList()
                if (refs.isEmpty()) {
                    hits.add(JniMethodHit(s.addr, s.value.take(48), "(string)", "RegisterNatives", "REGISTER_NATIVES"))
                } else {
                    for (r in refs.take(10)) {
                        hits.add(JniMethodHit(r.fromAddr, r.fromFunc, "(xref)", "RegisterNatives", "REGISTER_NATIVES"))
                    }
                }
            }
        }

        // Obfuscation-resilient 24-byte JNINativeMethod { namePtr, sigPtr, fnPtr } heuristic scanner
        // across .data.rel.ro and .data (catches dynamic RegisterNatives even when symbols are stripped!)
        val dataSecs = bin.sections.filter {
            (it.name == ".data.rel.ro" || it.name == ".data") && it.type != "NOBITS" && it.size in 24L..(12 * 1024 * 1024L)
        }
        val execRegions = bin.codeRegions.filter { it.name != ".plt" }.ifEmpty { bin.codeRegions }
        val textStart = execRegions.minOfOrNull { it.vaddr } ?: 0L
        val textEnd = execRegions.maxOfOrNull { it.endAddr } ?: 0L
        val seenAddrs = hits.map { it.addr }.toHashSet()
        for (sec in dataSecs) {
            val startOff = sec.offset.toInt()
            val endOff = minOf(bin.fileSize - 24, startOff + sec.size.toInt() - 24)
            var off = startOff
            while (off <= endOff && hits.size < 250) {
                val namePtr = bin.buffer.getU64(off, bin.isLittleEndian)
                val sigPtr = bin.buffer.getU64(off + 8, bin.isLittleEndian)
                val fnPtr = bin.buffer.getU64(off + 16, bin.isLittleEndian)
                if (fnPtr in textStart until textEnd && (fnPtr and 3L) == 0L && !seenAddrs.contains(fnPtr)) {
                    val sigStr = bin.stringsByAddr[sigPtr]?.value
                    val nameStr = bin.stringsByAddr[namePtr]?.value
                    if (sigStr != null && nameStr != null && isValidJniSig(sigStr) && isValidJavaIdent(nameStr)) {
                        seenAddrs.add(fnPtr)
                        hits.add(JniMethodHit(fnPtr, nameStr, sigStr, nameStr, "JNI_TABLE"))
                        off += 24
                        continue
                    }
                }
                off += 8
            }
        }
        return hits
    }

    private fun isValidJniSig(s: String): Boolean {
        if (s.length < 3 || !s.startsWith("(")) return false
        val close = s.indexOf(')')
        if (close <= 0 || close >= s.length - 1) return false
        val ret = s[close + 1]
        return ret in "VZBCSIJFDL["
    }

    private fun isValidJavaIdent(s: String): Boolean {
        if (s.isEmpty() || s.length > 96) return false
        if (!s[0].isLetter() && s[0] != '_') return false
        return s.all { it.isLetterOrDigit() || it == '_' || it == '$' }
    }

    /**
     * Scans for cryptographic primitives: ARMv8 CE opcodes (AESE/AESD/SHA256H/PMULL),
     * standard AES S-Box, ChaCha20 constant, XXTEA delta (0x9E3779B9), and SHA-256 IV (0x6A09E667).
     */
    fun scanCryptoPrimitives(bin: LoadedBinary, maxHits: Int = 80): List<AuditHit> {
        val out = ArrayList<AuditHit>()

        // 1. Data-section constant signatures (AES S-Box, ChaCha20, XXTEA, SHA-256)
        val signatures = listOf(
            Triple("AES S-Box (Rijndael)", "63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76", "256-byte Rijndael S-Box lookup table"),
            Triple("ChaCha20 / Salsa20", "65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B", "ASCII sigma constant \"expand 32-byte k\""),
            Triple("XXTEA / TEA Delta", "B9 79 37 9E", "Magic constant 0x9E3779B9 (little-endian)"),
            Triple("SHA-256 IV H0/H1", "67 E6 09 6A 85 AE 67 BB", "Initial hash constants 0x6a09e667 / 0xbb67ae85"),
            Triple("CRC32 IEEE Polynomial", "20 83 B8 ED", "Reflected polynomial 0xEDB88320")
        )
        for ((title, aob, desc) in signatures) {
            if (out.size >= maxHits) break
            val offsets = searchPattern(bin.buffer, aob, maxHits = 6)
            for (off in offsets) {
                val va = fileOffsetToCodeVaddr(bin, off) ?: off.toLong()
                out.add(AuditHit(va, "CRYPTO", title, "$desc @ file +0x${off.toString(16)}"))
                if (out.size >= maxHits) break
            }
        }

        // 2. Scan code regions for ARMv8 Cryptography Extensions (AESE/AESD/SHA256H/PMULL)
        val le = bin.isLittleEndian
        val chunk = ByteArray(65536)
        var ceHits = 0
        for (region in bin.codeRegions) {
            if (ceHits >= 24 || out.size >= maxHits) break
            var localOff = 0
            while (localOff < region.byteSize && ceHits < 24 && out.size < maxHits) {
                val toRead = minOf(chunk.size, region.byteSize - localOff) and -4
                if (toRead < 4) break
                val n = bin.buffer.readChunk(region.fileOffset + localOff, chunk, toRead)
                val insns = n ushr 2
                var bi = 0
                var skipUntilK = -1
                for (k in 0 until insns) {
                    if (ceHits >= 24) break
                    if (k < skipUntilK) { bi += 4; continue }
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
                    val tag = when {
                        (raw and 0xFFFFFC00.toInt()) == 0x4E284800 -> "ARMv8 AESE (Hardware AES Encrypt)"
                        (raw and 0xFFFFFC00.toInt()) == 0x4E285800 -> "ARMv8 AESD (Hardware AES Decrypt)"
                        (raw and 0xFFE0FC00.toInt()) == 0x5E004000 -> "ARMv8 SHA256H (Hardware SHA-256)"
                        (raw and 0xBF20FC00.toInt()) == 0x0E20E000 && (((raw ushr 22) and 3) == 3) -> "ARMv8 PMULL (AES-GCM GHASH)"
                        else -> null
                    }
                    if (tag != null) {
                        val va = region.vaddr + localOff.toLong() + k.toLong() * 4L
                        val fn = bin.findContainingFunc(va)?.rawName ?: "0x${va.toString(16)}"
                        out.add(AuditHit(va, "CRYPTO", tag, "in ${CppDemangler.demangleShort(fn, 36)}"))
                        ceHits++
                        // Skip ahead 256 bytes (64 insns) so we list distinct functions/blocks rather than 10 rounds of the same loop
                        skipUntilK = k + 64
                    }
                    bi += 4
                }
                localOff += toRead
            }
        }
        return out
    }

    /**
     * Audits binary security posture & runtime-inspection indicators:
     * Android 15 16 KB page alignment, PT_GNU_RELRO overlap, debug/instrumentation strings,
     * and direct ARM64 timing/syscall patterns.
     */
    fun scanSecurityAndDebugSignals(bin: LoadedBinary): List<AuditHit> {
        val out = ArrayList<AuditHit>()

        // 1. Android 15 16 KB page-size & RELRO posture
        if (!bin.has16KbPageCompat) {
            out.add(AuditHit(bin.entryPoint, "SECURITY", "16 KB Page Alignment Warning", "PT_LOAD p_align < 0x4000 (may fail on Android 15 16 KB devices)"))
        } else {
            out.add(AuditHit(bin.entryPoint, "SECURITY", "16 KB Page Alignment OK", "All PT_LOAD segments aligned >= 16 KB"))
        }
        if (bin.relroOverlapWarning) {
            out.add(AuditHit(bin.entryPoint, "SECURITY", "PT_GNU_RELRO Page Boundary Warning", "RELRO shares a 16 KB page boundary with executable code"))
        }
        if (bin.sectionHeadersStripped) {
            out.add(AuditHit(bin.entryPoint, "SECURITY", "Stripped Section Headers (e_shnum=0)", "Recovered dynamic symbols & imports via PT_DYNAMIC fallback"))
        }

        // 2. Runtime inspection / anti-debug indicator strings
        val needles = listOf(
            "TracerPid" to "Reads /proc/self/status TracerPid",
            "/proc/self/maps" to "Inspects process memory maps",
            "/proc/self/status" to "Inspects /proc/self/status",
            "frida" to "References Frida instrumentation string",
            "gum-js-loop" to "References Frida thread name",
            "xposed" to "References Xposed framework",
            "magisk" to "References Magisk root indicator",
            "su -c" to "References root shell invocation"
        )
        var strHits = 0
        for (s in bin.strings) {
            if (strHits >= 40) break
            val low = s.value.lowercase()
            for ((needle, desc) in needles) {
                if (low.contains(needle.lowercase())) {
                    val refAddr = if (bin.xrefsPrecomputed) bin.xrefsTo[s.addr]?.firstOrNull()?.fromAddr ?: s.addr else s.addr
                    out.add(AuditHit(refAddr, "ANTI_DEBUG", "String: ${s.value.take(40)}", desc))
                    strHits++
                    break
                }
            }
        }

        // 3. Scan for MRS x?, CNTVCT_EL0 (high-resolution timing counter) and direct SVC #0
        val le = bin.isLittleEndian
        val chunk = ByteArray(65536)
        var sysHits = 0
        for (region in bin.codeRegions) {
            if (sysHits >= 16) break
            var localOff = 0
            while (localOff < region.byteSize && sysHits < 16) {
                val toRead = minOf(chunk.size, region.byteSize - localOff) and -4
                if (toRead < 4) break
                val n = bin.buffer.readChunk(region.fileOffset + localOff, chunk, toRead)
                val insns = n ushr 2
                var bi = 0
                var skipUntilK = -1
                for (k in 0 until insns) {
                    if (sysHits >= 16) break
                    if (k < skipUntilK) { bi += 4; continue }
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
                    // MRS Xd, CNTVCT_EL0 = 0xD53BE040 | Rd
                    if ((raw and 0xFFFFFFE0.toInt()) == 0xD53BE040.toInt()) {
                        val va = region.vaddr + localOff.toLong() + k.toLong() * 4L
                        val fn = bin.findContainingFunc(va)?.rawName ?: "0x${va.toString(16)}"
                        out.add(AuditHit(va, "ANTI_DEBUG", "MRS CNTVCT_EL0 (Timing Check)", "in ${CppDemangler.demangleShort(fn, 36)}"))
                        sysHits++
                        skipUntilK = k + 64
                    } else if (raw == 0xD4000001.toInt()) {
                        // Direct SVC #0 = 0xD4000001
                        val va = region.vaddr + localOff.toLong() + k.toLong() * 4L
                        val fn = bin.findContainingFunc(va)?.rawName ?: "0x${va.toString(16)}"
                        out.add(AuditHit(va, "ANTI_DEBUG", "Direct SVC #0 Syscall", "in ${CppDemangler.demangleShort(fn, 36)}"))
                        sysHits++
                        skipUntilK = k + 64
                    }
                    bi += 4
                }
                localOff += toRead
            }
        }
        return out
    }

    data class RttiVtableHit(
        val vtableAddr: Long,
        val className: String,
        val slotCount: Int,
        val firstVirtualFn: Long
    )

    /**
     * Scans ELF dynamic symbols & `.data.rel.ro` for Itanium C++ ABI RTTI vtables (`_ZTV*`)
     * and resolves their executable virtual method pointer tables (offset +16 past offset-to-top & typeinfo ptr).
     */
    fun scanItaniumRttiVtables(bin: LoadedBinary, maxHits: Int = 200): List<RttiVtableHit> {
        val out = ArrayList<RttiVtableHit>()
        val execRegions = bin.codeRegions.filter { it.name != ".plt" }.ifEmpty { bin.codeRegions }
        if (execRegions.isEmpty()) return out
        val codeStart = execRegions.minOf { it.vaddr }
        val codeEnd = execRegions.maxOf { it.endAddr }
        val le = bin.isLittleEndian
        val seen = HashSet<Long>()

        // 1. Direct _ZTV symbol vtables (if present in functions/exports)
        for (f in bin.functions) {
            if (out.size >= maxHits) break
            if (!f.rawName.startsWith("_ZTV")) continue
            val off = vaddrToFileOffset(bin, f.addr) ?: continue
            var slots = 0
            var firstFn = 0L
            var cursor = off + 16 // Skip offset_to_top (8B) and typeinfo pointer (8B)
            while (cursor + 8 <= bin.fileSize && slots < 64) {
                val ptr = bin.buffer.getU64(cursor, le)
                if (ptr in codeStart until codeEnd && (ptr and 3L) == 0L) {
                    if (firstFn == 0L) firstFn = ptr
                    slots++
                    cursor += 8
                } else break
            }
            if (slots > 0 && seen.add(f.addr)) {
                val cls = CppDemangler.demangle(f.rawName).removePrefix("vtable for ").trim()
                out.add(RttiVtableHit(f.addr, cls.ifEmpty { f.rawName }, slots, firstFn))
            }
        }

        // 2. Stripped Itanium ABI vtable scan in .data.rel.ro:
        //    Layout: [offset_to_top (small <=0 int64)] [typeinfo_ptr -> [vtable_ti, typeinfo_name_ptr -> "_ZTS..." or mangled class]] [fnPtr0] [fnPtr1]...
        val roDataSecs = bin.sections.filter {
            (it.name == ".data.rel.ro" || it.name == ".rodata") && it.type != "NOBITS" && it.size in 32L..(16 * 1024 * 1024L)
        }
        for (sec in roDataSecs) {
            if (out.size >= maxHits) break
            val startOff = sec.offset.toInt()
            val endOff = minOf(bin.fileSize - 32, startOff + sec.size.toInt() - 32)
            var off = startOff
            while (off <= endOff && out.size < maxHits) {
                val offsetToTop = bin.buffer.getU64(off, le)
                if (offsetToTop == 0L || (offsetToTop in -4096L..-8L && (offsetToTop and 7L) == 0L)) {
                    val tiPtr = bin.buffer.getU64(off + 8, le)
                    val fn0 = bin.buffer.getU64(off + 16, le)
                    if (tiPtr > 0x1000L && fn0 in codeStart until codeEnd && (fn0 and 3L) == 0L) {
                        val tiOff = vaddrToFileOffset(bin, tiPtr)
                        if (tiOff != null && tiOff + 16 <= bin.fileSize) {
                            val namePtr = bin.buffer.getU64(tiOff + 8, le)
                            val rawTypeName = bin.stringsByAddr[namePtr]?.value
                            if (rawTypeName != null && rawTypeName.length in 2..120 &&
                                (rawTypeName[0].isDigit() || rawTypeName.startsWith("N") || rawTypeName.startsWith("St"))
                            ) {
                                val vtableVa = sec.addr + (off - startOff).toLong()
                                if (seen.add(vtableVa)) {
                                    var slots = 0
                                    var cur = off + 16
                                    while (cur + 8 <= bin.fileSize && slots < 64) {
                                        val p = bin.buffer.getU64(cur, le)
                                        if (p in codeStart until codeEnd && (p and 3L) == 0L) {
                                            slots++
                                            cur += 8
                                        } else break
                                    }
                                    val demangled = CppDemangler.demangle("_ZTV$rawTypeName")
                                        .removePrefix("vtable for ").ifEmpty { rawTypeName }
                                    out.add(RttiVtableHit(vtableVa, demangled, slots, fn0))
                                    off += 16 + slots * 8
                                    continue
                                }
                            }
                        }
                    }
                }
                off += 8
            }
        }
        return out
    }

    fun vaddrToFileOffset(bin: LoadedBinary, vaddr: Long): Int? {
        for (r in bin.codeRegions) {
            if (vaddr >= r.vaddr && vaddr < r.endAddr) {
                val off = r.fileOffset + (vaddr - r.vaddr).toInt()
                if (off in 0 until bin.fileSize) return off
            }
        }
        for (seg in bin.segments) {
            if (seg.type == "PT_LOAD" && vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.filesz) {
                val off = (seg.offset + (vaddr - seg.vaddr)).toInt()
                if (off in 0 until bin.fileSize) return off
            }
        }
        for (sec in bin.sections) {
            if (sec.type != "NOBITS" && sec.size > 0 && vaddr >= sec.addr && vaddr < sec.addr + sec.size) {
                val off = (sec.offset + (vaddr - sec.addr)).toInt()
                if (off in 0 until bin.fileSize) return off
            }
        }
        return null
    }

    fun fileOffsetToCodeVaddr(bin: LoadedBinary, fileOffset: Int): Long? {
        for (r in bin.codeRegions) {
            if (fileOffset >= r.fileOffset && fileOffset < r.fileOffset + r.byteSize) {
                val delta = ((fileOffset - r.fileOffset) and -4).toLong()
                return r.vaddr + delta
            }
        }
        for (seg in bin.segments) {
            if (seg.type == "PT_LOAD" && fileOffset.toLong() >= seg.offset && fileOffset.toLong() < seg.offset + seg.filesz) {
                return seg.vaddr + (fileOffset.toLong() - seg.offset)
            }
        }
        return null
    }
}
