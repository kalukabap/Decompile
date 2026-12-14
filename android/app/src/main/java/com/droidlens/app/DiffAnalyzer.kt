package com.droidlens.app

/**
 * Resilient ARM64 binary function matcher using:
 * 1. Exact non-synthetic symbol matching,
 * 2. Referenced string-anchor matching (survives compiler upgrades & register swaps),
 * 3. Small Primes Product (SPP) register/immediate-normalized mnemonic hashing (Diaphora/BinDiff style).
 */
object DiffAnalyzer {

    data class DiffResult(
        val matchedByName: Int,
        val matchedByBytes: Int,
        val copiedNames: Int,
        val copiedComments: Int,
        val summary: String
    )

    private val MNEM_PRIMES: Map<String, Long> = mapOf(
        "b" to 2L, "bl" to 3L, "blr" to 5L, "br" to 7L, "ret" to 11L, "retaa" to 11L, "retab" to 11L,
        "cbz" to 13L, "cbnz" to 17L, "tbz" to 19L, "tbnz" to 23L,
        "b.eq" to 29L, "b.ne" to 31L, "b.lt" to 37L, "b.ge" to 41L, "b.gt" to 43L, "b.le" to 47L,
        "b.hi" to 53L, "b.ls" to 59L, "b.cs" to 61L, "b.cc" to 67L,
        "adrp" to 71L, "adr" to 73L,
        "add" to 79L, "adds" to 83L, "sub" to 89L, "subs" to 97L, "cmp" to 101L, "cmn" to 103L,
        "mov" to 107L, "movk" to 109L, "mvn" to 113L,
        "and" to 127L, "ands" to 131L, "tst" to 137L, "orr" to 139L, "eor" to 149L, "bic" to 151L,
        "stp" to 157L, "ldp" to 163L, "stnp" to 167L, "ldnp" to 173L,
        "ldr" to 179L, "str" to 181L, "ldrb" to 191L, "strb" to 193L, "ldrh" to 197L, "strh" to 199L,
        "ldrsw" to 211L, "ldur" to 223L, "stur" to 227L,
        "mul" to 229L, "madd" to 233L, "msub" to 239L, "udiv" to 241L, "sdiv" to 251L,
        "lsl" to 257L, "lsr" to 263L, "asr" to 269L, "ubfx" to 271L, "sbfx" to 277L,
        "csel" to 281L, "cset" to 283L, "csinc" to 293L, "csinv" to 307L, "csneg" to 311L,
        "fadd" to 313L, "fsub" to 317L, "fmul" to 331L, "fdiv" to 337L, "fcmp" to 347L, "fmov" to 349L,
        "aese" to 353L, "aesd" to 359L, "sha256h" to 367L, "pmull" to 373L,
        "ldxr" to 379L, "stxr" to 383L, "ldar" to 389L, "stlr" to 397L, "svc" to 401L
    )

    data class SppSignature(
        val sppProduct: Long,
        val callCount: Int,
        val branchCount: Int,
        val insnCount: Int,
        val stringAnchor: String?
    )

    fun computeSppSignature(bin: LoadedBinary, f: ElfFunction): SppSignature {
        val insns = bin.decodeFunctionInsns(f, maxInsns = 64)
        var spp = 1L
        var calls = 0
        var branches = 0
        var anchor: String? = null
        for (i in insns) {
            if (i.mnemonic == "nop" || i.mnemonic == "bti" || i.mnemonic == "paciasp" || i.mnemonic == "pacibsp") {
                continue
            }
            val p = MNEM_PRIMES[i.mnemonic] ?: 409L
            // Multiply modulo 2^64 (order-independent commutative Small Primes Product!)
            spp = spp * p
            if (i.isCall) calls++
            if (i.isBranch) branches++
            if (anchor == null && i.autoComment.startsWith("\"") && i.autoComment.length >= 6) {
                anchor = i.autoComment
            }
        }
        return SppSignature(spp, calls, branches, insns.size, anchor)
    }

    fun compareAndCopyNames(
        current: LoadedBinary,
        older: LoadedBinary,
        olderRenames: Map<Long, String>,
        olderComments: Map<Long, String>,
        currentRenames: MutableMap<Long, String>,
        currentComments: MutableMap<Long, String>
    ): DiffResult {
        var byName = 0
        var byBytes = 0
        var copiedNames = 0
        var copiedComments = 0

        val olderByName = older.functions.associateBy { it.rawName }
        // Only index older functions that either have custom annotations or are named/non-tiny
        val olderByAnchor = HashMap<String, ElfFunction?>()
        val olderBySpp = HashMap<String, ElfFunction?>()

        for (f in older.functions) {
            if (f.isPlt) continue
            val sig = computeSppSignature(older, f)
            if (sig.insnCount < 3) continue

            // Unique string-anchor index (marked null if ambiguous across multiple functions)
            val anc = sig.stringAnchor
            if (anc != null) {
                val key = "$anc|${sig.callCount}|${sig.branchCount}"
                if (olderByAnchor.containsKey(key)) olderByAnchor[key] = null else olderByAnchor[key] = f
            }

            // Order-independent Small Primes Product structural signature
            val sppKey = "${sig.sppProduct}|${sig.callCount}|${sig.branchCount}|${sig.insnCount}"
            if (olderBySpp.containsKey(sppKey)) olderBySpp[sppKey] = null else olderBySpp[sppKey] = f
        }

        for (curFunc in current.functions) {
            if (curFunc.isPlt) continue
            var oldMatch = olderByName[curFunc.rawName]
            if (oldMatch != null && !curFunc.rawName.startsWith("sub_")) {
                byName++
            } else {
                val sig = computeSppSignature(current, curFunc)
                val anc = sig.stringAnchor
                oldMatch = if (anc != null) {
                    olderByAnchor["$anc|${sig.callCount}|${sig.branchCount}"]
                } else null
                if (oldMatch == null && sig.insnCount >= 3) {
                    oldMatch = olderBySpp["${sig.sppProduct}|${sig.callCount}|${sig.branchCount}|${sig.insnCount}"]
                }
                if (oldMatch != null) byBytes++
            }

            if (oldMatch != null) {
                val oldCustomName = olderRenames[oldMatch.addr]
                if (oldCustomName != null && !currentRenames.containsKey(curFunc.addr)) {
                    currentRenames[curFunc.addr] = oldCustomName
                    copiedNames++
                }
                val oldCmt = olderComments[oldMatch.addr]
                if (oldCmt != null && !currentComments.containsKey(curFunc.addr)) {
                    currentComments[curFunc.addr] = oldCmt
                    copiedComments++
                }
            }
        }

        val summary = "Compared ${current.fileName} (${current.functions.size} funcs) vs ${older.fileName} (${older.functions.size} funcs):\n" +
            "Matched by symbol: $byName\n" +
            "Matched by SPP/string signature: $byBytes\n" +
            "Copied custom names: $copiedNames, comments: $copiedComments"

        return DiffResult(byName, byBytes, copiedNames, copiedComments, summary)
    }
}
