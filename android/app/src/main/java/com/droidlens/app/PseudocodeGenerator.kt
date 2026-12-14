package com.droidlens.app

/**
 * Structural C-like pseudocode lifter for AArch64 (F5 view).
 * Infers argument registers, pairs CMP/FCMP with conditional branches, demangles C++ callees,
 * and lifts ALU, bitwise, shift, bitfield, floating-point, and atomic instructions.
 */
object PseudocodeGenerator {

    fun generate(binary: LoadedBinary, func: ElfFunction, displayName: String): String {
        val sb = StringBuilder()
        val demangledHeader = if (ProjectStore.demangleSymbols) CppDemangler.demangle(displayName) else displayName
        sb.append("// ").append(demangledHeader)
            .append(" @ 0x").append(func.addr.toString(16).uppercase())
            .append(" (size 0x").append(func.size.toString(16)).append(")\n")

        val hasParamList = demangledHeader.contains("(") && demangledHeader.endsWith(")")
        val insns = binary.decodeFunctionInsns(func, maxInsns = 4096)
        if (insns.isEmpty()) {
            val emptySig = if (hasParamList) demangledHeader else "$demangledHeader()"
            sb.append("__int64 ").append(emptySig).append("\n{\n")
            sb.append("    // No decoded instructions at this address\n}\n")
            return sb.toString()
        }

        // Infer AAPCS64 parameters (X0..X7, float/HFA S0..S7/D0..D7, indirect return X8)
        val argParams = inferParameters(insns)
        val retType = inferReturnType(insns)
        val fullSig = if (hasParamList) demangledHeader else "$demangledHeader($argParams)"
        sb.append(retType).append(" ").append(fullSig).append("\n{\n")

        val funcByAddr = binary.funcByAddr
        val funcStart = func.addr
        val funcEnd = func.addr + maxOf(4L, func.size)

        // Dynamically discover stack slot variables ([sp, #0x..]) without hardcoded offset limits
        val stackVars = LinkedHashSet<String>()
        val stackVarRegex = Regex("\\[sp, #0x([0-9a-fA-F]+)]")
        for (i in insns) {
            val match = stackVarRegex.find(i.operands)
            if (match != null) {
                val off = match.groupValues[1].lowercase()
                val firstOp = i.operands.substringBefore(",").trim()
                val vType = when {
                    firstOp.startsWith("w") -> "uint32_t"
                    firstOp.startsWith("s") -> "float"
                    firstOp.startsWith("d") -> "double"
                    else -> "uint64_t"
                }
                stackVars.add("$vType var_$off;")
            }
        }
        if (stackVars.isNotEmpty()) {
            for (v in stackVars.take(24)) sb.append("    ").append(v).append("\n")
            sb.append("\n")
        }

        val branchTargets = insns.filter { it.isBranch && it.targetAddr != null && it.targetAddr in funcStart until funcEnd }
            .mapNotNull { it.targetAddr }
            .toSet()

        val constTracker = HashMap<String, Long>()

        var indent = "    "
        var insideIf = false
        var lastCmpA: String? = null
        var lastCmpB: String? = null

        for (insn in insns) {
            if (insn.addr != func.addr && branchTargets.contains(insn.addr)) {
                if (insideIf) {
                    indent = "    "
                    sb.append("    }\n")
                    insideIf = false
                }
                sb.append("loc_").append(insn.addr.toString(16).uppercase()).append(":\n")
                lastCmpA = null
                lastCmpB = null
                constTracker.clear()
            }

            if (insn.mnemonic == "cmp" || insn.mnemonic == "fcmp" || insn.mnemonic == "fcmpe") {
                val p = insn.operands.split(",").map { it.trim() }
                if (p.size >= 2) {
                    lastCmpA = p[0]
                    lastCmpB = p[1].removePrefix("#")
                }
                continue
            }
            if (insn.mnemonic == "tst") {
                val p = insn.operands.split(",").map { it.trim() }
                if (p.size >= 2) {
                    lastCmpA = "(${p[0]} & ${p[1].removePrefix("#")})"
                    lastCmpB = "0"
                }
                continue
            }

            val line = liftInstruction(binary, insn, funcByAddr, funcStart, funcEnd, lastCmpA, lastCmpB, constTracker, retType)
            if (line != null) {
                if (line.startsWith("if (")) {
                    if (insideIf) {
                        sb.append("    }\n")
                    }
                    sb.append(indent).append(line).append(" {\n")
                    indent = "        "
                    insideIf = true
                } else {
                    sb.append(indent).append(line).append("\n")
                }
            }
        }
        if (insideIf) {
            sb.append("    }\n")
        }
        sb.append("}\n")
        return sb.toString()
    }

    private fun inferReturnType(insns: List<Instruction>): String {
        val retIdx = insns.indexOfLast { it.isReturn }
        if (retIdx > 0) {
            for (k in (retIdx - 1) downTo maxOf(0, retIdx - 5)) {
                val dst = insns[k].operands.substringBefore(",").trim()
                if (dst == "d0") return "double"
                if (dst == "s0") return "float"
                if (dst == "w0" || dst == "x0") return "__int64"
            }
        }
        return "__int64"
    }

    private fun inferParameters(insns: List<Instruction>): String {
        val writtenGp = BooleanArray(9) // x0..x7 + x8 (indirect struct return)
        val readGp = BooleanArray(9)
        val writtenFp = BooleanArray(8)
        val readFp = BooleanArray(8)
        val isDoubleFp = BooleanArray(8)
        val scanLimit = minOf(insns.size, 32)
        for (idx in 0 until scanLimit) {
            val insn = insns[idx]
            if (insn.isCall || insn.isReturn) break
            val parts = insn.operands.split(",").map { it.trim() }
            if (parts.isEmpty()) continue
            val isStoreOrCmp = insn.mnemonic.startsWith("str") || insn.mnemonic.startsWith("st") ||
                insn.mnemonic == "cmp" || insn.mnemonic == "cmn" || insn.mnemonic == "tst" ||
                insn.mnemonic == "fcmp" || insn.mnemonic == "fcmpe" ||
                insn.mnemonic == "cbz" || insn.mnemonic == "cbnz" || insn.mnemonic == "tbz" || insn.mnemonic == "tbnz"
            val readStart = if (isStoreOrCmp) 0 else 1
            for (k in readStart until parts.size) {
                markArgReads(parts[k], writtenGp, readGp, writtenFp, readFp, isDoubleFp)
            }
            if (!isStoreOrCmp) {
                val gpDst = parseGpArgIndex(parts[0])
                if (gpDst in 0..8) writtenGp[gpDst] = true
                val fpDst = parseFpArgIndex(parts[0])
                if (fpDst in 0..7) writtenFp[fpDst] = true
            }
        }
        val params = ArrayList<String>()
        val maxGp = (7 downTo 0).firstOrNull { readGp[it] } ?: -1
        for (i in 0..maxGp) params.add("uint64_t x$i")
        val maxFp = (7 downTo 0).firstOrNull { readFp[it] } ?: -1
        for (i in 0..maxFp) params.add(if (isDoubleFp[i]) "double d$i" else "float s$i")
        if (readGp[8]) params.add("void* sret_x8")
        return params.joinToString(", ")
    }

    private fun parseGpArgIndex(token: String): Int {
        val t = token.trim()
        if (t.length == 2 && (t[0] == 'x' || t[0] == 'w') && t[1] in '0'..'8') {
            return t[1] - '0'
        }
        return -1
    }

    private fun parseFpArgIndex(token: String): Int {
        val t = token.trim()
        if (t.length == 2 && (t[0] == 's' || t[0] == 'd' || t[0] == 'v') && t[1] in '0'..'7') {
            return t[1] - '0'
        }
        return -1
    }

    private fun markArgReads(
        operand: String,
        writtenGp: BooleanArray,
        readGp: BooleanArray,
        writtenFp: BooleanArray,
        readFp: BooleanArray,
        isDoubleFp: BooleanArray
    ) {
        val clean = operand.replace("[", " ").replace("]", " ").replace("!", " ")
        for (tok in clean.split(Regex("[\\s,]+"))) {
            val gp = parseGpArgIndex(tok)
            if (gp in 0..8 && !writtenGp[gp]) readGp[gp] = true
            val fp = parseFpArgIndex(tok)
            if (fp in 0..7 && !writtenFp[fp]) {
                readFp[fp] = true
                if (tok.startsWith("d")) isDoubleFp[fp] = true
            }
        }
    }

    private fun formatCondExpr(cond: String, cmpA: String?, cmpB: String?): String {
        if (cmpA == null || cmpB == null) return cond
        val op = when (cond.lowercase()) {
            "eq" -> "=="
            "ne" -> "!="
            "lt", "lo", "cc" -> "<"
            "le", "ls" -> "<="
            "gt", "hi" -> ">"
            "ge", "hs", "cs" -> ">="
            else -> return "$cond($cmpA, $cmpB)"
        }
        return "$cmpA $op $cmpB"
    }

    private fun liftInstruction(
        binary: LoadedBinary,
        insn: Instruction,
        funcs: Map<Long, ElfFunction>,
        funcStart: Long,
        funcEnd: Long,
        cmpA: String?,
        cmpB: String?,
        constTracker: MutableMap<String, Long>,
        retType: String
    ): String? {
        val m = insn.mnemonic
        val ops = insn.operands
        // Suppress Android Clang ShadowCallStack (X18) prologue/epilogue book-keeping
        if ((m == "str" || m == "ldr") && ops.contains("[x18")) return null

        return when {
            m == "nop" || m == "bti" || m == "paciasp" || m == "pacibsp" ||
                m == "autiasp" || m == "autibsp" || m == "paciaz" || m == "autiaz" || m == "prfm" -> null
            m == "stp" && ops.contains("[sp, #-") -> null
            m == "ldp" && ops.contains("[sp]") -> null
            m == "ldp" && ops.startsWith("x29, x30, [sp") -> null
            m == "ret" || m == "retaa" || m == "retab" -> when (retType) {
                "float" -> "return s0;"
                "double" -> "return d0;"
                else -> "return x0;"
            }
            m == "adr" || m == "adrp" -> {
                val rd = ops.substringBefore(",").trim()
                if (insn.autoComment.isNotEmpty()) {
                    "$rd = ${insn.autoComment};"
                } else {
                    val target = ops.substringAfter(",").trim()
                    "$rd = $target;"
                }
            }
            m == "mov" || m == "fmov" || m == "movz" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 2) {
                    val rd = parts[0]
                    val rhs = if (parts[1] == "xzr" || parts[1] == "wzr") "0" else parts[1].removePrefix("#")
                    val immVal = parseHexOrDec(rhs)
                    if (immVal != null) {
                        val shift = if (parts.size >= 3 && parts[2].contains("#")) {
                            parseHexOrDec(parts[2].substringAfter("#").trim())?.toInt() ?: 0
                        } else 0
                        constTracker[rd] = immVal shl shift
                    } else {
                        constTracker.remove(rd)
                    }
                    "$rd = $rhs;"
                } else null
            }
            m == "movk" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 3) {
                    val rd = parts[0]
                    val immStr = parts[1].removePrefix("#")
                    val shift = parseHexOrDec(parts[2].substringAfter("#").trim())?.toInt() ?: 0
                    val immVal = parseHexOrDec(immStr)
                    val prev = constTracker[rd]
                    val foldedComment = if (prev != null && immVal != null) {
                        val merged = (prev and (0xFFFFL shl shift).inv()) or ((immVal and 0xFFFFL) shl shift)
                        constTracker[rd] = merged
                        " // = 0x${java.lang.Long.toHexString(merged)}"
                    } else ""
                    "$rd |= ($immStr << $shift);$foldedComment"
                } else if (parts.size == 2) "${parts[0]} |= ${parts[1].removePrefix("#")};"
                else null
            }
            m == "mvn" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 2) "${parts[0]} = ~${parts[1]};" else null
            }
            m == "neg" || m == "negs" || m == "fneg" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 2) "${parts[0]} = -${parts[1]};" else null
            }
            m == "fabs" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 2) "${parts[0]} = fabs(${parts[1]});" else null
            }
            m == "fsqrt" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 2) "${parts[0]} = sqrt(${parts[1]});" else null
            }
            m == "add" || m == "adds" || m == "fadd" || m == "adc" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size == 3 && parts[1] == "sp" && parts[2].startsWith("#0x")) {
                    val off = parts[2].removePrefix("#0x")
                    if (parts[0] == "sp") null else "${parts[0]} = &var_$off;"
                } else if (parts.size >= 3) {
                    val cmt = if (insn.autoComment.isNotEmpty()) " // ${insn.autoComment}" else ""
                    if (insn.autoComment.isNotEmpty()) {
                        "${parts[0]} = ${insn.autoComment};"
                    } else {
                        "${parts[0]} = ${parts[1]} + ${parts[2].removePrefix("#")};$cmt"
                    }
                } else null
            }
            m == "sub" || m == "subs" || m == "fsub" || m == "sbc" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 3 && parts[0] == "sp" && parts[1] == "sp") null
                else if (parts.size >= 3) "${parts[0]} = ${parts[1]} - ${parts[2].removePrefix("#")};"
                else null
            }
            m == "mul" || m == "fmul" || m == "smull" || m == "umull" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 3) "${parts[0]} = ${parts[1]} * ${parts[2]};" else null
            }
            m == "mneg" || m == "fnmul" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 3) "${parts[0]} = -(${parts[1]} * ${parts[2]});" else null
            }
            m == "madd" || m == "fmadd" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 4) "${parts[0]} = ${parts[3]} + (${parts[1]} * ${parts[2]});" else null
            }
            m == "msub" || m == "fmsub" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 4) "${parts[0]} = ${parts[3]} - (${parts[1]} * ${parts[2]});" else null
            }
            m == "sdiv" || m == "udiv" || m == "fdiv" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 3) "${parts[0]} = ${parts[1]} / ${parts[2]};" else null
            }
            m == "lsl" || m == "lsr" || m == "asr" -> {
                val parts = ops.split(",").map { it.trim() }
                val op = if (m == "lsl") "<<" else ">>"
                if (parts.size >= 3) "${parts[0]} = ${parts[1]} $op ${parts[2].removePrefix("#")};" else null
            }
            m == "and" || m == "ands" || m == "orr" || m == "eor" -> {
                val parts = ops.split(",").map { it.trim() }
                val op = when { m.startsWith("and") -> "&"; m == "orr" -> "|"; else -> "^" }
                if (parts.size >= 3) "${parts[0]} = ${parts[1]} $op ${parts[2].removePrefix("#")};" else null
            }
            m == "bic" || m == "bics" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 3) "${parts[0]} = ${parts[1]} & ~${parts[2].removePrefix("#")};" else null
            }
            m == "uxtb" || m == "uxth" || m == "sxtb" || m == "sxth" || m == "sxtw" -> {
                val parts = ops.split(",").map { it.trim() }
                val cast = when (m) {
                    "uxtb" -> "(uint8_t)"
                    "uxth" -> "(uint16_t)"
                    "sxtb" -> "(int8_t)"
                    "sxth" -> "(int16_t)"
                    else -> "(int32_t)"
                }
                if (parts.size >= 2) "${parts[0]} = $cast${parts[1]};" else null
            }
            m == "scvtf" || m == "ucvtf" || m == "fcvt" -> {
                val parts = ops.split(",").map { it.trim() }
                val cast = if (parts.firstOrNull()?.startsWith("d") == true) "(double)" else "(float)"
                if (parts.size >= 2) "${parts[0]} = $cast${parts[1]};" else null
            }
            m == "fcvtzs" || m == "fcvtzu" -> {
                val parts = ops.split(",").map { it.trim() }
                val cast = if (m == "fcvtzu") "(uint64_t)" else "(int64_t)"
                if (parts.size >= 2) "${parts[0]} = $cast${parts[1]};" else null
            }
            m == "ubfx" || m == "sbfx" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 4) {
                    val lsb = parts[2].removePrefix("#")
                    val width = parts[3].removePrefix("#")
                    "${parts[0]} = (${parts[1]} >> $lsb) & ((1ULL << $width) - 1);"
                } else "// $m $ops"
            }
            m == "cset" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 2) "${parts[0]} = (${formatCondExpr(parts[1], cmpA, cmpB)}) ? 1 : 0;" else "// $m $ops"
            }
            m == "csetm" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 2) "${parts[0]} = (${formatCondExpr(parts[1], cmpA, cmpB)}) ? -1 : 0;" else "// $m $ops"
            }
            m == "cinc" || m == "cneg" || m == "cinv" -> {
                val parts = ops.split(",").map { it.trim() }
                val expr = when (m) { "cinc" -> "${parts.getOrNull(1)} + 1"; "cneg" -> "-${parts.getOrNull(1)}"; else -> "~${parts.getOrNull(1)}" }
                if (parts.size >= 3) "${parts[0]} = (${formatCondExpr(parts[2], cmpA, cmpB)}) ? ($expr) : ${parts[1]};" else "// $m $ops"
            }
            m == "csel" || m == "fcsel" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 4) "${parts[0]} = (${formatCondExpr(parts[3], cmpA, cmpB)}) ? ${parts[1]} : ${parts[2]};" else "// $m $ops"
            }
            m == "ldr" || m == "ldur" || m == "ldrb" || m == "ldrh" || m == "ldrsw" || m == "ldrsb" || m == "ldrsh" || m.startsWith("ldar") -> {
                val rd = ops.substringBefore(",").trim()
                val mem = ops.substringAfter(",").trim()
                val cmt = if (insn.autoComment.isNotEmpty()) " // ${insn.autoComment}" else ""
                val ptrType = when {
                    m == "ldrb" -> "uint8_t *"
                    m == "ldrsb" -> "int8_t *"
                    m == "ldrh" -> "uint16_t *"
                    m == "ldrsh" -> "int16_t *"
                    m == "ldrsw" -> "int32_t *"
                    rd.startsWith("w") -> "uint32_t *"
                    rd.startsWith("s") -> "float *"
                    rd.startsWith("d") -> "double *"
                    else -> "uint64_t *"
                }
                when {
                    mem.startsWith("[sp, #0x") && mem.endsWith("]") -> {
                        val off = mem.substringAfter("#0x").substringBefore("]")
                        "$rd = var_$off;"
                    }
                    mem.startsWith("[sp],") -> null
                    mem.startsWith("[") && mem.endsWith("]") -> {
                        val inner = mem.substring(1, mem.length - 1).replace("#", "")
                        val expr = if (inner.contains(",")) {
                            val p = inner.split(",").map { it.trim() }
                            "*($ptrType)(${p[0]} + ${p[1]})"
                        } else {
                            "*($ptrType)($inner)"
                        }
                        "$rd = $expr;$cmt"
                    }
                    else -> "$rd = *($mem);$cmt"
                }
            }
            m == "str" || m == "stur" || m == "strb" || m == "strh" || m.startsWith("stlr") -> {
                val rt = ops.substringBefore(",").trim()
                val mem = ops.substringAfter(",").trim()
                if (mem.startsWith("[sp, #0x") && mem.endsWith("]")) {
                    val off = mem.substringAfter("#0x").substringBefore("]")
                    "var_$off = $rt;"
                } else {
                    "*($mem) = $rt;"
                }
            }
            m.startsWith("ldadd") || m.startsWith("stadd") -> "atomic_fetch_add($ops);"
            m.startsWith("swp") -> "atomic_exchange($ops);"
            m.startsWith("cas") -> "atomic_compare_exchange($ops);"
            m == "blr" || m.startsWith("blra") -> {
                val fn = ops.substringBefore(",").trim()
                "x0 = ((__fn)$fn)(x0, x1, x2);"
            }
            m == "bl" -> {
                val tgt = insn.targetAddr
                val raw = if (tgt != null) funcs[tgt]?.rawName ?: "sub_${tgt.toString(16).uppercase()}" else ops
                val name = if (tgt != null) ProjectStore.displayNameShort(tgt, raw, 48) else raw
                constTracker.clear()
                if (ControlFlowAnalyzer.isNoReturnCall(binary, insn)) {
                    "$name(); /* noreturn */"
                } else {
                    "x0 = $name(x0, x1);"
                }
            }
            m == "tbnz" || m == "tbz" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 3) {
                    val bit = parts[1].removePrefix("#")
                    val neg = if (m == "tbz") "!" else ""
                    "if ($neg(${parts[0]} & (1ULL << $bit)))"
                } else "if (cond)"
            }
            m == "cbz" || m == "cbnz" -> {
                val parts = ops.split(",").map { it.trim() }
                if (parts.size >= 2) {
                    val op = if (m == "cbz") "== 0" else "!= 0"
                    "if (${parts[0]} $op)"
                } else "if (cond)"
            }
            m.startsWith("b.") -> "if (${formatCondExpr(m.removePrefix("b."), cmpA, cmpB)})"
            m == "b" -> {
                val tgt = insn.targetAddr
                if (tgt != null && tgt !in funcStart until funcEnd) {
                    val raw = funcs[tgt]?.rawName ?: "sub_${tgt.toString(16).uppercase()}"
                    val name = ProjectStore.displayNameShort(tgt, raw, 48)
                    "return $name(x0, x1); /* tail call */"
                } else {
                    val label = if (tgt != null) {
                        funcs[tgt]?.let { ProjectStore.displayNameShort(it.addr, it.rawName, 48) }
                            ?: "loc_${tgt.toString(16).uppercase()}"
                    } else ops
                    "goto $label;"
                }
            }
            m == "br" -> "switch ($ops) { /* indirect branch */ }"
            m == "aese" || m == "aesd" || m == "aesmc" || m == "aesimc" || m.startsWith("sha256") || m.startsWith("pmull") ->
                "crypto_$m($ops); // ${insn.autoComment}"
            else -> "// $m $ops"
        }
    }

    private fun parseHexOrDec(s: String): Long? {
        val clean = s.trim()
        return if (clean.startsWith("0x", ignoreCase = true)) {
            clean.substring(2).toLongOrNull(16)
        } else if (clean.startsWith("-0x", ignoreCase = true)) {
            clean.substring(3).toLongOrNull(16)?.let { -it }
        } else {
            clean.toLongOrNull(10)
        }
    }
}
