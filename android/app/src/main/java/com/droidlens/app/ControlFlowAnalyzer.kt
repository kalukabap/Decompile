package com.droidlens.app

object ControlFlowAnalyzer {
    private val tableShift = Regex("\\blsl\\s+#(0x[0-9a-fA-F]+|[0-9]+)\\b")

    data class FunctionCfg(
        val blocks: List<BasicBlock>,
        val edges: List<GraphEdge>
    )

    private val NORETURN_NAMES = setOf(
        "__stack_chk_fail",
        "__stack_chk_fail@plt",
        "abort",
        "abort@plt",
        "exit",
        "exit@plt",
        "_exit",
        "_exit@plt",
        "__assert2",
        "__assert2@plt",
        "__cxa_throw",
        "__cxa_throw@plt",
        "__android_log_assert",
        "__android_log_assert@plt",
        "il2cpp_codegen_raise_exception",
        "il2cpp_codegen_raise_null_reference_exception",
        "il2cpp_codegen_raise_index_out_of_range_exception"
    )

    fun isNoReturnCall(binary: LoadedBinary, insn: Instruction): Boolean {
        if (!insn.isCall) return false
        val tgt = insn.targetAddr ?: return false
        val raw = binary.funcByAddr[tgt]?.rawName ?: return false
        if (NORETURN_NAMES.contains(raw)) return true
        val base = raw.removeSuffix("@plt")
        return NORETURN_NAMES.contains(base) || base.contains("stack_chk_fail") || base.contains("cxa_throw")
    }

    fun buildCfg(binary: LoadedBinary, func: ElfFunction): FunctionCfg {
        val startAddr = func.addr
        val endAddr = func.addr + maxOf(4L, func.size)
        val funcInsns = binary.decodeFunctionInsns(func, maxInsns = 2048)
        if (funcInsns.isEmpty()) {
            return FunctionCfg(emptyList(), emptyList())
        }

        val leaders = LinkedHashSet<Long>()
        val switchTargetsByBranch = HashMap<Long, List<Long>>()
        leaders.add(funcInsns.first().addr)

        for (i in funcInsns.indices) {
            val insn = funcInsns[i]
            val isTailCall = insn.mnemonic == "b" && insn.targetAddr != null && insn.targetAddr !in startAddr until endAddr
            if (insn.isBranch && insn.targetAddr != null && insn.targetAddr in startAddr until endAddr) {
                leaders.add(insn.targetAddr)
                if (i + 1 < funcInsns.size) {
                    leaders.add(funcInsns[i + 1].addr)
                }
            } else if (insn.mnemonic == "br") {
                val recovered = recoverSwitchTargets(binary, funcInsns, i, startAddr, endAddr)
                if (recovered.isNotEmpty()) {
                    switchTargetsByBranch[insn.addr] = recovered
                    for (t in recovered) leaders.add(t)
                }
                if (i + 1 < funcInsns.size) {
                    leaders.add(funcInsns[i + 1].addr)
                }
            } else if ((insn.isReturn || isTailCall || isNoReturnCall(binary, insn)) && i + 1 < funcInsns.size) {
                leaders.add(funcInsns[i + 1].addr)
            }
        }

        val sortedLeaders = leaders.sorted()
        val blocks = ArrayList<BasicBlock>(sortedLeaders.size)
        val blockByStart = HashMap<Long, Int>()

        for (bIdx in sortedLeaders.indices) {
            val bStart = sortedLeaders[bIdx]
            val bNext = if (bIdx + 1 < sortedLeaders.size) sortedLeaders[bIdx + 1] else endAddr
            val bInsns = funcInsns.filter { it.addr in bStart until bNext }
            if (bInsns.isEmpty()) continue

            val last = bInsns.last()
            val isTailCall = last.mnemonic == "b" && last.targetAddr != null && last.targetAddr !in startAddr until endAddr
            val isNoRet = isNoReturnCall(binary, last)
            var trueTgt: Long? = null
            var falseTgt: Long? = null
            var fallTgt: Long? = null

            if (last.isCondBranch) {
                trueTgt = last.targetAddr
                if (bIdx + 1 < sortedLeaders.size && !last.isReturn) {
                    falseTgt = sortedLeaders[bIdx + 1]
                }
            } else if (last.isBranch && !isTailCall) {
                fallTgt = last.targetAddr
            } else if (!last.isReturn && !isTailCall && !isNoRet && last.mnemonic != "br" && bIdx + 1 < sortedLeaders.size) {
                fallTgt = sortedLeaders[bIdx + 1]
            }

            val label = if (bIdx == 0) ProjectStore.displayNameShort(func.addr, func.rawName, 40) else "loc_${bStart.toString(16).uppercase()}"
            val id = blocks.size
            blockByStart[bStart] = id
            blocks.add(
                BasicBlock(
                    id = id,
                    label = label,
                    startAddr = bStart,
                    endAddr = last.addr + 4L,
                    instructions = bInsns,
                    trueTarget = trueTgt,
                    falseTarget = falseTgt,
                    fallthroughTarget = fallTgt
                )
            )
        }

        val edges = ArrayList<GraphEdge>()
        for (b in blocks) {
            val last = b.instructions.lastOrNull()
            if (last != null && last.mnemonic == "br") {
                val targets = switchTargetsByBranch[last.addr].orEmpty()
                for (t in targets) {
                    val tid = blockByStart[t]
                    if (tid != null) edges.add(GraphEdge(b.id, tid, "UNCOND"))
                }
                continue
            }
            if (b.trueTarget != null) {
                val targetId = blockByStart[b.trueTarget]
                if (targetId != null) edges.add(GraphEdge(b.id, targetId, "TRUE"))
            }
            if (b.falseTarget != null) {
                val targetId = blockByStart[b.falseTarget]
                if (targetId != null) edges.add(GraphEdge(b.id, targetId, "FALSE"))
            }
            if (b.fallthroughTarget != null) {
                val targetId = blockByStart[b.fallthroughTarget]
                if (targetId != null) edges.add(GraphEdge(b.id, targetId, "UNCOND"))
            }
        }

        return FunctionCfg(blocks, edges)
    }

    /**
     * Backward slices up to 8 instructions before `BR Xreg` to recover ARM64 Clang/GCC
     * relative jump tables (ADR/ADRP + LDRSW/LDRB/LDRH + ADD + BR).
     */
    private fun recoverSwitchTargets(
        binary: LoadedBinary,
        insns: List<Instruction>,
        brIdx: Int,
        funcStart: Long,
        funcEnd: Long
    ): List<Long> {
        var tableAddr: Long? = null
        var entryBytes = 4
        var shift = 0
        var baseAddr: Long? = null
        val adrpRegs = HashMap<String, Long>()
        val windowStart = maxOf(0, brIdx - 8)
        for (k in windowStart until brIdx) {
            val ins = insns[k]
            when (ins.mnemonic) {
                "adr" -> {
                    val dst = ins.operands.substringBefore(",").trim()
                    val target = ins.targetAddr ?: ins.operands.substringAfter("0x", "").trim().toLongOrNull(16)
                    if (target != null) {
                        adrpRegs[dst] = target
                        if (tableAddr == null) tableAddr = target else baseAddr = target
                    }
                }
                "adrp" -> {
                    val dst = ins.operands.substringBefore(",").trim()
                    val page = ins.targetAddr ?: ins.operands.substringAfter("0x", "").trim().toLongOrNull(16)
                    if (page != null) {
                        adrpRegs[dst] = page
                        if (tableAddr == null) tableAddr = page
                    }
                }
                "add" -> {
                    val encodedShift = tableShift.find(ins.operands)?.groupValues?.get(1)
                    val amount = encodedShift?.let { if (it.startsWith("0x")) it.substring(2).toIntOrNull(16) else it.toIntOrNull() }
                    if (amount != null && amount in 0..4) shift = amount
                    if (ins.operands.contains("#0x")) {
                        val parts = ins.operands.split(",")
                        if (parts.size >= 3) {
                            val dst = parts[0].trim()
                            val src = parts[1].trim()
                            val immHex = parts[2].substringAfter("#0x", "").trim()
                            val imm = immHex.toLongOrNull(16)
                            val page = adrpRegs[src]
                            if (imm != null && page != null && (page and 0xFFFL) == 0L) {
                                val full = page + imm
                                adrpRegs[dst] = full
                                if (tableAddr == null || tableAddr == page) tableAddr = full
                            }
                        }
                    }
                }
                "ldrsw" -> entryBytes = 4
                "ldrh", "ldrsh" -> entryBytes = 2
                "ldrb", "ldrsb" -> entryBytes = 1
            }
        }
        val tAddr = tableAddr ?: baseAddr ?: return emptyList()
        val tOff = BinaryAnalytics.vaddrToFileOffset(binary, tAddr) ?: return emptyList()
        val refBase = baseAddr ?: tAddr
        val targets = LinkedHashSet<Long>()
        val maxCases = 64
        for (c in 0 until maxCases) {
            val off = tOff + c * entryBytes
            if (off < 0 || off + entryBytes > binary.fileSize) break
            val delta: Long = when (entryBytes) {
                1 -> binary.buffer.getByte(off).toLong() shl shift
                2 -> binary.buffer.getU16(off, binary.isLittleEndian).toShort().toLong() shl shift
                else -> binary.buffer.getU32(off, binary.isLittleEndian).toLong() shl shift
            }
            val candidate = refBase + delta
            if ((candidate and 3L) == 0L && candidate in funcStart until funcEnd) {
                targets.add(candidate)
            } else {
                break
            }
        }
        return targets.toList()
    }

    data class CallGraphData(
        val callers: List<String>,
        val callees: List<String>
    )

    fun buildCallGraph(binary: LoadedBinary, func: ElfFunction): CallGraphData {
        val callers = LinkedHashSet<String>()
        val callees = LinkedHashSet<String>()
        val funcStart = func.addr
        val funcEnd = func.addr + maxOf(4L, func.size)

        for (xr in binary.getXrefsTo(func.addr, 100)) {
            if (xr.type == "CALL" || xr.type == "JUMP") {
                val cName = if (ProjectStore.demangleSymbols) CppDemangler.demangleShort(xr.fromFunc, 48) else xr.fromFunc
                val tag = if (xr.type == "JUMP") " [tail]" else ""
                callers.add("$cName @ 0x${xr.fromAddr.toString(16).uppercase()}$tag")
            }
        }

        val insns = binary.decodeFunctionInsns(func, maxInsns = 2048)
        for (insn in insns) {
            val isTailCall = insn.mnemonic == "b" && insn.targetAddr != null && insn.targetAddr !in funcStart until funcEnd
            if (insn.isCall || isTailCall) {
                val target = insn.targetAddr
                if (target != null) {
                    val fn = binary.funcByAddr[target]
                    val name = if (fn != null) ProjectStore.displayNameShort(fn.addr, fn.rawName, 56) else "0x${target.toString(16).uppercase()}"
                    val suffix = if (isTailCall) " [tail]" else ""
                    callees.add("$name$suffix")
                } else {
                    callees.add("${insn.mnemonic} ${insn.operands}")
                }
            }
        }
        return CallGraphData(callers.toList(), callees.toList())
    }
}
