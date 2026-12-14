package com.droidlens.app

import kotlin.math.abs
import kotlin.math.roundToLong

/**
 * Embedded Python-syntax scripting engine with the `hexlens` static-analysis API.
 * Supports def/return, if/elif/else, for/while/break/continue, list literals,
 * arithmetic/bitwise/boolean expressions, lambdas in sorted(), sum comprehensions,
 * % string formatting, and 8 built-in analysis scripts.
 */
object ScriptEngine {

    val DEFAULT_SCRIPT = """
# 1. Library Overview
import hexlens

functions = hexlens.functions()
print(hexlens.name(), "-", hexlens.arch())
print("size     :", hexlens.size(), "bytes")
print("entropy  :", round(hexlens.entropy(), 3), "bits/byte")
print("entry    :", hex(hexlens.entry()))
print("functions:", len(functions))
print("unnamed  :", sum(f.name.startswith("sub_") for f in functions))
print("strings  :", len(hexlens.strings()))
print("imports  :", len(hexlens.imports()))

print("\nBiggest functions:")
for f in sorted(functions, key=lambda f: f.size, reverse=True)[:10]:
    print(" %08X %6d bytes  %s" % (f.addr, f.size, f.name))

# Run hexlens.help() to list every available API function.
""".trimIndent()

    val EXAMPLE_SCRIPTS = linkedMapOf(
        "1. Library Overview" to DEFAULT_SCRIPT,
        "2. JNI & RegisterNatives Finder" to """
# Find JNI_OnLoad, Java_* exports, and RegisterNatives references.
import hexlens

print("=== JNI Inspection:", hexlens.name(), "===")
hits = hexlens.jni_methods()
print("Found", len(hits), "JNI entries:\n")
for h in hits[:50]:
    print(" [%s] %08X  %s :: %s" % (h.kind, h.addr, h.cls, h.method))
if len(hits) == 0:
    print("No JNI symbols or RegisterNatives strings found in this library.")
""".trimIndent(),
        "3. Auto-Namer from Strings (Preview)" to """
# Preview suggested names for unnamed sub_* functions based on unique strings they reference.
import hexlens

def clean_label(s):
    out = s.strip().replace(" ", "_").replace("/", "_").replace(":", "_").replace(".", "_")
    return out[:32]

count = 0
print("=== Auto-Namer Preview (no changes applied) ===")
for s in hexlens.strings():
    refs = hexlens.xrefs(s.addr)
    if len(refs) == 1:
        r = refs[0]
        if r.from_func.startswith("sub_"):
            cand = "str_" + clean_label(s.value)
            print(" %08X  %s -> %s" % (r.from_addr, r.from_func, cand))
            count += 1
            if count >= 30:
                break
print("\nPreviewed", count, "candidates. Use script #4 to apply renames.")
""".trimIndent(),
        "4. Auto-Namer from Strings (Apply)" to """
# Automatically rename unnamed sub_* functions that uniquely reference a descriptive string.
import hexlens

def clean_label(s):
    out = s.strip().replace(" ", "_").replace("/", "_").replace(":", "_").replace(".", "_")
    return out[:32]

funcs_by_name = hexlens.functions()
renamed = 0
for s in hexlens.strings():
    if len(s.value) < 5:
        continue
    refs = hexlens.xrefs(s.addr)
    if len(refs) == 1:
        r = refs[0]
        if r.from_func.startswith("sub_"):
            for f in funcs_by_name:
                if f.name == r.from_func:
                    new_name = "str_" + clean_label(s.value)
                    hexlens.rename(f.addr, new_name)
                    print("Renamed %08X -> %s" % (f.addr, new_name))
                    renamed += 1
                    break
            if renamed >= 25:
                break
print("\nApplied", renamed, "function renames.")
""".trimIndent(),
        "5. Byte Pattern / AOB Scanner" to """
# Scan the binary for a hex byte pattern with ?? wildcards (ARM64 STP X29, X30 prologue).
import hexlens

pattern = "FD 7B ?? A9"
print("Scanning", hexlens.name(), "for AOB pattern:", pattern)
offsets = hexlens.search_bytes(pattern, 40)
print("Matches found:", len(offsets))
for off in offsets[:30]:
    print("  file +0x%08X" % (off,))
""".trimIndent(),
        "6. Section Entropy Inspector" to """
# Compute Shannon entropy (0.0 - 8.0) per ELF section to spot compressed or packed data.
import hexlens

print("File entropy:", round(hexlens.entropy(), 3), "bits/byte\n")
print("%-18s %-4s %10s  %s" % ("SECTION", "FLG", "SIZE", "ENTROPY"))
for sec in hexlens.section_entropy():
    if sec.size > 0:
        flag = "  [HIGH / PACKED?]" if sec.entropy >= 7.2 else ""
        print("%-18s %-4s %10d  %.3f%s" % (sec.name, sec.flags, sec.size, sec.entropy, flag))
""".trimIndent(),
        "7. Top Callers & Hotspot Report" to """
# Rank the most-referenced functions across the binary (hotspots / shared utilities).
import hexlens

print("=== Most Called Functions in", hexlens.name(), "===")
scored = []
for f in hexlens.functions():
    refs = hexlens.xrefs(f.addr)
    if len(refs) > 0:
        scored.append([len(refs), f.addr, f.name])

for item in sorted(scored, key=lambda x: x[0], reverse=True)[:20]:
    print(" %4d xrefs  %08X  %s" % (item[0], item[1], item[2]))
""".trimIndent(),
        "8. IL2CPP Class & Method Dumper" to """
# Inspect classes and methods from a loaded Unity global-metadata.dat file.
import hexlens

classes = hexlens.il2cpp_classes()
methods = hexlens.il2cpp_methods()
print("IL2CPP Classes:", len(classes), "| Methods:", len(methods))
if len(classes) == 0:
    print("Tip: Load global-metadata.dat from the main screen or IL2CPP tab first.")
else:
    print("\nFirst 25 classes:")
    for c in classes[:25]:
        ns = c.namespace + "." if len(c.namespace) > 0 else ""
        print("  %s%s  (methods=%d, fields=%d)" % (ns, c.name, c.methods, c.fields))
""".trimIndent()
    )

    data class PyFunc(val addr: Long, val size: Long, val name: String, val rawName: String, val isPlt: Boolean, val hasStr: Boolean)
    data class PyStr(val addr: Long, val value: String, val section: String)
    data class PyImp(val name: String, val type: String, val addr: Long)
    data class PyInsn(val addr: Long, val mnemonic: String, val operands: String, val comment: String)
    data class PySeg(val type: String, val flags: String, val vaddr: Long, val offset: Long, val size: Long)
    data class PySec(val name: String, val type: String, val flags: String, val addr: Long, val offset: Long, val size: Long, val entropy: Double)
    data class PyXref(val fromAddr: Long, val toAddr: Long, val type: String, val fromFunc: String) {
        override fun toString(): String = "$type from 0x${fromAddr.toString(16)} ($fromFunc)"
    }
    data class PyJni(val addr: Long, val symbol: String, val cls: String, val method: String, val kind: String)
    data class PyIl2Class(val name: String, val namespace: String, val methods: Int, val fields: Int)
    data class PyIl2Method(val name: String, val cls: String, val rva: Long)

    private data class UserDef(
        val params: List<String>,
        val bodyStart: Int,
        val bodyEnd: Int,
        val bodyIndent: Int
    )

    private class ReturnSignal(val value: Any?) : RuntimeException()
    private class BreakSignal : RuntimeException()
    private class ContinueSignal : RuntimeException()

    private class ExecCtx(
        val lines: List<String>,
        val bin: LoadedBinary,
        val renames: MutableMap<Long, String>,
        val comments: MutableMap<Long, String>,
        val bookmarks: MutableMap<Long, String>,
        val onAppendNote: (String) -> Unit,
        val out: StringBuilder,
        val defs: MutableMap<String, UserDef> = HashMap()
    ) {
        var steps = 0
        fun tick() {
            steps++
            if (steps > 250_000) {
                throw IllegalStateException("Script step limit exceeded (250,000 steps) — check for infinite loop.")
            }
        }
    }

    fun run(
        script: String,
        bin: LoadedBinary?,
        renames: MutableMap<Long, String>,
        comments: MutableMap<Long, String>,
        bookmarks: MutableMap<Long, String> = ProjectStore.bookmarks,
        onAppendNote: (String) -> Unit = { txt ->
            ProjectStore.notesText = if (ProjectStore.notesText.isBlank()) txt else "${ProjectStore.notesText}\n$txt"
        }
    ): String {
        if (bin == null) return "Error: No binary is currently open."
        val out = StringBuilder()
        val env = HashMap<String, Any?>()
        val lines = script.replace("\r\n", "\n").split("\n")
        val ctx = ExecCtx(lines, bin, renames, comments, bookmarks, onAppendNote, out)

        try {
            execBlock(0, lines.size, 0, env, ctx)
        } catch (r: ReturnSignal) {
            // Top-level return ends script cleanly
        } catch (e: Exception) {
            out.append("\nScriptError: ${e.message}")
        }
        return out.toString().ifEmpty { "(no output)" }
    }

    private fun execBlock(
        start: Int,
        end: Int,
        baseIndent: Int,
        env: MutableMap<String, Any?>,
        ctx: ExecCtx
    ): Int {
        val lines = ctx.lines
        var i = start
        while (i < end) {
            ctx.tick()
            val raw = lines[i]
            val trimmed = stripInlineComment(raw).trim()
            if (trimmed.isEmpty()) {
                i++
                continue
            }
            val indent = lineIndent(raw)
            if (indent < baseIndent) return i

            if (trimmed.startsWith("import ") || trimmed.startsWith("from ") || trimmed == "pass") {
                i++
                continue
            }
            if (trimmed == "break") throw BreakSignal()
            if (trimmed == "continue") throw ContinueSignal()
            if (trimmed == "return" || trimmed.startsWith("return ")) {
                val retExpr = trimmed.removePrefix("return").trim()
                val v = if (retExpr.isEmpty()) null else evalExpr(retExpr, env, ctx)
                throw ReturnSignal(v)
            }

            // def fname(a, b):
            if (trimmed.startsWith("def ") && trimmed.endsWith(":")) {
                val hdr = trimmed.removePrefix("def ").removeSuffix(":").trim()
                val openP = hdr.indexOf('(')
                val closeP = hdr.lastIndexOf(')')
                require(openP > 0 && closeP > openP) { "Invalid def statement: $trimmed" }
                val fnName = hdr.substring(0, openP).trim()
                val params = hdr.substring(openP + 1, closeP)
                    .split(",")
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                val (bodyStart, bodyEnd, childIndent) = findIndentedBlock(lines, i + 1, end, indent)
                ctx.defs[fnName] = UserDef(params, bodyStart, bodyEnd, childIndent)
                i = bodyEnd
                continue
            }

            // for var in iterable:
            if (trimmed.startsWith("for ") && trimmed.endsWith(":")) {
                val header = trimmed.removePrefix("for ").removeSuffix(":").trim()
                val inIdx = header.indexOf(" in ")
                require(inIdx > 0) { "Invalid for loop: $trimmed" }
                val varSpec = header.substring(0, inIdx).trim()
                val varNames = varSpec.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                val iterExpr = header.substring(inIdx + 4).trim()
                val iterable = toList(evalExpr(iterExpr, env, ctx))
                val (bodyStart, bodyEnd, childIndent) = findIndentedBlock(lines, i + 1, end, indent)
                if (childIndent > indent) {
                    for (item in iterable) {
                        ctx.tick()
                        if (varNames.size == 1) {
                            env[varNames[0]] = item
                        } else if (item is List<*>) {
                            for (k in varNames.indices) {
                                env[varNames[k]] = item.getOrNull(k)
                            }
                        }
                        try {
                            execBlock(bodyStart, bodyEnd, childIndent, env, ctx)
                        } catch (_: ContinueSignal) {
                            continue
                        } catch (_: BreakSignal) {
                            break
                        }
                    }
                }
                i = bodyEnd
                continue
            }

            // while cond:
            if (trimmed.startsWith("while ") && trimmed.endsWith(":")) {
                val condExpr = trimmed.removePrefix("while ").removeSuffix(":").trim()
                val (bodyStart, bodyEnd, childIndent) = findIndentedBlock(lines, i + 1, end, indent)
                if (childIndent > indent) {
                    while (isTruthy(evalExpr(condExpr, env, ctx))) {
                        ctx.tick()
                        try {
                            execBlock(bodyStart, bodyEnd, childIndent, env, ctx)
                        } catch (_: ContinueSignal) {
                            continue
                        } catch (_: BreakSignal) {
                            break
                        }
                    }
                }
                i = bodyEnd
                continue
            }

            // if / elif / else chain
            if (trimmed.startsWith("if ") && trimmed.endsWith(":")) {
                val condExpr = trimmed.removePrefix("if ").removeSuffix(":").trim()
                val (bodyStart, bodyEnd, childIndent) = findIndentedBlock(lines, i + 1, end, indent)
                var executed = false
                if (isTruthy(evalExpr(condExpr, env, ctx))) {
                    if (childIndent > indent) execBlock(bodyStart, bodyEnd, childIndent, env, ctx)
                    executed = true
                }
                var cursor = bodyEnd
                while (cursor < end) {
                    val nextRaw = lines[cursor]
                    val nextTrim = stripInlineComment(nextRaw).trim()
                    if (nextTrim.isEmpty()) {
                        cursor++
                        continue
                    }
                    if (lineIndent(nextRaw) != indent) break
                    if (nextTrim.startsWith("elif ") && nextTrim.endsWith(":")) {
                        val elifCond = nextTrim.removePrefix("elif ").removeSuffix(":").trim()
                        val (eStart, eEnd, eChild) = findIndentedBlock(lines, cursor + 1, end, indent)
                        if (!executed && isTruthy(evalExpr(elifCond, env, ctx))) {
                            if (eChild > indent) execBlock(eStart, eEnd, eChild, env, ctx)
                            executed = true
                        }
                        cursor = eEnd
                    } else if (nextTrim == "else:") {
                        val (eStart, eEnd, eChild) = findIndentedBlock(lines, cursor + 1, end, indent)
                        if (!executed && eChild > indent) {
                            execBlock(eStart, eEnd, eChild, env, ctx)
                        }
                        cursor = eEnd
                        break
                    } else {
                        break
                    }
                }
                i = cursor
                continue
            }

            // Augmented assignments: +=, -=, *=
            val aug = findTopLevelAugAssign(trimmed)
            if (aug != null) {
                val (pos, op) = aug
                val name = trimmed.substring(0, pos).trim()
                val rhs = evalExpr(trimmed.substring(pos + 2).trim(), env, ctx)
                val cur = env[name]
                env[name] = when (op) {
                    "+=" -> applyAdd(cur, rhs)
                    "-=" -> applySub(cur, rhs)
                    "*=" -> applyMul(cur, rhs)
                    else -> rhs
                }
                i++
                continue
            }

            // Simple assignment
            val eqPos = findTopLevelAssign(trimmed)
            if (eqPos > 0) {
                val name = trimmed.substring(0, eqPos).trim()
                val rhs = trimmed.substring(eqPos + 1).trim()
                env[name] = evalExpr(rhs, env, ctx)
            } else {
                evalExpr(trimmed, env, ctx)
            }
            i++
        }
        return i
    }

    private fun lineIndent(raw: String): Int {
        var count = 0
        for (c in raw) {
            if (c == ' ') count++
            else if (c == '\t') count += 4
            else break
        }
        return count
    }

    private fun findIndentedBlock(lines: List<String>, bodyStart: Int, end: Int, parentIndent: Int): Triple<Int, Int, Int> {
        var childIndent = -1
        for (k in bodyStart until end) {
            val t = stripInlineComment(lines[k]).trim()
            if (t.isNotEmpty()) {
                childIndent = lineIndent(lines[k])
                break
            }
        }
        if (childIndent <= parentIndent) return Triple(bodyStart, bodyStart, -1)
        var bodyEnd = bodyStart
        while (bodyEnd < end) {
            val t = stripInlineComment(lines[bodyEnd]).trim()
            if (t.isNotEmpty()) {
                if (lineIndent(lines[bodyEnd]) <= parentIndent) break
            }
            bodyEnd++
        }
        return Triple(bodyStart, bodyEnd, childIndent)
    }

    private fun stripInlineComment(line: String): String {
        var inStr: Char? = null
        for (i in line.indices) {
            val c = line[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || line[i - 1] != '\\')) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == '#') return line.substring(0, i)
        }
        return line
    }

    private fun findTopLevelAugAssign(s: String): Pair<Int, String>? {
        for (op in listOf("+=", "-=", "*=")) {
            val idx = findTopLevelStr(s, op)
            if (idx > 0) return idx to op
        }
        return null
    }

    private fun findTopLevelAssign(s: String): Int {
        var depth = 0
        var inStr: Char? = null
        for (i in s.indices) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || s[i - 1] != '\\')) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == '(' || c == '[' || c == '{') depth++
            if (c == ')' || c == ']' || c == '}') depth--
            if (depth == 0 && c == '=') {
                val prev = if (i > 0) s[i - 1] else ' '
                val next = if (i + 1 < s.length) s[i + 1] else ' '
                if (prev != '=' && prev != '!' && prev != '<' && prev != '>' && prev != '+' && prev != '-' && prev != '*' && next != '=') {
                    return i
                }
            }
        }
        return -1
    }

    private fun evalExpr(exprRaw: String, env: MutableMap<String, Any?>, ctx: ExecCtx): Any? {
        ctx.tick()
        val expr = exprRaw.trim()
        if (expr.isEmpty()) return null

        // Unwrap enclosing parentheses (expr)
        if (expr.startsWith("(") && expr.endsWith(")") && findMatchingOpenParen(expr, expr.length - 1) == 0) {
            val inner = expr.substring(1, expr.length - 1)
            val parts = splitTopLevelArgs(inner)
            if (parts.size == 1) return evalExpr(parts[0], env, ctx)
            return parts.map { evalExpr(it, env, ctx) }
        }

        // Conditional ternary: A if COND else B
        val ifIdx = findTopLevelKeyword(expr, " if ")
        if (ifIdx > 0) {
            val elseIdx = findTopLevelKeyword(expr, " else ", ifIdx + 4)
            if (elseIdx > ifIdx) {
                val a = expr.substring(0, ifIdx)
                val cond = expr.substring(ifIdx + 4, elseIdx)
                val b = expr.substring(elseIdx + 6)
                return if (isTruthy(evalExpr(cond, env, ctx))) evalExpr(a, env, ctx) else evalExpr(b, env, ctx)
            }
        }

        // Boolean OR / AND / NOT
        val orIdx = findTopLevelKeyword(expr, " or ")
        if (orIdx > 0) {
            val l = evalExpr(expr.substring(0, orIdx), env, ctx)
            return if (isTruthy(l)) l else evalExpr(expr.substring(orIdx + 4), env, ctx)
        }
        val andIdx = findTopLevelKeyword(expr, " and ")
        if (andIdx > 0) {
            val l = evalExpr(expr.substring(0, andIdx), env, ctx)
            return if (!isTruthy(l)) l else evalExpr(expr.substring(andIdx + 5), env, ctx)
        }
        if (expr.startsWith("not ")) {
            return !isTruthy(evalExpr(expr.substring(4), env, ctx))
        }

        // Membership: not in / in
        val notInIdx = findTopLevelKeyword(expr, " not in ")
        if (notInIdx > 0) {
            val l = evalExpr(expr.substring(0, notInIdx), env, ctx)
            val r = evalExpr(expr.substring(notInIdx + 8), env, ctx)
            return !checkIn(l, r)
        }
        val inIdx = findTopLevelKeyword(expr, " in ")
        if (inIdx > 0) {
            val l = evalExpr(expr.substring(0, inIdx), env, ctx)
            val r = evalExpr(expr.substring(inIdx + 4), env, ctx)
            return checkIn(l, r)
        }

        // Comparisons: ==, !=, >=, <=, >, < (avoiding << and >> shifts)
        for (op in listOf("==", "!=", ">=", "<=", ">", "<")) {
            val opIdx = findTopLevelCompareOp(expr, op)
            if (opIdx > 0) {
                val l = evalExpr(expr.substring(0, opIdx), env, ctx)
                val r = evalExpr(expr.substring(opIdx + op.length), env, ctx)
                return compareValues(l, r, op)
            }
        }

        // Bitwise |, ^, &
        for (op in listOf("|", "^", "&")) {
            val idx = findLastTopLevelStr(expr, op)
            if (idx > 0) {
                val l = toLong(evalExpr(expr.substring(0, idx), env, ctx))
                val r = toLong(evalExpr(expr.substring(idx + 1), env, ctx))
                return when (op) {
                    "|" -> l or r
                    "^" -> l xor r
                    else -> l and r
                }
            }
        }

        // Shifts <<, >>
        for (op in listOf("<<", ">>")) {
            val idx = findLastTopLevelStr(expr, op)
            if (idx > 0) {
                val l = toLong(evalExpr(expr.substring(0, idx), env, ctx))
                val r = toLong(evalExpr(expr.substring(idx + 2), env, ctx)).toInt()
                return if (op == "<<") (l shl r) else (l shr r)
            }
        }

        // Additive + and binary -
        val addSubIdx = findLastTopLevelAddSub(expr)
        if (addSubIdx > 0) {
            val op = expr[addSubIdx]
            val l = evalExpr(expr.substring(0, addSubIdx), env, ctx)
            val r = evalExpr(expr.substring(addSubIdx + 1), env, ctx)
            return if (op == '+') applyAdd(l, r) else applySub(l, r)
        }

        // String `%` formatting OR numeric modulo / floor-div / multiply
        val mulDivMod = findLastTopLevelMulDivMod(expr)
        if (mulDivMod != null) {
            val (idx, op) = mulDivMod
            if (op == "%") {
                val lhs = evalExpr(expr.substring(0, idx), env, ctx)
                val rhsRaw = expr.substring(idx + 1).trim()
                if (lhs is String) {
                    val args: List<Any?> = if (rhsRaw.startsWith("(") && rhsRaw.endsWith(")")) {
                        splitTopLevelArgs(rhsRaw.substring(1, rhsRaw.length - 1)).map { evalExpr(it, env, ctx) }
                    } else {
                        listOf(evalExpr(rhsRaw, env, ctx))
                    }
                    return pythonPercentFormat(lhs, args)
                }
                val r = toLong(evalExpr(rhsRaw, env, ctx))
                return if (r == 0L) 0L else (toLong(lhs) % r)
            }
            val l = evalExpr(expr.substring(0, idx), env, ctx)
            val r = evalExpr(expr.substring(idx + op.length), env, ctx)
            return when (op) {
                "*" -> applyMul(l, r)
                "//" -> {
                    val rv = toLong(r)
                    if (rv == 0L) 0L else (toLong(l) / rv)
                }
                "/" -> {
                    val rv = toDouble(r)
                    if (rv == 0.0) 0.0 else (toDouble(l) / rv)
                }
                else -> 0L
            }
        }

        // Unary minus
        if (expr.startsWith("-") && expr.length > 1) {
            val v = evalExpr(expr.substring(1), env, ctx)
            return if (v is Double) -v else -toLong(v)
        }

        // List literal [...]
        if (expr.startsWith("[") && expr.endsWith("]") && findMatchingOpenBracket(expr, expr.length - 1) == 0) {
            val inside = expr.substring(1, expr.length - 1).trim()
            if (inside.isEmpty()) return ArrayList<Any?>()
            return splitTopLevelArgs(inside).map { evalExpr(it, env, ctx) }.toMutableList()
        }

        // Slice or index suffix: base[a:b] or base[i]
        if (expr.endsWith("]") && !expr.startsWith("[")) {
            val openBr = findMatchingOpenBracket(expr, expr.length - 1)
            if (openBr > 0) {
                val target = evalExpr(expr.substring(0, openBr), env, ctx)
                val inside = expr.substring(openBr + 1, expr.length - 1).trim()
                if (target is List<*>) {
                    if (inside.contains(":")) {
                        val parts = inside.split(":")
                        val startIdx = if (parts[0].isBlank()) 0 else toLong(evalExpr(parts[0], env, ctx)).toInt()
                        val endIdx = if (parts.getOrNull(1).isNullOrBlank()) target.size else toLong(evalExpr(parts[1], env, ctx)).toInt()
                        val s = resolveSliceIdx(startIdx, target.size)
                        val e = resolveSliceIdx(endIdx, target.size).coerceAtLeast(s)
                        return target.subList(s, e)
                    } else {
                        val rawIdx = toLong(evalExpr(inside, env, ctx)).toInt()
                        val idx = if (rawIdx < 0) target.size + rawIdx else rawIdx
                        return target.getOrNull(idx)
                    }
                } else if (target is String) {
                    if (inside.contains(":")) {
                        val parts = inside.split(":")
                        val startIdx = if (parts[0].isBlank()) 0 else toLong(evalExpr(parts[0], env, ctx)).toInt()
                        val endIdx = if (parts.getOrNull(1).isNullOrBlank()) target.length else toLong(evalExpr(parts[1], env, ctx)).toInt()
                        val s = resolveSliceIdx(startIdx, target.length)
                        val e = resolveSliceIdx(endIdx, target.length).coerceAtLeast(s)
                        return target.substring(s, e)
                    } else {
                        val rawIdx = toLong(evalExpr(inside, env, ctx)).toInt()
                        val idx = if (rawIdx < 0) target.length + rawIdx else rawIdx
                        return target.getOrNull(idx)?.toString()
                    }
                }
            }
        }

        // String literal
        if ((expr.startsWith("\"") && expr.endsWith("\"") && expr.length >= 2) ||
            (expr.startsWith("'") && expr.endsWith("'") && expr.length >= 2)
        ) {
            return expr.substring(1, expr.length - 1)
                .replace("\\n", "\n")
                .replace("\\t", "\t")
        }

        // Literals
        if (expr == "True") return true
        if (expr == "False") return false
        if (expr == "None") return null
        if (expr.startsWith("0x") || expr.startsWith("0X")) {
            return expr.substring(2).toLongOrNull(16) ?: 0L
        }
        expr.toLongOrNull()?.let { return it }
        if (expr.contains(".")) {
            expr.toDoubleOrNull()?.let { return it }
        }

        // Function / method call
        if (expr.endsWith(")")) {
            val openParen = findMatchingOpenParen(expr, expr.length - 1)
            if (openParen > 0) {
                val callee = expr.substring(0, openParen).trim()
                val argsRaw = expr.substring(openParen + 1, expr.length - 1)
                return evalCall(callee, argsRaw, env, ctx)
            }
        }

        // Dotted attribute access
        val dotIdx = findLastTopLevelDot(expr)
        if (dotIdx > 0) {
            val obj = evalExpr(expr.substring(0, dotIdx), env, ctx)
            val attr = expr.substring(dotIdx + 1).trim()
            return getAttr(obj, attr)
        }

        return env[expr]
    }

    private fun resolveSliceIdx(raw: Int, len: Int): Int {
        val adjusted = if (raw < 0) len + raw else raw
        return adjusted.coerceIn(0, len)
    }

    private fun evalCall(callee: String, argsRaw: String, env: MutableMap<String, Any?>, ctx: ExecCtx): Any? {
        // Generator inside sum(...)
        if (callee == "sum" && argsRaw.contains(" for ") && argsRaw.contains(" in ")) {
            val forIdx = argsRaw.indexOf(" for ")
            val inIdx = argsRaw.indexOf(" in ", forIdx + 5)
            val mapExpr = argsRaw.substring(0, forIdx).trim()
            val vName = argsRaw.substring(forIdx + 5, inIdx).trim()
            val listExpr = argsRaw.substring(inIdx + 4).trim()
            val items = toList(evalExpr(listExpr, env, ctx))
            var total = 0L
            for (item in items) {
                env[vName] = item
                val v = evalExpr(mapExpr, env, ctx)
                total += when (v) {
                    is Boolean -> if (v) 1L else 0L
                    is Number -> v.toLong()
                    else -> 0L
                }
            }
            return total
        }

        if (callee == "sorted") {
            val args = splitTopLevelArgs(argsRaw)
            val list = toList(evalExpr(args[0], env, ctx)).toMutableList()
            var keyParam = "x"
            var keyBody = "x"
            var hasKey = false
            var reverse = false
            for (a in args.drop(1)) {
                val t = a.trim()
                if (t.startsWith("reverse=")) {
                    reverse = t.removePrefix("reverse=").trim() == "True"
                } else if (t.startsWith("key=")) {
                    val lam = t.removePrefix("key=").trim()
                    if (lam.startsWith("lambda ")) {
                        val colon = lam.indexOf(':')
                        if (colon > 0) {
                            keyParam = lam.substring(7, colon).trim()
                            keyBody = lam.substring(colon + 1).trim()
                            hasKey = true
                        }
                    }
                }
            }
            list.sortWith { a, b ->
                val ka = if (hasKey) { env[keyParam] = a; toDouble(evalExpr(keyBody, env, ctx)) } else toDouble(a)
                val kb = if (hasKey) { env[keyParam] = b; toDouble(evalExpr(keyBody, env, ctx)) } else toDouble(b)
                if (reverse) kb.compareTo(ka) else ka.compareTo(kb)
            }
            return list
        }

        val argParts = if (argsRaw.isBlank()) emptyList() else splitTopLevelArgs(argsRaw)
        val args = argParts.map { evalExpr(it, env, ctx) }

        // User-defined def function
        val userDef = ctx.defs[callee]
        if (userDef != null) {
            val localEnv = HashMap(env)
            for (k in userDef.params.indices) {
                localEnv[userDef.params[k]] = args.getOrNull(k)
            }
            return try {
                if (userDef.bodyIndent >= 0) {
                    execBlock(userDef.bodyStart, userDef.bodyEnd, userDef.bodyIndent, localEnv, ctx)
                }
                null
            } catch (r: ReturnSignal) {
                r.value
            }
        }

        // Built-in Python functions
        when (callee) {
            "print" -> {
                ctx.out.append(args.joinToString(" ") { it?.toString() ?: "None" }).append("\n")
                return null
            }
            "len" -> {
                return when (val v = args.firstOrNull()) {
                    is List<*> -> v.size.toLong()
                    is String -> v.length.toLong()
                    else -> 0L
                }
            }
            "sum" -> {
                val items = toList(args.firstOrNull())
                var total = 0L
                for (x in items) total += toLong(x)
                return total
            }
            "hex" -> return "0x${java.lang.Long.toHexString(toLong(args.firstOrNull()))}"
            "int" -> {
                val v = args.firstOrNull()
                val base = args.getOrNull(1)?.let { toLong(it).toInt() } ?: 10
                return if (v is String) {
                    val s = v.trim().removePrefix("0x").removePrefix("0X")
                    s.toLongOrNull(base) ?: 0L
                } else {
                    toLong(v)
                }
            }
            "float" -> return toDouble(args.firstOrNull())
            "str" -> return args.firstOrNull()?.toString() ?: ""
            "abs" -> {
                val v = args.firstOrNull()
                return if (v is Double) abs(v) else abs(toLong(v))
            }
            "min" -> {
                val list = if (args.size == 1 && args[0] is List<*>) toList(args[0]) else args
                return list.minByOrNull { toDouble(it) }
            }
            "max" -> {
                val list = if (args.size == 1 && args[0] is List<*>) toList(args[0]) else args
                return list.maxByOrNull { toDouble(it) }
            }
            "round" -> {
                val v = toDouble(args.firstOrNull())
                val digits = args.getOrNull(1)?.let { toLong(it).toInt().coerceIn(0, 6) } ?: 0
                if (digits == 0) return v.roundToLong()
                var factor = 1.0
                repeat(digits) { factor *= 10.0 }
                return (v * factor).roundToLong() / factor
            }
            "range" -> {
                val start: Long
                val stop: Long
                val step: Long
                when (args.size) {
                    1 -> { start = 0L; stop = toLong(args[0]); step = 1L }
                    2 -> { start = toLong(args[0]); stop = toLong(args[1]); step = 1L }
                    else -> { start = toLong(args.getOrNull(0)); stop = toLong(args.getOrNull(1)); step = toLong(args.getOrNull(2) ?: 1L) }
                }
                if (step == 0L) return emptyList<Long>()
                val out = ArrayList<Long>()
                var cur = start
                while ((step > 0 && cur < stop) || (step < 0 && cur > stop)) {
                    out.add(cur)
                    cur += step
                    if (out.size >= 50_000) break
                }
                return out
            }
            "enumerate" -> {
                val list = toList(args.firstOrNull())
                return list.mapIndexed { idx, item -> listOf(idx.toLong(), item) }
            }
            "list" -> return toList(args.firstOrNull()).toMutableList()
        }

        // hexlens.* API
        if (callee.startsWith("hexlens.")) {
            val bin = ctx.bin
            return when (callee.removePrefix("hexlens.")) {
                "name" -> bin.fileName
                "arch" -> bin.machineName
                "size" -> bin.fileSize.toLong()
                "sha256" -> bin.sha256
                "entry" -> bin.entryPoint
                "functions" -> bin.functions.map {
                    val disp = ctx.renames[it.addr] ?: if (ProjectStore.demangleSymbols) CppDemangler.demangle(it.rawName) else it.rawName
                    PyFunc(it.addr, it.size, disp, it.rawName, it.isPlt, it.hasStrRef)
                }
                "strings" -> bin.strings.map { PyStr(it.addr, it.value, it.section) }
                "imports" -> bin.imports.map { PyImp(CppDemangler.demangle(it.name), it.type, it.addr) }
                "segments" -> bin.segments.map { PySeg(it.type, it.flags, it.vaddr, it.offset, it.filesz) }
                "sections", "section_entropy" -> BinaryAnalytics.sectionEntropies(bin).map {
                    PySec(it.name, "", it.flags, it.addr, it.offset, it.size, it.entropy)
                }
                "entropy" -> BinaryAnalytics.computeEntropy(bin.buffer)
                "demangle" -> CppDemangler.demangle(args.firstOrNull()?.toString() ?: "")
                "search_bytes" -> {
                    val pat = args.getOrNull(0)?.toString() ?: ""
                    val limit = toLong(args.getOrNull(1) ?: 100L).toInt().coerceIn(1, 500)
                    BinaryAnalytics.searchPattern(bin.buffer, pat, limit).map { it.toLong() }
                }
                "jni_methods" -> BinaryAnalytics.findJniMethods(bin, ctx.renames).map {
                    PyJni(it.addr, it.symbol, it.javaClass, it.javaMethod, it.kind)
                }
                "il2cpp_classes" -> ProjectStore.activeIl2Cpp?.classes?.map {
                    PyIl2Class(it.name, it.namespace, it.methodCount, it.fieldCount)
                } ?: emptyList<PyIl2Class>()
                "il2cpp_methods" -> ProjectStore.activeIl2Cpp?.methods?.map {
                    PyIl2Method(it.name, it.className, it.rva)
                } ?: emptyList<PyIl2Method>()
                "xrefs" -> {
                    val addr = toLong(args.firstOrNull())
                    bin.getXrefsTo(addr, 200).map { PyXref(it.fromAddr, it.toAddr, it.type, it.fromFunc) }
                }
                "disasm" -> {
                    val addr = toLong(args.getOrNull(0))
                    val count = toLong(args.getOrNull(1) ?: 16L).toInt().coerceIn(1, 200)
                    bin.decodeRangeFromAddr(addr, count).map { PyInsn(it.addr, it.mnemonic, it.operands, it.autoComment) }
                }
                "rename" -> {
                    val addr = toLong(args.getOrNull(0))
                    val name = args.getOrNull(1)?.toString() ?: ""
                    if (name.isNotEmpty()) ctx.renames[addr] = name
                    true
                }
                "comment" -> {
                    val addr = toLong(args.getOrNull(0))
                    val text = args.getOrNull(1)?.toString() ?: ""
                    ctx.comments[addr] = text
                    true
                }
                "bookmark" -> {
                    val addr = toLong(args.getOrNull(0))
                    val label = args.getOrNull(1)?.toString().orEmpty().ifBlank { "bm_${addr.toString(16).uppercase()}" }
                    ctx.bookmarks[addr] = label
                    true
                }
                "save_note" -> {
                    val text = args.firstOrNull()?.toString() ?: ""
                    if (text.isNotEmpty()) ctx.onAppendNote(text)
                    true
                }
                "help" -> {
                    val helpText = """
hexlens API (v1.2.0):
  hexlens.name(), arch(), size(), sha256(), entry()
  hexlens.functions()        -> [addr, size, name, raw_name, is_plt, has_str]
  hexlens.strings()          -> [addr, value, section]
  hexlens.imports()          -> [name, type, addr]
  hexlens.segments()         -> [type, flags, vaddr, offset, size]
  hexlens.sections() / section_entropy() -> [name, flags, addr, offset, size, entropy]
  hexlens.entropy()          -> float (0.0..8.0)
  hexlens.disasm(addr, cnt)  -> [addr, mnemonic, operands, comment]
  hexlens.xrefs(addr)        -> [from_addr, to_addr, type, from_func]
  hexlens.demangle(sym)      -> C++ demangled string
  hexlens.search_bytes(pat, max=100) -> list of file offsets (supports ?? wildcards)
  hexlens.jni_methods()      -> [addr, symbol, cls, method, kind]
  hexlens.il2cpp_classes()   -> [name, namespace, methods, fields]
  hexlens.il2cpp_methods()   -> [name, cls, rva]
  hexlens.rename(addr, name), comment(addr, text), bookmark(addr, label), save_note(text)
""".trimIndent()
                    ctx.out.append(helpText).append("\n")
                    helpText
                }
                else -> null
            }
        }

        // Methods on String / MutableList
        val lastDot = findLastTopLevelDot(callee)
        if (lastDot > 0) {
            val target = evalExpr(callee.substring(0, lastDot), env, ctx)
            val method = callee.substring(lastDot + 1)
            if (target is String) {
                return when (method) {
                    "startswith" -> target.startsWith(args.firstOrNull()?.toString() ?: "")
                    "endswith" -> target.endsWith(args.firstOrNull()?.toString() ?: "")
                    "lower" -> target.lowercase()
                    "upper" -> target.uppercase()
                    "strip" -> target.trim()
                    "replace" -> target.replace(args.getOrNull(0)?.toString() ?: "", args.getOrNull(1)?.toString() ?: "")
                    "split" -> {
                        val sep = args.firstOrNull()?.toString()
                        if (sep.isNullOrEmpty()) target.trim().split(Regex("\\s+")) else target.split(sep)
                    }
                    "find" -> target.indexOf(args.firstOrNull()?.toString() ?: "").toLong()
                    "contains" -> target.contains(args.firstOrNull()?.toString() ?: "")
                    else -> null
                }
            }
            if (target is MutableList<*>) {
                @Suppress("UNCHECKED_CAST")
                val mList = target as MutableList<Any?>
                return when (method) {
                    "append" -> { mList.add(args.firstOrNull()); null }
                    "extend" -> { mList.addAll(toList(args.firstOrNull())); null }
                    else -> null
                }
            }
        }
        return null
    }

    private fun getAttr(obj: Any?, attr: String): Any? = when (obj) {
        is PyFunc -> when (attr) {
            "addr" -> obj.addr
            "size" -> obj.size
            "name" -> obj.name
            "raw_name" -> obj.rawName
            "is_plt" -> obj.isPlt
            "has_str" -> obj.hasStr
            else -> null
        }
        is PyStr -> when (attr) {
            "addr" -> obj.addr
            "value" -> obj.value
            "section" -> obj.section
            else -> null
        }
        is PyImp -> when (attr) {
            "name" -> obj.name
            "type" -> obj.type
            "addr" -> obj.addr
            else -> null
        }
        is PyInsn -> when (attr) {
            "addr" -> obj.addr
            "mnemonic" -> obj.mnemonic
            "operands" -> obj.operands
            "comment" -> obj.comment
            else -> null
        }
        is PySeg -> when (attr) {
            "type" -> obj.type
            "flags" -> obj.flags
            "vaddr" -> obj.vaddr
            "offset" -> obj.offset
            "size" -> obj.size
            else -> null
        }
        is PySec -> when (attr) {
            "name" -> obj.name
            "flags" -> obj.flags
            "addr" -> obj.addr
            "offset" -> obj.offset
            "size" -> obj.size
            "entropy" -> obj.entropy
            else -> null
        }
        is PyXref -> when (attr) {
            "from_addr" -> obj.fromAddr
            "to_addr" -> obj.toAddr
            "type" -> obj.type
            "from_func" -> obj.fromFunc
            else -> null
        }
        is PyJni -> when (attr) {
            "addr" -> obj.addr
            "symbol" -> obj.symbol
            "cls" -> obj.cls
            "method" -> obj.method
            "kind" -> obj.kind
            else -> null
        }
        is PyIl2Class -> when (attr) {
            "name" -> obj.name
            "namespace" -> obj.namespace
            "methods" -> obj.methods.toLong()
            "fields" -> obj.fields.toLong()
            else -> null
        }
        is PyIl2Method -> when (attr) {
            "name" -> obj.name
            "cls" -> obj.cls
            "rva" -> obj.rva
            else -> null
        }
        else -> null
    }

    private fun applyAdd(l: Any?, r: Any?): Any {
        if (l is String || r is String) return "${l ?: ""}${r ?: ""}"
        if (l is List<*> && r is List<*>) return (l + r).toMutableList()
        if (l is Double || r is Double) return toDouble(l) + toDouble(r)
        return toLong(l) + toLong(r)
    }

    private fun applySub(l: Any?, r: Any?): Any {
        if (l is Double || r is Double) return toDouble(l) - toDouble(r)
        return toLong(l) - toLong(r)
    }

    private fun applyMul(l: Any?, r: Any?): Any {
        if (l is String && r is Number) return l.repeat(r.toInt().coerceIn(0, 1000))
        if (l is Double || r is Double) return toDouble(l) * toDouble(r)
        return toLong(l) * toLong(r)
    }

    private fun checkIn(l: Any?, r: Any?): Boolean = when (r) {
        is String -> r.contains(l?.toString() ?: "")
        is List<*> -> r.any { it == l || (it is Number && l is Number && it.toLong() == l.toLong()) }
        else -> false
    }

    private fun toList(v: Any?): List<Any?> = when (v) {
        is List<*> -> v
        is String -> v.map { it.toString() }
        else -> emptyList()
    }

    private fun pythonPercentFormat(fmt: String, args: List<Any?>): String {
        val regex = Regex("%[-+ 0#]*\\d*(?:\\.\\d+)?[dXxsof]")
        var idx = 0
        return regex.replace(fmt) { m ->
            val arg = args.getOrNull(idx++)
            val spec = m.value
            val type = spec.last()
            val body = spec.substring(1, spec.length - 1)
            val leftAlign = body.contains("-")
            val cleanBody = body.replace("-", "")
            val prec = if (cleanBody.contains(".")) cleanBody.substringAfter(".").toIntOrNull() ?: 3 else 3
            val widthPart = cleanBody.substringBefore(".")
            val zeroPad = widthPart.startsWith("0")
            val width = widthPart.toIntOrNull() ?: 0
            val formatted = when (type) {
                'd' -> toLong(arg).toString()
                'x' -> java.lang.Long.toHexString(toLong(arg))
                'X' -> java.lang.Long.toHexString(toLong(arg)).uppercase()
                'f' -> "%.${prec}f".format(toDouble(arg))
                else -> arg?.toString() ?: ""
            }
            if (width > formatted.length) {
                val padChar = if (zeroPad && !leftAlign && (type == 'd' || type == 'x' || type == 'X' || type == 'f')) '0' else ' '
                val pad = padChar.toString().repeat(width - formatted.length)
                if (leftAlign) formatted + pad else pad + formatted
            } else {
                formatted
            }
        }
    }

    private fun toLong(v: Any?): Long = when (v) {
        is Long -> v
        is Int -> v.toLong()
        is Double -> v.toLong()
        is Number -> v.toLong()
        is Boolean -> if (v) 1L else 0L
        is String -> v.trim().toLongOrNull() ?: 0L
        else -> 0L
    }

    private fun toDouble(v: Any?): Double = when (v) {
        is Double -> v
        is Number -> v.toDouble()
        is Boolean -> if (v) 1.0 else 0.0
        is String -> v.trim().toDoubleOrNull() ?: 0.0
        else -> 0.0
    }

    private fun isTruthy(v: Any?): Boolean = when (v) {
        null -> false
        is Boolean -> v
        is Double -> v != 0.0
        is Number -> v.toLong() != 0L
        is String -> v.isNotEmpty()
        is List<*> -> v.isNotEmpty()
        else -> true
    }

    private fun compareValues(l: Any?, r: Any?, op: String): Boolean {
        if (l is Number && r is Number) {
            val a = l.toDouble()
            val b = r.toDouble()
            return when (op) {
                "==" -> a == b
                "!=" -> a != b
                ">" -> a > b
                "<" -> a < b
                ">=" -> a >= b
                "<=" -> a <= b
                else -> false
            }
        }
        val ls = l?.toString() ?: ""
        val rs = r?.toString() ?: ""
        return when (op) {
            "==" -> ls == rs
            "!=" -> ls != rs
            ">" -> ls > rs
            "<" -> ls < rs
            ">=" -> ls >= rs
            "<=" -> ls <= rs
            else -> false
        }
    }

    private fun splitTopLevelArgs(s: String): List<String> {
        val out = ArrayList<String>()
        var depth = 0
        var inStr: Char? = null
        var start = 0
        for (i in s.indices) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || s[i - 1] != '\\')) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == '(' || c == '[' || c == '{') depth++
            if (c == ')' || c == ']' || c == '}') depth--
            if (depth == 0 && c == ',') {
                out.add(s.substring(start, i).trim())
                start = i + 1
            }
        }
        if (start <= s.length) {
            val tail = s.substring(start).trim()
            if (tail.isNotEmpty()) out.add(tail)
        }
        return out
    }

    private fun findLastTopLevelAddSub(s: String): Int {
        var depth = 0
        var inStr: Char? = null
        var last = -1
        for (i in s.indices) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || s[i - 1] != '\\')) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == '(' || c == '[' || c == '{') depth++
            if (c == ')' || c == ']' || c == '}') depth--
            if (depth == 0 && (c == '+' || c == '-') && i > 0) {
                // Skip unary sign after operator or keyword
                var p = i - 1
                while (p >= 0 && s[p] == ' ') p--
                if (p >= 0 && s[p] !in listOf('(', '[', ',', '=', '+', '-', '*', '/', '%', '<', '>', '&', '|', '^', ':')) {
                    last = i
                }
            }
        }
        return last
    }

    private fun findLastTopLevelMulDivMod(s: String): Pair<Int, String>? {
        var depth = 0
        var inStr: Char? = null
        var last: Pair<Int, String>? = null
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || s[i - 1] != '\\')) inStr = null
                i++; continue
            }
            if (c == '"' || c == '\'') { inStr = c; i++; continue }
            if (c == '(' || c == '[' || c == '{') depth++
            if (c == ')' || c == ']' || c == '}') depth--
            if (depth == 0 && i > 0) {
                if (c == '/' && i + 1 < s.length && s[i + 1] == '/') {
                    last = i to "//"
                    i += 2
                    continue
                } else if (c == '*' || c == '/' || c == '%') {
                    last = i to c.toString()
                }
            }
            i++
        }
        return last
    }

    private fun findTopLevelStr(s: String, sub: String): Int {
        var depth = 0
        var inStr: Char? = null
        for (i in 0..s.length - sub.length) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || s[i - 1] != '\\')) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == '(' || c == '[' || c == '{') depth++
            if (c == ')' || c == ']' || c == '}') depth--
            if (depth == 0 && s.regionMatches(i, sub, 0, sub.length)) return i
        }
        return -1
    }

    private fun findTopLevelCompareOp(s: String, op: String): Int {
        var depth = 0
        var inStr: Char? = null
        for (i in 0..s.length - op.length) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || s[i - 1] != '\\')) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == '(' || c == '[' || c == '{') depth++
            if (c == ')' || c == ']' || c == '}') depth--
            if (depth == 0 && s.regionMatches(i, op, 0, op.length)) {
                if (op == "<") {
                    val prev = if (i > 0) s[i - 1] else '\u0000'
                    val next = if (i + 1 < s.length) s[i + 1] else '\u0000'
                    if (prev == '<' || next == '<' || next == '=') continue
                } else if (op == ">") {
                    val prev = if (i > 0) s[i - 1] else '\u0000'
                    val next = if (i + 1 < s.length) s[i + 1] else '\u0000'
                    if (prev == '>' || next == '>' || next == '=') continue
                }
                return i
            }
        }
        return -1
    }

    private fun findLastTopLevelStr(s: String, sub: String): Int {
        var depth = 0
        var inStr: Char? = null
        var last = -1
        for (i in 0..s.length - sub.length) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || s[i - 1] != '\\')) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == '(' || c == '[' || c == '{') depth++
            if (c == ')' || c == ']' || c == '}') depth--
            if (depth == 0 && s.regionMatches(i, sub, 0, sub.length)) last = i
        }
        return last
    }

    private fun findTopLevelKeyword(s: String, kw: String, from: Int = 0): Int {
        var depth = 0
        var inStr: Char? = null
        for (i in from..s.length - kw.length) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || s[i - 1] != '\\')) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == '(' || c == '[' || c == '{') depth++
            if (c == ')' || c == ']' || c == '}') depth--
            if (depth == 0 && s.regionMatches(i, kw, 0, kw.length)) return i
        }
        return -1
    }

    private fun findLastTopLevelDot(s: String): Int {
        var depth = 0
        var inStr: Char? = null
        var last = -1
        for (i in s.indices) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr && (i == 0 || s[i - 1] != '\\')) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == '(' || c == '[' || c == '{') depth++
            if (c == ')' || c == ']' || c == '}') depth--
            if (depth == 0 && c == '.') last = i
        }
        return last
    }

    private fun findMatchingOpenParen(s: String, closeIdx: Int): Int {
        var depth = 0
        var inStr: Char? = null
        for (i in closeIdx downTo 0) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == ')') depth++
            if (c == '(') {
                depth--
                if (depth == 0) return i
            }
        }
        return -1
    }

    private fun findMatchingOpenBracket(s: String, closeIdx: Int): Int {
        var depth = 0
        var inStr: Char? = null
        for (i in closeIdx downTo 0) {
            val c = s[i]
            if (inStr != null) {
                if (c == inStr) inStr = null
                continue
            }
            if (c == '"' || c == '\'') { inStr = c; continue }
            if (c == ']') depth++
            if (c == '[') {
                depth--
                if (depth == 0) return i
            }
        }
        return -1
    }
}
