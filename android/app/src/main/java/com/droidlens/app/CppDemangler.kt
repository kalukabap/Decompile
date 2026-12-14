package com.droidlens.app

/**
 * Self-contained Itanium C++ ABI symbol demangler (_Z...) tailored for Android NDK / Clang AArch64 libraries.
 * Handles nested names, std:: abbreviations, templates, constructors/destructors, operators,
 * vtables/typeinfo, cv/ref qualifiers, and substitutions with strict bounds/depth guards.
 */
object CppDemangler {

    private val cache = object : LinkedHashMap<String, String>(512, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?): Boolean = size > 4096
    }

    @Synchronized
    fun demangle(raw: String): String {
        if (raw.length < 3) return raw
        val isPlt = raw.endsWith("@plt")
        val base = if (isPlt) raw.removeSuffix("@plt") else raw
        val isItanium = base.startsWith("_Z")
        val isRustV0 = base.startsWith("_R")
        if (!isItanium && !isRustV0) return raw

        cache[raw]?.let { return it }
        val result = try {
            val parsed = if (isRustV0) {
                demangleRustV0(base)
            } else {
                val parser = Parser(base)
                parser.parseMangledName()
            }
            if (parsed.isNullOrBlank()) raw else if (isPlt) "$parsed@plt" else parsed
        } catch (_: Exception) {
            raw
        }
        cache[raw] = result
        return result
    }

    /**
     * Lightweight RFC 2603 Rust v0 (_R...) path demangler for Android Rust NDK libraries.
     * Recovers crate::module::item paths and strips disambiguator hashes cleanly.
     */
    private fun demangleRustV0(s: String): String? {
        if (!s.startsWith("_R") || s.length < 4) return null
        var pos = 2
        // Optional version digits
        while (pos < s.length && s[pos].isDigit()) pos++
        val segments = ArrayList<String>()
        var steps = 0

        fun readBase62(): Int {
            var v = 0
            while (pos < s.length && s[pos] != '_') {
                val c = s[pos++]
                val d = when (c) {
                    in '0'..'9' -> c - '0'
                    in 'a'..'z' -> (c - 'a') + 10
                    in 'A'..'Z' -> (c - 'A') + 36
                    else -> break
                }
                v = v * 62 + d
            }
            if (pos < s.length && s[pos] == '_') pos++
            return v
        }

        fun readIdent(): String? {
            if (pos >= s.length) return null
            if (s[pos] == 's') {
                pos++
                readBase62()
            }
            val isPuny = pos < s.length && s[pos] == 'u'
            if (isPuny) pos++
            var len = 0
            var digits = 0
            while (pos < s.length && s[pos].isDigit() && digits < 5) {
                len = len * 10 + (s[pos++] - '0')
                digits++
            }
            if (digits == 0 || len <= 0) return null
            if (pos < s.length && s[pos] == '_') pos++
            if (pos + len > s.length) return null
            val out = s.substring(pos, pos + len)
            pos += len
            return out
        }

        fun parsePath(depth: Int): Boolean {
            if (depth > 24 || pos >= s.length || steps++ > 96) return false
            return when (val tag = s[pos++]) {
                'C' -> {
                    val ident = readIdent() ?: return false
                    segments.add(ident)
                    true
                }
                'N' -> {
                    if (pos >= s.length) return false
                    val ns = s[pos++]
                    if (!parsePath(depth + 1)) return false
                    val ident = readIdent()
                    if (!ident.isNullOrEmpty()) {
                        segments.add(ident)
                    } else if (ns == 'C') {
                        segments.add("{closure}")
                    } else if (ns == 'S') {
                        segments.add("{shim}")
                    }
                    true
                }
                'M', 'X', 'Y' -> {
                    // Inherent / Trait impl: skip optional disambiguator + path
                    if (tag == 'M' && pos < s.length && s[pos] == 's') {
                        pos++
                        readBase62()
                    }
                    parsePath(depth + 1)
                }
                'I' -> {
                    // Generic args on path: I <path> <generic-args...> E
                    if (!parsePath(depth + 1)) return false
                    var argDepth = 1
                    while (pos < s.length && argDepth > 0) {
                        val ch = s[pos++]
                        when (ch) {
                            'I', 'T', 'K', 'F' -> argDepth++
                            'E' -> argDepth--
                        }
                    }
                    true
                }
                'B' -> {
                    readBase62()
                    true
                }
                else -> false
            }
        }

        if (!parsePath(0) || segments.isEmpty()) return null
        return segments.joinToString("::")
    }

    /**
     * Compact display version: keeps class::method(args) readable without overflowing narrow phone lines.
     */
    fun demangleShort(raw: String, maxLen: Int = 64): String {
        val full = demangle(raw)
        if (full.length <= maxLen) return full
        val paren = full.indexOf('(')
        if (paren > 0 && paren < maxLen - 5) {
            val suffix = if (full.endsWith("@plt")) "(...)@plt" else "(...)"
            return full.substring(0, paren) + suffix
        }
        return full.take(maxLen - 3) + "..."
    }

    private class Parser(private val s: String) {
        private var pos = 0
        private var depth = 0
        private val subs = ArrayList<String>(16)

        private fun eof(): Boolean = pos >= s.length
        private fun peek(): Char = if (pos < s.length) s[pos] else '\u0000'
        private fun peekAt(offset: Int): Char = if (pos + offset < s.length) s[pos + offset] else '\u0000'

        private fun enter(): Boolean {
            depth++
            return depth <= 32
        }

        private fun leave() {
            depth--
        }

        fun parseMangledName(): String? {
            if (!s.startsWith("_Z")) return null
            pos = 2
            if (eof()) return null

            // Special names: vtable, typeinfo, thunks, guard variables
            if (peek() == 'T') {
                pos++
                val tag = if (!eof()) s[pos++] else return null
                return when (tag) {
                    'V' -> "vtable for ${parseType() ?: return null}"
                    'I' -> "typeinfo for ${parseType() ?: return null}"
                    'S' -> "typeinfo name for ${parseType() ?: return null}"
                    'T' -> "VTT for ${parseType() ?: return null}"
                    'h' -> {
                        skipNumberWithSign()
                        if (peek() == '_') pos++
                        "non-virtual thunk to ${parseEncoding() ?: return null}"
                    }
                    'v' -> {
                        skipNumberWithSign()
                        if (peek() == '_') pos++
                        skipNumberWithSign()
                        if (peek() == '_') pos++
                        "virtual thunk to ${parseEncoding() ?: return null}"
                    }
                    else -> null
                }
            }
            if (peek() == 'G' && peekAt(1) == 'V') {
                pos += 2
                return "guard variable for ${parseName() ?: return null}"
            }
            return parseEncoding()
        }

        private fun skipNumberWithSign() {
            if (peek() == 'n') pos++
            while (!eof() && peek().isDigit()) pos++
        }

        private fun parseEncoding(): String? {
            if (!enter()) return null
            try {
                val (name, isConst) = parseNameWithQual() ?: return null
                if (eof() || peek() == 'E') return name
                // Bare function types follow for non-data symbols
                val params = ArrayList<String>()
                while (!eof() && peek() != 'E') {
                    val before = pos
                    val t = parseType() ?: break
                    if (pos == before) break
                    params.add(t)
                    if (params.size >= 24) break
                }
                val paramStr = when {
                    params.isEmpty() -> ""
                    params.size == 1 && params[0] == "void" -> "()"
                    else -> "(${params.joinToString(", ")})"
                }
                val qual = if (isConst) " const" else ""
                return "$name$paramStr$qual"
            } finally {
                leave()
            }
        }

        private fun parseName(): String? = parseNameWithQual()?.first

        private fun parseNameWithQual(): Pair<String, Boolean>? {
            if (!enter()) return null
            try {
                if (eof()) return null
                return when (peek()) {
                    'N' -> parseNestedName()
                    'S' -> {
                        val sub = parseSubstitution() ?: return null
                        if (!eof() && peek().isDigit()) {
                            val id = parseSourceName() ?: return sub to false
                            val combined = if (sub.endsWith("::")) "$sub$id" else "$sub::$id"
                            if (peek() == 'I') {
                                val tpl = parseTemplateArgs() ?: ""
                                val full = "$combined$tpl"
                                addSub(full)
                                full to false
                            } else {
                                combined to false
                            }
                        } else {
                            sub to false
                        }
                    }
                    else -> {
                        val base = parseUnqualifiedName(null) ?: return null
                        if (peek() == 'I') {
                            val tpl = parseTemplateArgs() ?: ""
                            val full = "$base$tpl"
                            addSub(full)
                            full to false
                        } else {
                            base to false
                        }
                    }
                }
            } finally {
                leave()
            }
        }

        private fun parseNestedName(): Pair<String, Boolean>? {
            if (peek() != 'N') return null
            pos++
            var isConst = false
            // CV-qualifiers & ref-qualifiers before nested components
            while (!eof()) {
                when (peek()) {
                    'K' -> { isConst = true; pos++ }
                    'V', 'r', 'R', 'O' -> pos++
                    else -> break
                }
            }

            val parts = ArrayList<String>()
            var lastClass: String? = null

            while (!eof() && peek() != 'E') {
                val before = pos
                when {
                    peek() == 'S' -> {
                        val sub = parseSubstitution() ?: return null
                        parts.add(sub)
                        lastClass = sub.substringAfterLast("::").substringBefore('<')
                    }
                    peek() == 'I' -> {
                        val tpl = parseTemplateArgs() ?: return null
                        if (parts.isNotEmpty()) {
                            val updated = parts.removeAt(parts.size - 1) + tpl
                            parts.add(updated)
                            addSub(parts.joinToString("::"))
                        }
                    }
                    peek() == 'L' -> {
                        pos++ // local name marker
                    }
                    else -> {
                        val seg = parseUnqualifiedName(lastClass) ?: break
                        parts.add(seg)
                        if (!seg.startsWith("operator") && !seg.startsWith("~")) {
                            lastClass = seg.substringBefore('<')
                        }
                        if (peek() != 'E') {
                            addSub(parts.joinToString("::"))
                        }
                    }
                }
                if (pos == before) break
            }
            if (peek() == 'E') pos++
            if (parts.isEmpty()) return null
            return parts.joinToString("::") to isConst
        }

        private fun parseUnqualifiedName(currentClass: String?): String? {
            if (eof()) return null
            val c = peek()
            if (c.isDigit()) {
                val name = parseSourceName() ?: return null
                return name
            }
            if (c == 'C' && peekAt(1) in '1'..'3') {
                pos += 2
                return currentClass ?: "ctor"
            }
            if (c == 'D' && peekAt(1) in '0'..'2') {
                pos += 2
                return "~${currentClass ?: "dtor"}"
            }
            if (pos + 2 <= s.length) {
                val two = s.substring(pos, pos + 2)
                val op = OPERATORS[two]
                if (op != null) {
                    pos += 2
                    return op
                }
                if (two == "cv") {
                    pos += 2
                    val t = parseType() ?: "auto"
                    return "operator $t"
                }
            }
            return null
        }

        private fun parseSourceName(): String? {
            var len = 0
            var digits = 0
            while (!eof() && peek().isDigit() && digits < 6) {
                len = len * 10 + (s[pos++] - '0')
                digits++
            }
            if (digits == 0 || len <= 0 || pos + len > s.length) return null
            val name = s.substring(pos, pos + len)
            pos += len
            // Strip ABI tags if present: B<len><tag>
            while (peek() == 'B' && peekAt(1).isDigit()) {
                pos++
                parseSourceName() ?: break
            }
            return name
        }

        private fun parseTemplateArgs(): String? {
            if (!enter()) return null
            try {
                if (peek() != 'I') return null
                pos++
                val args = ArrayList<String>()
                while (!eof() && peek() != 'E') {
                    val before = pos
                    val arg = if (peek() == 'L') {
                        parseLiteralArg()
                    } else if (peek() == 'X') {
                        pos++
                        skipUntilEnd()
                        "..."
                    } else {
                        parseType()
                    }
                    if (arg == null || pos == before) break
                    args.add(arg)
                    if (args.size >= 16) break
                }
                if (peek() == 'E') pos++
                return "<${args.joinToString(", ")}>"
            } finally {
                leave()
            }
        }

        private fun parseLiteralArg(): String? {
            if (peek() != 'L') return null
            pos++
            val t = parseType() ?: return null
            val start = pos
            while (!eof() && peek() != 'E') pos++
            val rawVal = s.substring(start, pos)
            if (peek() == 'E') pos++
            return if (t == "bool") {
                if (rawVal == "0") "false" else "true"
            } else if (rawVal.startsWith("n")) {
                "-${rawVal.drop(1)}"
            } else {
                rawVal.ifEmpty { "0" }
            }
        }

        private fun skipUntilEnd() {
            var nest = 1
            while (!eof() && nest > 0) {
                val c = s[pos++]
                if (c == 'I' || c == 'N' || c == 'L' || c == 'X') nest++
                else if (c == 'E') nest--
            }
        }

        private fun parseType(): String? {
            if (!enter()) return null
            try {
                if (eof()) return null
                return when (val c = peek()) {
                    'P' -> {
                        pos++
                        val inner = parseType() ?: return null
                        val res = "$inner*"
                        addSub(res)
                        res
                    }
                    'R' -> {
                        pos++
                        val inner = parseType() ?: return null
                        val res = "$inner&"
                        addSub(res)
                        res
                    }
                    'O' -> {
                        pos++
                        val inner = parseType() ?: return null
                        val res = "$inner&&"
                        addSub(res)
                        res
                    }
                    'K' -> {
                        pos++
                        val inner = parseType() ?: return null
                        val res = "const $inner"
                        addSub(res)
                        res
                    }
                    'V' -> {
                        pos++
                        val inner = parseType() ?: return null
                        val res = "volatile $inner"
                        addSub(res)
                        res
                    }
                    'r' -> {
                        pos++
                        parseType()
                    }
                    'F' -> {
                        pos++
                        val ret = parseType() ?: "void"
                        val p = ArrayList<String>()
                        while (!eof() && peek() != 'E') {
                            val before = pos
                            val pt = parseType() ?: break
                            if (pos == before) break
                            p.add(pt)
                        }
                        if (peek() == 'E') pos++
                        val res = "$ret(${p.joinToString(", ")})"
                        addSub(res)
                        res
                    }
                    'A' -> {
                        pos++
                        val nStart = pos
                        while (!eof() && peek().isDigit()) pos++
                        val dim = s.substring(nStart, pos)
                        if (peek() == '_') pos++
                        val elem = parseType() ?: return null
                        "$elem[$dim]"
                    }
                    'N' -> {
                        val res = parseNestedName()?.first ?: return null
                        addSub(res)
                        res
                    }
                    'S' -> parseSubstitution()
                    'D' -> {
                        pos++
                        if (eof()) return null
                        when (s[pos++]) {
                            'n' -> "std::nullptr_t"
                            'i' -> "char32_t"
                            's' -> "char16_t"
                            'u' -> "char8_t"
                            'a' -> "auto"
                            else -> "auto"
                        }
                    }
                    'u' -> {
                        pos++
                        parseSourceName()
                    }
                    else -> {
                        if (c.isDigit()) {
                            val name = parseSourceName() ?: return null
                            if (peek() == 'I') {
                                val tpl = parseTemplateArgs() ?: ""
                                val full = "$name$tpl"
                                addSub(full)
                                full
                            } else {
                                addSub(name)
                                name
                            }
                        } else {
                            val builtin = BUILTINS[c]
                            if (builtin != null) {
                                pos++
                                builtin
                            } else {
                                null
                            }
                        }
                    }
                }
            } finally {
                leave()
            }
        }

        private fun parseSubstitution(): String? {
            if (peek() != 'S') return null
            pos++
            if (eof()) return null
            return when (peek()) {
                't' -> { pos++; "std" }
                'a' -> { pos++; "std::allocator" }
                'b' -> { pos++; "std::basic_string" }
                's' -> { pos++; "std::string" }
                'i' -> { pos++; "std::istream" }
                'o' -> { pos++; "std::ostream" }
                'd' -> { pos++; "std::iostream" }
                '_' -> {
                    pos++
                    subs.getOrNull(0) ?: "T0"
                }
                else -> {
                    var idx = 0
                    var ok = false
                    while (!eof() && peek() != '_') {
                        val ch = s[pos++]
                        val v = when (ch) {
                            in '0'..'9' -> ch - '0'
                            in 'A'..'Z' -> (ch - 'A') + 10
                            else -> return null
                        }
                        idx = idx * 36 + v
                        ok = true
                    }
                    if (peek() == '_') pos++
                    if (!ok) return null
                    subs.getOrNull(idx + 1) ?: "T${idx + 1}"
                }
            }
        }

        private fun addSub(value: String) {
            if (subs.size < 128 && (subs.isEmpty() || subs.last() != value)) {
                subs.add(value)
            }
        }
    }

    private val BUILTINS = mapOf(
        'v' to "void",
        'w' to "wchar_t",
        'b' to "bool",
        'c' to "char",
        'a' to "signed char",
        'h' to "unsigned char",
        's' to "short",
        't' to "unsigned short",
        'i' to "int",
        'j' to "unsigned int",
        'l' to "long",
        'm' to "unsigned long",
        'x' to "long long",
        'y' to "unsigned long long",
        'n' to "__int128",
        'o' to "unsigned __int128",
        'f' to "float",
        'd' to "double",
        'e' to "long double",
        'z' to "..."
    )

    private val OPERATORS = mapOf(
        "nw" to "operator new",
        "na" to "operator new[]",
        "dl" to "operator delete",
        "da" to "operator delete[]",
        "ps" to "operator+",
        "ng" to "operator-",
        "ad" to "operator&",
        "de" to "operator*",
        "co" to "operator~",
        "pl" to "operator+",
        "mi" to "operator-",
        "ml" to "operator*",
        "dv" to "operator/",
        "rm" to "operator%",
        "an" to "operator&",
        "or" to "operator|",
        "eo" to "operator^",
        "aS" to "operator=",
        "pL" to "operator+=",
        "mI" to "operator-=",
        "mL" to "operator*=",
        "dV" to "operator/=",
        "rM" to "operator%=",
        "aN" to "operator&=",
        "oR" to "operator|=",
        "eO" to "operator^=",
        "ls" to "operator<<",
        "rs" to "operator>>",
        "lS" to "operator<<=",
        "rS" to "operator>>=",
        "eq" to "operator==",
        "ne" to "operator!=",
        "lt" to "operator<",
        "gt" to "operator>",
        "le" to "operator<=",
        "ge" to "operator>=",
        "nt" to "operator!",
        "aa" to "operator&&",
        "oo" to "operator||",
        "pp" to "operator++",
        "mm" to "operator--",
        "cm" to "operator,",
        "pm" to "operator->*",
        "pt" to "operator->",
        "cl" to "operator()",
        "ix" to "operator[]"
    )
}
