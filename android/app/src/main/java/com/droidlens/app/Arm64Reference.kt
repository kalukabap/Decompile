package com.droidlens.app

/**
 * Offline ARM64 (AArch64) instruction reference for tap-to-explain inside Disassembly.
 */
object Arm64Reference {

    data class Doc(val syntax: String, val summary: String, val category: String)

    private val COND_DESC = mapOf(
        "eq" to "equal (Z == 1)",
        "ne" to "not equal (Z == 0)",
        "cs" to "unsigned higher or same / carry set (C == 1)",
        "hs" to "unsigned higher or same (C == 1)",
        "cc" to "unsigned lower / carry clear (C == 0)",
        "lo" to "unsigned lower (C == 0)",
        "mi" to "negative / minus (N == 1)",
        "pl" to "positive or zero (N == 0)",
        "vs" to "signed overflow set (V == 1)",
        "vc" to "no signed overflow (V == 0)",
        "hi" to "unsigned strictly higher (C == 1 && Z == 0)",
        "ls" to "unsigned lower or same (C == 0 || Z == 1)",
        "ge" to "signed greater or equal (N == V)",
        "lt" to "signed strictly less (N != V)",
        "gt" to "signed strictly greater (Z == 0 && N == V)",
        "le" to "signed less or equal (Z == 1 || N != V)",
        "al" to "always"
    )

    private val DOCS: Map<String, Doc> = mapOf(
        // Control flow
        "b" to Doc("B <label>", "Unconditional PC-relative jump to target address.", "Branch"),
        "bl" to Doc("BL <label>", "Call subroutine: stores return address (PC+4) into X30 (LR) and branches.", "Branch / Call"),
        "br" to Doc("BR Xn", "Indirect unconditional jump to address held in register Xn.", "Branch"),
        "blr" to Doc("BLR Xn", "Indirect function call (e.g. vtable/function pointer): saves LR and jumps to Xn.", "Branch / Call"),
        "braa" to Doc("BRAA Xn, Xm", "Authenticate pointer Xn with key A and modifier Xm, then branch indirectly.", "PAC Branch"),
        "brab" to Doc("BRAB Xn, Xm", "Authenticate pointer Xn with key B and modifier Xm, then branch indirectly.", "PAC Branch"),
        "braaz" to Doc("BRAAZ Xn", "Authenticate pointer Xn with key A (modifier 0) and branch indirectly.", "PAC Branch"),
        "brabz" to Doc("BRABZ Xn", "Authenticate pointer Xn with key B (modifier 0) and branch indirectly.", "PAC Branch"),
        "blraa" to Doc("BLRAA Xn, Xm", "Authenticate pointer Xn with key A and modifier Xm, then call indirectly.", "PAC Call"),
        "blrab" to Doc("BLRAB Xn, Xm", "Authenticate pointer Xn with key B and modifier Xm, then call indirectly.", "PAC Call"),
        "blraaz" to Doc("BLRAAZ Xn", "Authenticate pointer Xn with key A (modifier 0) and call indirectly.", "PAC Call"),
        "blrabz" to Doc("BLRABZ Xn", "Authenticate pointer Xn with key B (modifier 0) and call indirectly.", "PAC Call"),
        "ret" to Doc("RET {Xn}", "Return from subroutine by jumping to X30 (LR) or specified register.", "Return"),
        "retaa" to Doc("RETAA", "Authenticate X30 (LR) with PAC key A + SP, then return from subroutine.", "PAC Return"),
        "retab" to Doc("RETAB", "Authenticate X30 (LR) with PAC key B + SP, then return from subroutine.", "PAC Return"),
        "cbz" to Doc("CBZ Xt, <label>", "Compare and branch if register Xt equals zero (does not touch NZCV flags).", "Conditional Branch"),
        "cbnz" to Doc("CBNZ Xt, <label>", "Compare and branch if register Xt is non-zero (does not touch NZCV flags).", "Conditional Branch"),
        "tbz" to Doc("TBZ Xt, #bit, <label>", "Test bit #bit of Xt and branch if that bit is 0.", "Conditional Branch"),
        "tbnz" to Doc("TBNZ Xt, #bit, <label>", "Test bit #bit of Xt and branch if that bit is 1.", "Conditional Branch"),

        // PC-relative addressing
        "adr" to Doc("ADR Xd, <label>", "Compute PC-relative address within ±1 MB into Xd.", "Addressing"),
        "adrp" to Doc("ADRP Xd, <page>", "Compute 4 KB page-aligned PC-relative address (±4 GB); usually paired with ADD or LDR.", "Addressing"),

        // Data movement & immediate
        "mov" to Doc("MOV Rd, src", "Copy register or immediate constant into Rd.", "Data Move"),
        "movz" to Doc("MOVZ Rd, #imm16{, LSL #shift}", "Move 16-bit immediate shifted left into Rd, zeroing all other bits.", "Data Move"),
        "movk" to Doc("MOVK Rd, #imm16{, LSL #shift}", "Insert 16-bit immediate at bit position #shift while keeping other bits intact.", "Data Move"),
        "movn" to Doc("MOVN Rd, #imm16{, LSL #shift}", "Move bitwise-inverted shifted 16-bit immediate into Rd.", "Data Move"),
        "mvn" to Doc("MVN Rd, Rm", "Bitwise NOT (~Rm) stored into Rd.", "Logical"),

        // Integer arithmetic
        "add" to Doc("ADD Rd, Rn, op2", "Add Rn and op2 into Rd without updating condition flags.", "Arithmetic"),
        "adds" to Doc("ADDS Rd, Rn, op2", "Add Rn and op2 into Rd and update NZCV condition flags.", "Arithmetic"),
        "adc" to Doc("ADC Rd, Rn, Rm", "Add with carry: Rd = Rn + Rm + C.", "Arithmetic"),
        "adcs" to Doc("ADCS Rd, Rn, Rm", "Add with carry and update NZCV flags.", "Arithmetic"),
        "sub" to Doc("SUB Rd, Rn, op2", "Subtract op2 from Rn into Rd without updating condition flags.", "Arithmetic"),
        "subs" to Doc("SUBS Rd, Rn, op2", "Subtract op2 from Rn into Rd and update NZCV condition flags.", "Arithmetic"),
        "sbc" to Doc("SBC Rd, Rn, Rm", "Subtract with borrow: Rd = Rn - Rm - (1 - C).", "Arithmetic"),
        "sbcs" to Doc("SBCS Rd, Rn, Rm", "Subtract with borrow and update NZCV flags.", "Arithmetic"),
        "neg" to Doc("NEG Rd, Rm", "Two's-complement negation: Rd = -Rm.", "Arithmetic"),
        "negs" to Doc("NEGS Rd, Rm", "Negate Rm into Rd and update NZCV flags.", "Arithmetic"),
        "cmp" to Doc("CMP Rn, op2", "Compare Rn with op2 by computing Rn - op2 and setting NZCV flags (result discarded).", "Compare"),
        "cmn" to Doc("CMN Rn, op2", "Compare negative: computes Rn + op2 and sets NZCV flags.", "Compare"),
        "ccmp" to Doc("CCMP Rn, op2, #nzcv, cond", "If cond holds, compare Rn with op2; otherwise load #nzcv into flags.", "Compare"),
        "ccmn" to Doc("CCMN Rn, op2, #nzcv, cond", "If cond holds, compute Rn + op2 for flags; otherwise load #nzcv.", "Compare"),
        "mul" to Doc("MUL Rd, Rn, Rm", "Multiply Rn * Rm and keep the lower 32 or 64 bits.", "Multiply / Divide"),
        "mneg" to Doc("MNEG Rd, Rn, Rm", "Multiply and negate: Rd = -(Rn * Rm).", "Multiply / Divide"),
        "madd" to Doc("MADD Rd, Rn, Rm, Ra", "Multiply-add: Rd = Ra + (Rn * Rm).", "Multiply / Divide"),
        "msub" to Doc("MSUB Rd, Rn, Rm, Ra", "Multiply-subtract: Rd = Ra - (Rn * Rm).", "Multiply / Divide"),
        "smull" to Doc("SMULL Xd, Wn, Wm", "Signed 32x32 -> 64-bit multiply.", "Multiply / Divide"),
        "umull" to Doc("UMULL Xd, Wn, Wm", "Unsigned 32x32 -> 64-bit multiply.", "Multiply / Divide"),
        "smulh" to Doc("SMULH Xd, Xn, Xm", "Upper 64 bits of signed 64x64 multiply (often used for division by constant).", "Multiply / Divide"),
        "umulh" to Doc("UMULH Xd, Xn, Xm", "Upper 64 bits of unsigned 64x64 multiply (often used for division by constant).", "Multiply / Divide"),
        "sdiv" to Doc("SDIV Rd, Rn, Rm", "Signed integer division Rd = Rn / Rm (returns 0 on divide-by-zero).", "Multiply / Divide"),
        "udiv" to Doc("UDIV Rd, Rn, Rm", "Unsigned integer division Rd = Rn / Rm (returns 0 on divide-by-zero).", "Multiply / Divide"),

        // Logical & bitfields
        "and" to Doc("AND Rd, Rn, op2", "Bitwise AND: Rd = Rn & op2.", "Logical"),
        "ands" to Doc("ANDS Rd, Rn, op2", "Bitwise AND and update N/Z flags.", "Logical"),
        "bic" to Doc("BIC Rd, Rn, op2", "Bit clear: Rd = Rn & ~op2.", "Logical"),
        "orr" to Doc("ORR Rd, Rn, op2", "Bitwise OR: Rd = Rn | op2.", "Logical"),
        "orn" to Doc("ORN Rd, Rn, op2", "Bitwise OR-NOT: Rd = Rn | ~op2.", "Logical"),
        "eor" to Doc("EOR Rd, Rn, op2", "Bitwise XOR: Rd = Rn ^ op2.", "Logical"),
        "eon" to Doc("EON Rd, Rn, op2", "Bitwise XOR-NOT: Rd = Rn ^ ~op2.", "Logical"),
        "tst" to Doc("TST Rn, op2", "Bitwise test: computes Rn & op2 and updates N/Z flags.", "Logical"),
        "lsl" to Doc("LSL Rd, Rn, shift", "Logical shift left (zeros shifted in from right).", "Shift / Bitfield"),
        "lsr" to Doc("LSR Rd, Rn, shift", "Logical shift right (zeros shifted in from left; unsigned divide by 2^n).", "Shift / Bitfield"),
        "asr" to Doc("ASR Rd, Rn, shift", "Arithmetic shift right (preserves sign bit).", "Shift / Bitfield"),
        "ror" to Doc("ROR Rd, Rn, shift", "Rotate bits right by shift amount.", "Shift / Bitfield"),
        "extr" to Doc("EXTR Rd, Rn, Rm, #lsb", "Extract register from concatenated Rn:Rm starting at bit #lsb.", "Shift / Bitfield"),
        "ubfx" to Doc("UBFX Rd, Rn, #lsb, #width", "Unsigned bitfield extract: zero-extends bits [lsb..lsb+width-1].", "Shift / Bitfield"),
        "sbfx" to Doc("SBFX Rd, Rn, #lsb, #width", "Signed bitfield extract: sign-extends bits [lsb..lsb+width-1].", "Shift / Bitfield"),
        "ubfiz" to Doc("UBFIZ Rd, Rn, #lsb, #width", "Unsigned bitfield insert in zero: places lowest #width bits at #lsb.", "Shift / Bitfield"),
        "sbfiz" to Doc("SBFIZ Rd, Rn, #lsb, #width", "Signed bitfield insert in zero.", "Shift / Bitfield"),
        "bfi" to Doc("BFI Rd, Rn, #lsb, #width", "Bitfield insert: copies lowest #width bits of Rn into Rd at #lsb.", "Shift / Bitfield"),
        "bfc" to Doc("BFC Rd, #lsb, #width", "Bitfield clear: zeroes #width bits of Rd starting at #lsb.", "Shift / Bitfield"),
        "bfxil" to Doc("BFXIL Rd, Rn, #lsb, #width", "Bitfield extract and insert at bit 0 of Rd.", "Shift / Bitfield"),
        "uxtb" to Doc("UXTB Wd, Wn", "Zero-extend 8-bit byte to 32-bit register.", "Extend"),
        "uxth" to Doc("UXTH Wd, Wn", "Zero-extend 16-bit halfword to 32-bit register.", "Extend"),
        "sxtb" to Doc("SXTB Rd, Wn", "Sign-extend 8-bit byte to 32/64-bit register.", "Extend"),
        "sxth" to Doc("SXTH Rd, Wn", "Sign-extend 16-bit halfword to 32/64-bit register.", "Extend"),
        "sxtw" to Doc("SXTW Xd, Wn", "Sign-extend 32-bit word to 64-bit register.", "Extend"),
        "clz" to Doc("CLZ Rd, Rn", "Count leading zero bits in Rn.", "Bit Manipulation"),
        "cls" to Doc("CLS Rd, Rn", "Count leading sign bits in Rn.", "Bit Manipulation"),
        "rbit" to Doc("RBIT Rd, Rn", "Reverse bit order in Rn.", "Bit Manipulation"),
        "rev" to Doc("REV Rd, Rn", "Reverse byte order (endian swap) of 32/64-bit register.", "Bit Manipulation"),
        "rev16" to Doc("REV16 Rd, Rn", "Reverse bytes within each 16-bit halfword.", "Bit Manipulation"),
        "rev32" to Doc("REV32 Xd, Xn", "Reverse bytes within each 32-bit word.", "Bit Manipulation"),

        // Conditional select
        "csel" to Doc("CSEL Rd, Rn, Rm, cond", "Branchless select: Rd = cond ? Rn : Rm.", "Conditional Select"),
        "csinc" to Doc("CSINC Rd, Rn, Rm, cond", "Rd = cond ? Rn : (Rm + 1).", "Conditional Select"),
        "csinv" to Doc("CSINV Rd, Rn, Rm, cond", "Rd = cond ? Rn : ~Rm.", "Conditional Select"),
        "csneg" to Doc("CSNEG Rd, Rn, Rm, cond", "Rd = cond ? Rn : -Rm.", "Conditional Select"),
        "cset" to Doc("CSET Rd, cond", "Set Rd = 1 if cond is true, else 0.", "Conditional Select"),
        "csetm" to Doc("CSETM Rd, cond", "Set Rd = -1 (all 1s) if cond is true, else 0.", "Conditional Select"),
        "cinc" to Doc("CINC Rd, Rn, cond", "Rd = cond ? (Rn + 1) : Rn.", "Conditional Select"),
        "cinv" to Doc("CINV Rd, Rn, cond", "Rd = cond ? ~Rn : Rn.", "Conditional Select"),
        "cneg" to Doc("CNEG Rd, Rn, cond", "Rd = cond ? -Rn : Rn.", "Conditional Select"),

        // Memory loads/stores
        "ldr" to Doc("LDR Rt, [addr]", "Load 32/64/128-bit value from memory into Rt.", "Memory Load"),
        "ldur" to Doc("LDUR Rt, [Xn, #simm9]", "Load from unscaled signed 9-bit byte offset.", "Memory Load"),
        "ldrb" to Doc("LDRB Wt, [addr]", "Load unsigned 8-bit byte from memory (zero-extended).", "Memory Load"),
        "ldrsb" to Doc("LDRSB Rt, [addr]", "Load signed 8-bit byte from memory (sign-extended).", "Memory Load"),
        "ldrh" to Doc("LDRH Wt, [addr]", "Load unsigned 16-bit halfword from memory (zero-extended).", "Memory Load"),
        "ldrsh" to Doc("LDRSH Rt, [addr]", "Load signed 16-bit halfword from memory (sign-extended).", "Memory Load"),
        "ldrsw" to Doc("LDRSW Xt, [addr]", "Load signed 32-bit word and sign-extend to 64-bit Xt.", "Memory Load"),
        "str" to Doc("STR Rt, [addr]", "Store 32/64/128-bit register Rt to memory.", "Memory Store"),
        "stur" to Doc("STUR Rt, [Xn, #simm9]", "Store register using unscaled signed 9-bit byte offset.", "Memory Store"),
        "strb" to Doc("STRB Wt, [addr]", "Store lowest 8-bit byte of Wt to memory.", "Memory Store"),
        "strh" to Doc("STRH Wt, [addr]", "Store lowest 16-bit halfword of Wt to memory.", "Memory Store"),
        "stp" to Doc("STP Rt1, Rt2, [addr]", "Store pair of registers (commonly used in function prologues to save X29/X30).", "Memory Pair"),
        "ldp" to Doc("LDP Rt1, Rt2, [addr]", "Load pair of registers (commonly used in function epilogues to restore X29/X30).", "Memory Pair"),
        "stnp" to Doc("STNP Rt1, Rt2, [addr]", "Store pair with non-temporal cache hint.", "Memory Pair"),
        "ldnp" to Doc("LDNP Rt1, Rt2, [addr]", "Load pair with non-temporal cache hint.", "Memory Pair"),
        "prfm" to Doc("PRFM op, [addr]", "Memory prefetch hint to bring cache line into L1/L2/L3 cache.", "Memory Hint"),

        // Atomics & Barriers
        "ldar" to Doc("LDAR Rt, [Xn]", "Load-Acquire: atomic load with acquire memory ordering.", "Atomic"),
        "stlr" to Doc("STLR Rt, [Xn]", "Store-Release: atomic store with release memory ordering.", "Atomic"),
        "ldxr" to Doc("LDXR Rt, [Xn]", "Load-Exclusive: begins LL/SC atomic sequence.", "Atomic"),
        "ldaxr" to Doc("LDAXR Rt, [Xn]", "Load-Acquire Exclusive: begins LL/SC atomic sequence with acquire ordering.", "Atomic"),
        "stxr" to Doc("STXR Ws, Rt, [Xn]", "Store-Exclusive: writes Rt if exclusive monitor still valid; Ws=0 on success.", "Atomic"),
        "stlxr" to Doc("STLXR Ws, Rt, [Xn]", "Store-Release Exclusive: release-ordered exclusive store; Ws=0 on success.", "Atomic"),
        "clrex" to Doc("CLREX", "Clear local exclusive monitor.", "Atomic"),
        "dmb" to Doc("DMB <domain>", "Data Memory Barrier: enforces ordering of memory accesses across cores.", "Barrier"),
        "dsb" to Doc("DSB <domain>", "Data Synchronization Barrier: waits until prior memory accesses complete.", "Barrier"),
        "isb" to Doc("ISB", "Instruction Synchronization Barrier: flushes CPU instruction pipeline.", "Barrier"),

        // System / Security
        "nop" to Doc("NOP", "No operation (alignment padding).", "System"),
        "bti" to Doc("BTI [c|j|jc]", "Branch Target Identification landing pad (ARMv8.5 control-flow integrity).", "Security / CFI"),
        "paciasp" to Doc("PACIASP", "Sign X30 (return address) with PAC key A and SP to prevent ROP tampering.", "Security / PAC"),
        "pacibsp" to Doc("PACIBSP", "Sign X30 (return address) with PAC key B and SP.", "Security / PAC"),
        "autiasp" to Doc("AUTIASP", "Verify PAC signature on X30 with key A and SP before returning.", "Security / PAC"),
        "autibsp" to Doc("AUTIBSP", "Verify PAC signature on X30 with key B and SP before returning.", "Security / PAC"),
        "xpaclri" to Doc("XPACLRI", "Strip pointer authentication code from X30 (LR).", "Security / PAC"),
        "mrs" to Doc("MRS Xt, <sysreg>", "Read system register (e.g. tpidr_el0 for TLS / stack canary, cntvct_el0 timer).", "System"),
        "msr" to Doc("MSR <sysreg>, Xt", "Write system register.", "System"),
        "svc" to Doc("SVC #imm", "Supervisor Call: invokes Linux/Android kernel syscall (number in X8).", "System / Syscall"),
        "brk" to Doc("BRK #imm", "Software breakpoint / trap (often emitted for __builtin_trap or UBSan checks).", "Debug / Trap"),
        "hlt" to Doc("HLT #imm", "Halt instruction for external debugger.", "Debug / Trap"),

        // Floating Point & NEON SIMD
        "fmov" to Doc("FMOV dst, src", "Move floating-point register, constant, or raw bits between GP and FP registers.", "Floating Point"),
        "fadd" to Doc("FADD dst, src1, src2", "Floating-point addition (scalar or NEON vector).", "Floating Point"),
        "fsub" to Doc("FSUB dst, src1, src2", "Floating-point subtraction (scalar or NEON vector).", "Floating Point"),
        "fmul" to Doc("FMUL dst, src1, src2", "Floating-point multiplication (scalar or NEON vector).", "Floating Point"),
        "fdiv" to Doc("FDIV dst, src1, src2", "Floating-point division (scalar or NEON vector).", "Floating Point"),
        "fmadd" to Doc("FMADD Fd, Fn, Fm, Fa", "Fused multiply-add: Fd = Fa + (Fn * Fm) with single rounding.", "Floating Point"),
        "fmsub" to Doc("FMSUB Fd, Fn, Fm, Fa", "Fused multiply-subtract: Fd = Fa - (Fn * Fm).", "Floating Point"),
        "fcmp" to Doc("FCMP Fn, Fm/#0.0", "Compare two floating-point values and update NZCV flags.", "Floating Point"),
        "fcsel" to Doc("FCSEL Fd, Fn, Fm, cond", "Conditional FP select: Fd = cond ? Fn : Fm.", "Floating Point"),
        "fcvt" to Doc("FCVT dst, src", "Convert between float (S) and double (D) precision.", "Floating Point"),
        "scvtf" to Doc("SCVTF Fd, Rn", "Convert signed integer to floating-point.", "Floating Point"),
        "ucvtf" to Doc("UCVTF Fd, Rn", "Convert unsigned integer to floating-point.", "Floating Point"),
        "fcvtzs" to Doc("FCVTZS Rd, Fn", "Convert floating-point to signed integer (round toward zero).", "Floating Point"),
        "fcvtzu" to Doc("FCVTZU Rd, Fn", "Convert floating-point to unsigned integer (round toward zero).", "Floating Point"),
        "fabs" to Doc("FABS Fd, Fn", "Floating-point absolute value.", "Floating Point"),
        "fneg" to Doc("FNEG Fd, Fn", "Floating-point negation.", "Floating Point"),
        "fsqrt" to Doc("FSQRT Fd, Fn", "Floating-point square root.", "Floating Point"),
        "movi" to Doc("MOVI Vd.arr, #imm", "Load immediate constant into every lane of a NEON vector register (often zeros vector).", "NEON SIMD"),
        "dup" to Doc("DUP Vd.arr, src", "Duplicate a scalar register or lane across all lanes of NEON vector Vd.", "NEON SIMD"),
        "ins" to Doc("INS Vd.ts[idx], src", "Insert a scalar register or vector lane into a specific lane of Vd.", "NEON SIMD"),
        "umov" to Doc("UMOV Rd, Vn.ts[idx]", "Move unsigned vector lane element into general-purpose register Rd.", "NEON SIMD"),
        "smov" to Doc("SMOV Rd, Vn.ts[idx]", "Move signed vector lane element into general-purpose register Rd (sign-extended).", "NEON SIMD"),
        "ld1" to Doc("LD1 {Vt.arr}, [Xn]", "Load 1 to 4 contiguous NEON vector registers from memory.", "NEON SIMD"),
        "st1" to Doc("ST1 {Vt.arr}, [Xn]", "Store 1 to 4 contiguous NEON vector registers to memory.", "NEON SIMD"),
        "ld2" to Doc("LD2 {Vt.arr, Vt2.arr}, [Xn]", "Load de-interleaved 2-element structures into NEON registers.", "NEON SIMD"),
        "st2" to Doc("ST2 {Vt.arr, Vt2.arr}, [Xn]", "Store interleaved 2-element structures from NEON registers.", "NEON SIMD"),
        "bsl" to Doc("BSL Vd.arr, Vn.arr, Vm.arr", "Bitwise select: for each bit in Vd, choose bit from Vn if 1 else from Vm.", "NEON SIMD")
    )

    fun lookup(mnemonic: String): Doc {
        val m = mnemonic.lowercase()
        DOCS[m]?.let { return it }

        if (m.startsWith("b.")) {
            val cond = m.removePrefix("b.")
            val desc = COND_DESC[cond] ?: "condition '$cond'"
            return Doc(
                "B.$cond <label>",
                "Conditional branch: jump to target if $desc.",
                "Conditional Branch"
            )
        }
        if (m.startsWith("ldadd") || m.startsWith("stadd")) {
            return Doc("${m.uppercase()} Rs, Rt, [Xn]", "ARMv8.1 LSE atomic fetch-and-add on memory location [Xn].", "LSE Atomic")
        }
        if (m.startsWith("ldclr") || m.startsWith("stclr")) {
            return Doc("${m.uppercase()} Rs, Rt, [Xn]", "ARMv8.1 LSE atomic bit-clear (*Xn &= ~Rs).", "LSE Atomic")
        }
        if (m.startsWith("ldeor") || m.startsWith("steor")) {
            return Doc("${m.uppercase()} Rs, Rt, [Xn]", "ARMv8.1 LSE atomic fetch-and-XOR (*Xn ^= Rs).", "LSE Atomic")
        }
        if (m.startsWith("ldset") || m.startsWith("stset")) {
            return Doc("${m.uppercase()} Rs, Rt, [Xn]", "ARMv8.1 LSE atomic fetch-and-OR (*Xn |= Rs).", "LSE Atomic")
        }
        if (m.startsWith("swp")) {
            return Doc("${m.uppercase()} Rs, Rt, [Xn]", "ARMv8.1 LSE atomic swap: writes Rs to [Xn] and returns old value in Rt.", "LSE Atomic")
        }
        if (m.startsWith("cas")) {
            return Doc("${m.uppercase()} Rs, Rt, [Xn]", "ARMv8.1 LSE atomic compare-and-swap: if *Xn == Rs then *Xn = Rt.", "LSE Atomic")
        }
        if (m.startsWith("ldar") || m.startsWith("stlr") || m.startsWith("ldxr") || m.startsWith("ldaxr") || m.startsWith("stxr") || m.startsWith("stlxr")) {
            return Doc("${m.uppercase()} ...", "Atomic acquire/release or load/store-exclusive memory instruction.", "Atomic")
        }
        if (m.startsWith("pac") || m.startsWith("aut") || m.startsWith("xpac")) {
            return Doc("${m.uppercase()} ...", "ARMv8.3 Pointer Authentication instruction (sign, verify, or strip PAC tag).", "Security / PAC")
        }
        if (m.startsWith("crc32")) {
            return Doc("${m.uppercase()} Wd, Wn, Rm", "Hardware-accelerated CRC32 / CRC32C checksum step.", "CRC32")
        }
        if (m.startsWith("ld3") || m.startsWith("ld4") || m.startsWith("st3") || m.startsWith("st4")) {
            return Doc("${m.uppercase()} {...}, [Xn]", "NEON multi-structure vector load/store.", "NEON SIMD")
        }
        if (m == "dcd" || m == ".word") {
            return Doc("DCD 0x...", "Raw 32-bit data word or unrecognized/reserved instruction encoding.", "Data / Unknown")
        }
        return Doc("${m.uppercase()} ...", "AArch64 instruction.", "ARM64")
    }

    fun explain(insn: Instruction): String {
        val doc = lookup(insn.mnemonic)
        val rawHex = insn.bytes.joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }
        val u32 = ArmDisassembler.readU32(insn.bytes, 0, true).toLong() and 0xFFFFFFFFL
        return buildString {
            appendLine("${insn.mnemonic} ${insn.operands}".trim())
            appendLine("Address  : 0x${insn.addr.toString(16).uppercase().padStart(8, '0')}  (file +0x${insn.offset.toString(16).uppercase()})")
            appendLine("Encoding : 0x${u32.toString(16).uppercase().padStart(8, '0')}  [$rawHex]")
            appendLine("Category : ${doc.category}")
            appendLine("Syntax   : ${doc.syntax}")
            appendLine()
            appendLine(doc.summary)
            if (insn.autoComment.isNotEmpty()) {
                appendLine()
                appendLine("Resolved : ${insn.autoComment}")
            }
        }
    }
}
