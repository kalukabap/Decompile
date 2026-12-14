package com.droidlens.app

import java.lang.ref.WeakReference
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Version-pinned Rust wire format shared by visible rows and streaming exports. */
internal class NativeDecodeBatch(val capacity: Int) {
    val input: ByteBuffer = ByteBuffer.allocateDirect(capacity * 4)
    private val nativeOutput: ByteBuffer = ByteBuffer.allocateDirect(capacity * 512).order(ByteOrder.LITTLE_ENDIAN)
    // Transfer each packed batch once. Per-row formatting then uses JVM array copies,
    // avoiding repeated direct-buffer reads across hundreds of thousands of rows.
    val output: ByteBuffer = ByteBuffer.allocate(capacity * 512).order(ByteOrder.LITTLE_ENDIAN)
    var count = 0
        private set

    fun load(bytes: ByteArray, offset: Int, length: Int, address: Long, littleEndian: Boolean) {
        require(length > 0 && length % 4 == 0 && length <= capacity * 4)
        input.clear()
        input.put(bytes, offset, length)
        nativeOutput.clear()
        count = NativeCore.decodeBatch(input, length, address, littleEndian, nativeOutput)
        check(count == length / 4) { "Native decoder rejected the batch" }
        val last = (count - 1) * 32
        val used = nativeOutput.getInt(last + 16) + nativeOutput.getInt(last + 20)
        check(used >= count * 32 && used <= nativeOutput.capacity()) { "Invalid native decoder packet" }
        nativeOutput.get(output.array(), 0, used)
    }

    fun word(index: Int): Int = output.getInt(index * 32)
    fun flags(index: Int): Int = output.getInt(index * 32 + 4)
    fun target(index: Int): Long = output.getLong(index * 32 + 8)
    fun textStart(index: Int): Int = output.getInt(index * 32 + 16)
    fun textLength(index: Int): Int = output.getInt(index * 32 + 20)
    fun mnemonicLength(index: Int): Int = output.getInt(index * 32 + 24)
    fun clobbers(index: Int): Int = output.getInt(index * 32 + 28)
    fun operandStart(index: Int): Int = textStart(index) + mnemonicLength(index) + if (textLength(index) > mnemonicLength(index)) 1 else 0
    fun operandLength(index: Int): Int = textStart(index) + textLength(index) - operandStart(index)
    fun string(start: Int, length: Int): String {
        val bytes = ByteArray(length)
        output.position(start)
        output.get(bytes)
        return String(bytes, Charsets.UTF_8)
    }

    companion object {
        const val BRANCH = 1
        const val CONDITIONAL = 2
        const val CALL = 4
        const val RETURN = 8
        const val TARGET = 16
        const val INVALID = 32
    }
}

internal interface NativePages {
    fun has(register: Int): Boolean
    fun get(register: Int): Long
    fun set(register: Int, value: Long)
    fun remove(register: Int)
    fun clear()
}

internal class NativeMapPages(private val pages: MutableMap<Int, Long>) : NativePages {
    override fun has(register: Int) = pages.containsKey(register)
    override fun get(register: Int) = pages[register] ?: 0L
    override fun set(register: Int, value: Long) { pages[register] = value }
    override fun remove(register: Int) { pages.remove(register) }
    override fun clear() { pages.clear() }
}

internal class NativeArrayPages(private val pages: LongArray, private val valid: BooleanArray) : NativePages {
    override fun has(register: Int) = valid[register]
    override fun get(register: Int) = pages[register]
    override fun set(register: Int, value: Long) { pages[register] = value; valid[register] = true }
    override fun remove(register: Int) { valid[register] = false }
    override fun clear() { valid.fill(false) }
}

/** Address annotations only. Mnemonics, operands and branch facts come exclusively from Rust. */
internal class NativeAnnotations(private val pages: NativePages, private val strings: Map<Long, ElfString>) {
    var hasTarget = false
    var target = 0L
    var addressComment = false
    var indirectComment = false
    var stringHit: ElfString? = null

    fun apply(word: Int, batch: NativeDecodeBatch, index: Int) {
        val flags = batch.flags(index)
        hasTarget = flags and NativeDecodeBatch.TARGET != 0
        target = batch.target(index)
        addressComment = false
        indirectComment = false
        stringHit = null
        if (flags and NativeDecodeBatch.INVALID != 0) { pages.clear(); return }
        if (flags and NativeDecodeBatch.CALL != 0) {
            for (r in 0..18) pages.remove(r)
            pages.remove(30)
            return
        }
        if (flags and NativeDecodeBatch.RETURN != 0) { pages.clear(); return }
        if (flags and NativeDecodeBatch.BRANCH != 0) return
        val rd = word and 31
        val rn = (word ushr 5) and 31
        when {
            word and 0x1f000000 == 0x10000000 -> {
                if (word < 0 && rd != 31) pages.set(rd, target) else pages.remove(rd)
            }
            word and 0xff000000.toInt() == 0x91000000.toInt() -> {
                if (pages.has(rn)) {
                    target = pages.get(rn) + (((word ushr 10) and 4095).toLong() shl (((word ushr 22) and 1) * 12))
                    hasTarget = true
                    addressComment = true
                }
                pages.remove(rd)
            }
            word and 0x3b000000 == 0x39000000 && word and (1 shl 26) == 0 && (word ushr 22) and 3 != 0 -> {
                if (pages.has(rn)) {
                    target = pages.get(rn) + (((word ushr 10) and 4095).toLong() shl ((word ushr 30) and 3))
                    hasTarget = true
                    addressComment = true
                    indirectComment = true
                }
                pages.remove(rd)
            }
            else -> {
                var mask = batch.clobbers(index)
                while (mask != 0) {
                    pages.remove(Integer.numberOfTrailingZeros(mask))
                    mask = mask and (mask - 1)
                }
            }
        }
        if (hasTarget) stringHit = strings[target]
    }

    fun comment(): String = stringHit?.let { "\"${it.value.take(56)}\"" } ?: if (addressComment) {
        val text = "off_${java.lang.Long.toHexString(target).uppercase()}"
        if (indirectComment) "[$text]" else text
    } else ""
}

internal object NativeDecoder {
    private class Cache {
        val batch = NativeDecodeBatch(256)
        val bytes = ByteArray(1024)
        var source = WeakReference<Any>(null)
        var offset = -1
        var address = 0L
        var little = true
    }
    private val local = ThreadLocal.withInitial { Cache() }

    fun instruction(source: Any, offset: Int, address: Long, raw: Int, rawBytes: ByteArray,
                    littleEndian: Boolean, pages: MutableMap<Int, Long>, strings: Map<Long, ElfString>): Instruction {
        val size = if (source is ByteArray) source.size else (source as BinaryBuffer).size
        if (offset < 0 || offset > size - 4) return Instruction(address, offset.toLong(), rawBytes, "dcd", "0x0")
        val cache = checkNotNull(local.get())
        var index = (offset - cache.offset) / 4
        val hit = cache.source.get() === source && cache.little == littleEndian &&
            offset >= cache.offset && (offset - cache.offset) % 4 == 0 && index < cache.batch.count &&
            cache.address + (offset - cache.offset) == address && cache.batch.word(index) == raw
        if (!hit) {
            val start = offset - ((offset / 4) % 256) * 4
            val length = minOf(1024, size - start) and -4
            if (source is ByteArray) System.arraycopy(source, start, cache.bytes, 0, length)
            else check((source as BinaryBuffer).readChunk(start, cache.bytes, length) == length)
            cache.offset = start
            cache.address = address - (offset - start)
            cache.little = littleEndian
            cache.source = WeakReference(source)
            cache.batch.load(cache.bytes, 0, length, cache.address, littleEndian)
            index = (offset - start) / 4
        }
        val batch = cache.batch
        val context = NativeAnnotations(NativeMapPages(pages), strings)
        context.apply(raw, batch, index)
        val flags = batch.flags(index)
        return Instruction(address, offset.toLong(), rawBytes,
            batch.string(batch.textStart(index), batch.mnemonicLength(index)),
            batch.string(batch.operandStart(index), batch.operandLength(index)),
            targetAddr = if (context.hasTarget) context.target else null,
            isBranch = flags and NativeDecodeBatch.BRANCH != 0,
            isCondBranch = flags and NativeDecodeBatch.CONDITIONAL != 0,
            isCall = flags and NativeDecodeBatch.CALL != 0,
            isReturn = flags and NativeDecodeBatch.RETURN != 0,
            autoComment = context.comment())
    }
}
