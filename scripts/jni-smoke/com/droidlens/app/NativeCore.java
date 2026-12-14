package com.droidlens.app;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.nio.file.Files;
import java.nio.file.Path;
import java.io.IOException;

/** Host JNI ABI regression check, using the exact Kotlin class and method names. */
public final class NativeCore {
    private native int scanChunk(ByteBuffer input, int length, int[] values, int[] masks, int[] output);
    private native long openMmap(String path, long offset, long length) throws IOException;
    private native ByteBuffer mappedBuffer(long handle);
    private native boolean closeMmap(long handle);
    private native int decodeBatch(ByteBuffer input, int length, long address, boolean littleEndian, ByteBuffer output);
    private native int apiVersion();

    public static void main(String[] args) throws Exception {
        System.loadLibrary("droidlens_core");
        NativeCore core = new NativeCore();
        require(core.apiVersion() == 3, "Native API and packet version");
        ByteBuffer input = ByteBuffer.allocateDirect(65538);
        input.put(65535, (byte) 0xab);
        input.put(65536, (byte) 0xcd);
        int[] output = new int[8];
        int count = core.scanChunk(input, input.capacity(), new int[]{0xa0, 0x0d}, new int[]{0xf0, 0x0f}, output);
        require(count == 1 && output[0] == 65535, "Nibble wildcard boundary match");
        count = core.scanChunk(input, input.capacity(), new int[]{0, 0}, new int[]{0, 0}, output);
        require(count == 8 && Arrays.equals(output, new int[]{0, 1, 2, 3, 4, 5, 6, 7}), "Hit limit and ordering");
        require(core.scanChunk(input, input.capacity() + 1, new int[]{0}, new int[]{255}, output) == -1, "Capacity guard");
        require(core.scanChunk(input, -1, new int[]{0}, new int[]{255}, output) == -1, "Negative length guard");
        require(core.scanChunk(input, 8, new int[]{256}, new int[]{255}, output) == -1, "Invalid pattern guard");
        require(core.scanChunk(input, 8, new int[]{0}, new int[]{}, output) == -1, "Mask length guard");
        require(core.scanChunk(input, 8, new int[]{0}, new int[]{255}, new int[0]) == 0, "Empty output");
        System.out.println("7 JNI smoke checks passed");
        ByteBuffer code = ByteBuffer.allocateDirect(8).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        code.putInt(0, 0xd503201f);
        code.putInt(4, 0x97ffffff);
        ByteBuffer decoded = ByteBuffer.allocateDirect(2048).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        require(core.decodeBatch(code, 8, 0x1000, true, decoded) == 2, "Batched decoder count");
        require(decoded.getInt(0) == 0xd503201f && decoded.getLong(32 + 8) == 0x1000, "Decoder raw word and relative branch");
        require(core.decodeBatch(code, 7, 0, true, decoded) == -1, "Decoder length guard");
        require(core.decodeBatch(code, 8, 0, true, decoded.asReadOnlyBuffer()) == -1, "Decoder read-only output guard");
        require(core.decodeBatch(code, 8, 0, true, code.duplicate()) == -1, "Decoder alias guard");
        require(core.decodeBatch(code, 8, 0, true, ByteBuffer.allocateDirect(32)) == -1, "Decoder capacity guard");
        System.out.println("JNI batch decoder metadata, bounds and alias checks passed");
        Path file = Files.createTempFile("droidlens-jni-mmap-", ".bin");
        try {
            byte[] source = new byte[20000];
            for (int i = 0; i < source.length; i++) source[i] = (byte) (i % 251);
            Files.write(file, source);
            long handle = core.openMmap(file.toString(), 17, 17001);
            try {
                ByteBuffer mapped = core.mappedBuffer(handle);
                require(mapped.isDirect() && mapped.isReadOnly() && mapped.capacity() == 17001, "Read-only direct slice capacity");
                require(mapped.get(0) == source[17] && mapped.get(17000) == source[17017], "Unaligned slice edges");
                count = core.scanChunk(mapped, mapped.capacity(), new int[]{17, 18}, new int[]{255, 255}, output);
                require(count == 8 && output[0] == 0 && output[1] == 251, "Scan read-only mmap directly");
            } finally {
                require(core.closeMmap(handle), "First close releases handle");
            }
            require(!core.closeMmap(handle), "Repeated close is harmless");
            try {
                core.mappedBuffer(handle);
                throw new AssertionError("Stale handle accepted");
            } catch (IllegalStateException expected) { /* handle is gone */ }
            for (long[] slice : new long[][]{{-1, 1}, {0, 0}, {19999, 2}, {Long.MAX_VALUE, 2}, {0, Long.MAX_VALUE}}) {
                try {
                    core.openMmap(file.toString(), slice[0], slice[1]);
                    throw new AssertionError("Invalid slice accepted");
                } catch (IOException expected) { /* no mapping created */ }
            }
            for (int i = 0; i < 100; i++) {
                handle = core.openMmap(file.toString(), 1, 4097);
                require(core.closeMmap(handle), "Repeated open/close");
            }
            require(!Files.readString(Path.of("/proc/self/maps")).contains(file.toString()), "No mmap remains after close");
            System.out.println("JNI mmap slice, direct scan, bounds, stale-handle and release checks passed");
        } finally {
            Files.deleteIfExists(file);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
