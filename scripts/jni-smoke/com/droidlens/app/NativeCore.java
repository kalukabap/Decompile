package com.droidlens.app;

import java.nio.ByteBuffer;
import java.util.Arrays;

/** Host JNI ABI regression check, using the exact Kotlin class and method names. */
public final class NativeCore {
    private native int scanChunk(ByteBuffer input, int length, int[] values, int[] masks, int[] output);

    public static void main(String[] args) {
        System.loadLibrary("droidlens_core");
        NativeCore core = new NativeCore();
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
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
