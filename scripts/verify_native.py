"""Fail CI for non-AArch64 ELF or PT_LOAD segments incompatible with 16 KB pages."""
import struct
import sys


def verify(path):
    with open(path, "rb") as stream:
        header = stream.read(64)
        assert len(header) == 64 and header[:6] == b"\x7fELF\x02\x01", "Expected little-endian ELF64"
        assert struct.unpack_from("<H", header, 18)[0] == 183, "Expected AArch64"
        offset = struct.unpack_from("<Q", header, 32)[0]
        stride, count = struct.unpack_from("<HH", header, 54)
        assert stride >= 56 and count > 0, "Invalid program headers"
        loads = 0
        for index in range(count):
            stream.seek(offset + index * stride)
            raw = stream.read(56)
            assert len(raw) == 56, "Truncated program header"
            kind, _, file_offset, address, _, _, _, alignment = struct.unpack("<IIQQQQQQ", raw)
            if kind == 1:
                loads += 1
                assert alignment >= 16384 and alignment & (alignment - 1) == 0, "Invalid PT_LOAD alignment"
                assert file_offset % 16384 == address % 16384, "Incongruent PT_LOAD"
        assert loads, "No PT_LOAD segments"
    print(f"Verified ELF64/AArch64 and 16 KB alignment: {path}")


if __name__ == "__main__":
    verify(sys.argv[1])
