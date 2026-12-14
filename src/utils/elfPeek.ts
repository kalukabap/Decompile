export interface ElfPeekSummary {
  fileName: string;
  sizeBytes: number;
  is64Bit: boolean;
  littleEndian: boolean;
  machine: string;
  elfType: string;
  entryPointHex: string;
  sections: Array<{
    name: string;
    addrHex: string;
    offsetHex: string;
    sizeBytes: number;
  }>;
  strings: string[];
}

export function buildDemoElfHeaderBytes(): Uint8Array {
  // Minimal valid ELF64 AArch64 header + .shstrtab + .rodata for browser quick-peek demo
  const buf = new Uint8Array(512);
  const view = new DataView(buf.buffer);
  buf[0] = 0x7f;
  buf[1] = 0x45; // E
  buf[2] = 0x4c; // L
  buf[3] = 0x46; // F
  buf[4] = 2; // ELF64
  buf[5] = 1; // Little-endian
  buf[6] = 1;
  view.setUint16(16, 3, true); // ET_DYN
  view.setUint16(18, 183, true); // EM_AARCH64
  view.setUint32(20, 1, true);
  view.setBigUint64(24, 0x4a80n, true); // e_entry
  view.setBigUint64(40, 256n, true); // e_shoff
  view.setUint16(52, 64, true);
  view.setUint16(58, 64, true); // e_shentsize
  view.setUint16(60, 3, true); // e_shnum
  view.setUint16(62, 2, true); // e_shstrndx

  // .rodata string at offset 96
  const sampleStr = 'com/unity3d/player/NativeLoader\0libmain.so\0JNI_OnLoad\0';
  for (let i = 0; i < sampleStr.length; i++) {
    buf[96 + i] = sampleStr.charCodeAt(i);
  }

  // .shstrtab at offset 192
  const shStr = '\0.rodata\0.shstrtab\0';
  for (let i = 0; i < shStr.length; i++) {
    buf[192 + i] = shStr.charCodeAt(i);
  }

  // Section 1: .rodata
  view.setUint32(256 + 64, 1, true); // sh_name
  view.setUint32(256 + 64 + 4, 1, true); // PROGBITS
  view.setBigUint64(256 + 64 + 16, 0x800n, true); // sh_addr
  view.setBigUint64(256 + 64 + 24, 96n, true); // sh_offset
  view.setBigUint64(256 + 64 + 32, 64n, true); // sh_size

  // Section 2: .shstrtab
  view.setUint32(256 + 128, 9, true);
  view.setUint32(256 + 128 + 4, 3, true);
  view.setBigUint64(256 + 128 + 24, 192n, true);
  view.setBigUint64(256 + 128 + 32, 32n, true);

  return buf;
}

export function parseElfPeek(fileName: string, bytes: Uint8Array): ElfPeekSummary {
  if (bytes.length < 52) {
    throw new Error('File is smaller than 52 bytes.');
  }
  if (bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    throw new Error('Not a valid ELF binary (missing 7F 45 4C 46 magic).');
  }

  const is64Bit = bytes[4] === 2;
  const littleEndian = bytes[5] !== 2;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  const eType = view.getUint16(16, littleEndian);
  const eMachine = view.getUint16(18, littleEndian);

  const machineMap: Record<number, string> = {
    183: 'AArch64 (ARM64)',
    40: 'ARM32',
    62: 'x86_64',
    3: 'x86',
  };

  const typeMap: Record<number, string> = {
    1: 'ET_REL',
    2: 'ET_EXEC',
    3: 'ET_DYN (Shared Object)',
    4: 'ET_CORE',
  };

  const entry = is64Bit
    ? Number(view.getBigUint64(24, littleEndian))
    : view.getUint32(24, littleEndian);
  const shOff = is64Bit
    ? Number(view.getBigUint64(40, littleEndian))
    : view.getUint32(32, littleEndian);
  const shEntSize = is64Bit
    ? view.getUint16(58, littleEndian)
    : view.getUint16(46, littleEndian);
  const shNum = is64Bit
    ? view.getUint16(60, littleEndian)
    : view.getUint16(48, littleEndian);
  const shStrNdx = is64Bit
    ? view.getUint16(62, littleEndian)
    : view.getUint16(50, littleEndian);

  const rawSh: Array<{ nameIdx: number; addr: number; offset: number; size: number }> = [];
  if (shOff > 0 && shNum > 0 && shEntSize > 0) {
    for (let i = 0; i < shNum; i++) {
      const b = shOff + i * shEntSize;
      if (b + shEntSize > bytes.length) break;
      const nameIdx = view.getUint32(b, littleEndian);
      const addr = is64Bit
        ? Number(view.getBigUint64(b + 16, littleEndian))
        : view.getUint32(b + 12, littleEndian);
      const offset = is64Bit
        ? Number(view.getBigUint64(b + 24, littleEndian))
        : view.getUint32(b + 16, littleEndian);
      const size = is64Bit
        ? Number(view.getBigUint64(b + 32, littleEndian))
        : view.getUint32(b + 20, littleEndian);
      rawSh.push({ nameIdx, addr, offset, size });
    }
  }

  const strTab = rawSh[shStrNdx];
  const readCString = (off: number): string => {
    if (off < 0 || off >= bytes.length) return '';
    let out = '';
    for (let p = off; p < bytes.length && out.length < 120; p++) {
      const c = bytes[p];
      if (c === 0) break;
      out += c >= 0x20 && c <= 0x7e ? String.fromCharCode(c) : '.';
    }
    return out;
  };

  const sections = rawSh
    .map((s, idx) => ({
      name: strTab ? readCString(strTab.offset + s.nameIdx) || `(section ${idx})` : `(section ${idx})`,
      addrHex: `0x${s.addr.toString(16).toUpperCase().padStart(8, '0')}`,
      offsetHex: `0x${s.offset.toString(16).toUpperCase().padStart(8, '0')}`,
      sizeBytes: s.size,
    }))
    .filter((s) => s.sizeBytes > 0);

  // Extract printable ASCII strings >= 5 chars (capped at 60)
  const strings: string[] = [];
  let cur = '';
  for (let i = 0; i < Math.min(bytes.length, 262144); i++) {
    const c = bytes[i];
    if (c >= 0x20 && c <= 0x7e) {
      cur += String.fromCharCode(c);
    } else {
      if (c === 0 && cur.length >= 5) {
        strings.push(cur);
        if (strings.length >= 60) break;
      }
      cur = '';
    }
  }

  return {
    fileName,
    sizeBytes: bytes.length,
    is64Bit,
    littleEndian,
    machine: machineMap[eMachine] ?? `Machine ${eMachine}`,
    elfType: typeMap[eType] ?? `Type ${eType}`,
    entryPointHex: `0x${entry.toString(16).toUpperCase().padStart(8, '0')}`,
    sections,
    strings,
  };
}
