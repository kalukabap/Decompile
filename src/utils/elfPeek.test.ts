import test from 'node:test';
import assert from 'node:assert/strict';
import { buildDemoElfHeaderBytes, parseElfPeek } from './elfPeek';

test('parseElfPeek parses valid ELF64 AArch64 demo bytes', () => {
  const bytes = buildDemoElfHeaderBytes();
  const res = parseElfPeek('libmain.so', bytes);
  assert.equal(res.is64Bit, true);
  assert.equal(res.littleEndian, true);
  assert.equal(res.machine, 'AArch64 (ARM64)');
  assert.equal(res.entryPointHex, '0x00004A80');
  assert.ok(res.sections.some((s) => s.name === '.rodata'));
  assert.ok(res.strings.includes('com/unity3d/player/NativeLoader'));
});

test('parseElfPeek rejects invalid non-ELF files', () => {
  assert.throws(() => parseElfPeek('bad.bin', new Uint8Array(64)), /Not a valid ELF binary/);
});
