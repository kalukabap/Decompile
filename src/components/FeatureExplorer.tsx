import { useState } from 'react';

type FeatureTab = 'disasm' | 'graph' | 'script' | 'export';

interface FeatureSpec {
  id: FeatureTab;
  label: string;
  title: string;
  description: string;
  items: string[];
  previewTitle: string;
  previewLines: string[];
}

const FEATURES: FeatureSpec[] = [
  {
    id: 'disasm',
    label: 'ARM64 Disasm & Patch',
    title: 'Zero-Copy 64-Bit ARM64 Disassembler, Assembler & Branch Inverter',
    description:
      'Opens 100+ MB uncompressed .so libraries straight out of installed APKs via zero-copy mmap, decodes ARMv8.1 LSE atomics, NEON SIMD, AES/SHA/PMULL crypto, and PAC/BTI, and patches live with an inline mini-assembler.',
    items: [
      'Zero-copy APK Stored-Entry mmap + instant cached Installed Apps list',
      'Live ARM64 mini-assembler (MOV/B/BL/CBZ/ADD/SUB/NOP/RET) & 1-tap Branch Inverter',
      'Offline Itanium C++ (_Z...) & Rust v0 (_R...) demangler + self-verified unique AOB signatures',
      'Nibble-wildcard hex search (9? ?4), TBI pointer untagging, and Undo/Redo annotations',
    ],
    previewTitle: 'IDA VIEW-A · GameEngine::Init(JNIEnv*) @ 00004A80',
    previewLines: [
      '00004A80  paciasp',
      '00004A84  stp     x29, x30, [sp, #-0x20]!',
      '00004A88  adrp    x1, 0x10000',
      '00004A8C  add     x1, x1, #0x420 ; "com/game/NativeBridge"',
      '00004A90  aese    v0.16b, v1.16b ; ARMv8 AES',
      '00004A94  retaa',
    ],
  },
  {
    id: 'graph',
    label: 'Graph, F5 & Audit',
    title: 'Control-Flow Graph, AAPCS64 Pseudocode & Security Audit',
    description:
      'Builds basic-block CFGs with switch jump-table recovery and tail-call detection, lifts AAPCS64 parameters & float/HFA types in F5 pseudocode, and audits crypto constants, anti-debug checks, and Android 15 16 KB alignment.',
    items: [
      'Frustum-culled pinch-zoom CFG with switch-table & tail-call recovery',
      'Stripped ELF64 recovery via PT_DYNAMIC fallback & .eh_frame_hdr unwind tables',
      'One-tap Audit scanner: AES/SHA/ChaCha20 constants, ARMv8 CE opcodes, anti-debug & 16 KB check',
      'F5 pseudocode infers X0–X7/S0–S7/D0–D7 parameters, pairs CMP/FCMP branches, and lifts bitfields',
    ],
    previewTitle: 'PSEUDOCODE (F5) · GameEngine::Init(a1, a2)',
    previewLines: [
      '__int64 GameEngine::Init(int64_t a1, int64_t a2)',
      '{',
      '    uint64_t var_8;',
      '    x1 = "com/game/NativeBridge";',
      '    if (a1 != 0) {',
      '        x0 = JNI_RegisterNatives(a1, x1);',
      '    }',
      '    return x0;',
      '}',
    ],
  },
  {
    id: 'script',
    label: 'Scripts & IL2CPP',
    title: 'Python Script Engine, Bundled IL2CPP Auto-Load & RVA Linker',
    description:
      'Auto-detects Unity global-metadata.dat inside installed APKs, links C# method RVAs straight into libil2cpp.so functions, and runs 8 built-in Python analyzers against the active 64-bit binary.',
    items: [
      '8 built-in scripts: Summary, JNI Finder, Auto-Namer, Entropy, AOB, Hotspots, Crypto, IL2CPP',
      'One-tap Load Bundled global-metadata.dat & Link RVAs to libil2cpp.so',
      'Expanded hexlens API: demangle(), entropy(), search_bytes(), jni_methods(), bookmark()',
      'Extracts 64-bit arm64-v8a .so libraries straight from installed base & split APKs',
    ],
    previewTitle: 'Built-In Script · JNI Method Finder',
    previewLines: [
      'import hexlens',
      'methods = hexlens.jni_methods()',
      'print("Found", len(methods), "JNI endpoints in", hexlens.name())',
      'for m in methods[:20]:',
      '    print(" %08X  %s.%s" % (m.addr, m.java_class, m.java_method))',
      '    hexlens.bookmark(m.addr, "JNI:" + m.java_method)',
    ],
  },
  {
    id: 'export',
    label: 'Export & Diff',
    title: 'Zero-Alloc Streaming .lst, Live % Progress Bar & SPP Version Diff',
    description:
      'Stream 900+ MB full ARM64 disassembly listings at ~160 MB/s with zero UI lag via a 256 KB direct-byte pipeline, live bottom %/MB/s/ETA progress bar with Cancel, crash-safe SQLite WAL persistence, and Diaphora-style Small Primes Product version diffing.',
    items: [
      'Non-blocking bottom progress bar with live %, MB written, MB/s, ETA & instant Cancel',
      'Section-prefixed big-endian .lst output (.text/il2cpp) with resolved ADRP off_/[off_] comments',
      'SQLite WAL project database + Small Primes Product (SPP) normalized version diffing',
      '12-byte PIE trampoline synthesizer (ADRP+ADD+BR X16) & Itanium C++ RTTI vtable scanner',
    ],
    previewTitle: 'v1.4.2 Fast .lst Stream & Docked Progress',
    previewLines: [
      '.text:031B8FC0  D503245F  bti     c',
      '.text:031B8FCC  F00237C0  adrp    x0, 0x78b3000',
      '.text:031B8FD0  9135C000  add     x0, x0, #0xd70 ; off_78B3D70',
      '.text:031B8FD4  AA0003E1  mov     x1, x0',
      'Exporting libil2cpp.so.lst · 64.2% (582.1 MB · 163.6 MB/s · ~2s)',
    ],
  },
];

export function FeatureExplorer() {
  const [active, setActive] = useState<FeatureTab>('disasm');
  const current = FEATURES.find((f) => f.id === active) ?? FEATURES[0];

  return (
    <section id="features" className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <h2 className="text-xl font-semibold text-slate-100">
          Included in the Android APK
        </h2>
        <div
          role="tablist"
          aria-label="APK feature categories"
          className="flex flex-wrap items-center gap-1 p-1 bg-[#141920] border border-slate-800 rounded-lg"
        >
          {FEATURES.map((f) => {
            const isSelected = f.id === active;
            return (
              <button
                key={f.id}
                type="button"
                role="tab"
                aria-selected={isSelected}
                onClick={() => setActive(f.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  isSelected
                    ? 'bg-[#2997FF] text-slate-950'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                {f.label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 border border-slate-800 bg-[#141920] rounded-xl p-6">
        <div className="space-y-4">
          <h3 className="text-lg font-semibold text-slate-100">
            {current.title}
          </h3>
          <p className="text-sm text-slate-300 leading-relaxed">
            {current.description}
          </p>
          <ul className="space-y-2 pt-1 text-sm text-slate-300">
            {current.items.map((item) => (
              <li key={item} className="flex items-start gap-2.5">
                <span className="text-[#2997FF] font-mono select-none" aria-hidden="true">
                  -
                </span>
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="bg-[#0B0E12] border border-slate-800 rounded-lg p-4 font-mono text-xs overflow-x-auto">
          <div className="text-slate-400 pb-3 mb-3 border-b border-slate-800">
            {current.previewTitle}
          </div>
          <pre className="text-slate-200 leading-6">
            {current.previewLines.join('\n')}
          </pre>
        </div>
      </div>
    </section>
  );
}
