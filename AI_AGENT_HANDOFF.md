# DroidLens — AI Agent Master Handoff, Missing Features Audit & GitHub Actions Native Cross-Compilation Playbook

> **Audience:** Autonomous AI coding agents (Claude Code, Codex, Cursor, Windsurf, Gemini CLI, Devin, etc.) and human engineers taking over **DroidLens** (`com.droidlens.app`).
> **Last Verified Baseline:** `2026-12-14` · **v1.4.2** (`versionCode = 7`) · 64-bit ARM64 (`ELF64` / `AArch64`) only.
> **Companion Docs in Repo:**
> - `/Brain.md` — Always read first and update after every edit (project memory, map, ripple rules, change log).
> - `/scrap.md` — 204 KiB (`208,255` bytes, 20 sections, 48 failure modes & fixes) deep reverse-engineering research corpus.

---

## 1. Verified Current Baseline (`v1.4.2`)

### 1.1 Build Stack & Verified Metrics
- **Package ID:** `com.droidlens.app` (`minSdk = 26`, `targetSdk = 34`, `compileSdk = 34`)
- **Toolchain:** Android Gradle Plugin `8.4.2`, Kotlin `1.9.24`, Gradle `8.7`, JDK `17`
- **APK Artifact:** `/public/downloads/droidlens-debug.apk` (copied from `/android/app/build/outputs/apk/debug/app-debug.apk`)
  - Exact size: `3,771,246` bytes (`3.60 MiB`)
  - SHA-256: `8d9169a285d1770717a251457ecc17d1534f96432a06d18e0de19479c544b040`
  - APK Signature Scheme v2: Verified (`apksigner verify --verbose`)
- **Verified Unit Tests:** `14/14` JUnit4 tests passing (`0` skipped, `0` failures, `0` errors, `0` Kotlin warnings) via `gradle -p android testDebugUnitTest --no-daemon`.
- **Verified `.lst` Export Benchmark:** `550,000` instructions (`35,001,292` bytes) streamed in `204 ms` (`163.6 MB/s`) via zero-allocation `ExportManager.writeFullLstFast`.
- **Web Companion Portal:** Vite + React + TypeScript on port `3000` (`src/utils/elfPeek.test.ts`: `2/2` pass, `tsc --noEmit`: 0 errors).

### 1.2 Exact Kotlin Codebase Inventory (`16,392` Total Lines)

| File (`/android/app/src/.../com/droidlens/app/`) | Lines | Role & Status |
|---|---:|---|
| `WorkspaceActivity.kt` | 3,107 | 14-tab UI, docked bottom export `%`/MB/s/ETA/Cancel bar, Audit dialog, patcher, search (**Hotspot: needs modularization**) |
| `ArmDisassembler.kt` | 1,742 | Pure-Kotlin ARM64 decoder (`MOV`/`STNP` fixed, `ADRP` `off_`/`[off_]`, LSE, Crypto, NEON, PAC/BTI, `LDUR*`) |
| `ExportManager.kt` | 1,581 | 256 KB `FastAsciiWriter` + zero-alloc fast-path ARM64 `.lst` & `.c` streaming exporter (`163.6 MB/s`) with progress/cancel |
| `ScriptEngine.kt` | 1,384 | Built-in Python-syntax `hexlens` scripting engine (`def`, `if/elif`, `while`, 8 built-in scripts) |
| `ElfParser.kt` | 1,205 | ELF64 parser: multi-section `.text`+`il2cpp` BL discovery with in-place compaction, stripped `PT_DYNAMIC`, `.eh_frame_hdr`, RELR, 16 KB/RELRO, Flutter/Go |
| `BinaryAnalytics.kt` | 777 | Entropy, nibble-wildcard AOB (`9? ?4`), TBI untagging, on-demand xrefs, crypto/anti-debug audit, multi-section JNI table & Itanium RTTI vtables |
| `CppDemangler.kt` | 673 | Offline Itanium C++ (`_Z...`) & Rust v0 (`_R...`) demangler + LRU cache |
| `CoreEngineTest.kt` (`test/`) | 614 | 14 JUnit4 tests (ELF64, MOV/STNP, multi-section il2cpp, fast `.lst` benchmark/cancel, 12B PIE trampolines, SPP diff, stripped `.eh_frame_hdr`) |
| `PseudocodeGenerator.kt` | 514 | Single-pass textual AAPCS64 F5 lifter (needs upgrade to Braun SSA + SAILR) |
| `MainActivity.kt` | 460 | Launcher, file/APK/metadata pickers, zero-copy recent launcher |
| `GraphView.kt` | 379 | Frustum-culled pinch-zoom/pan CFG canvas |
| `SampleBinary.kt` | 373 | In-memory ELF64 `libmain.so` generator for tests & sample mode |
| `Arm64Patcher.kt` | 365 | Mini-assembler, 12B PIE `ADRP+ADD+BR X16` trampoline, branch inverter, return stubs, self-verifying unique AOB |
| `ProjectStore.kt` | 361 | SQLite WAL project store wrapper + legacy JSON migration + Undo/Redo stack + UI prefs |
| `BinaryBuffer.kt` | 351 | `MappedByteBuffer` / `fromFileSlice` zero-copy APK mmap + `ConcurrentHashMap` patch overlay + 256 KB streaming writer |
| `InstalledAppsActivity.kt` | 351 | Cached searchable installed-apps & split-APK `.so` browser |
| `ApkHelper.kt` | 328 | Cached installed-apps scanner, ZIP64-guarded `STORED` `.so` offset locator, bundled `global-metadata.dat` finder |
| `BinaryModels.kt` | 282 | Core data models (`LoadedBinary`, `CodeRegion`, `ElfFunction`, `Instruction`, `XrefEntry`, `Il2CppData`) |
| `Arm64Reference.kt` | 274 | Offline ARM64 instruction reference (`REF` tap-to-explain) |
| `ControlFlowAnalyzer.kt` | 265 | Basic-block CFG + `ADRP+ADD+LDRSW+BR` switch-table recovery + tail-call detection |
| `Il2CppParser.kt` | 237 | Unity `global-metadata.dat` (`0xFAB11BAF`) parser + multi-section `.text`+`il2cpp` CodeGenModule linker |
| `ScriptActivity.kt` | 223 | Background script editor + Copy/Save/Notes |
| `ProjectDatabase.kt` | 209 | Transactional Android SQLite WAL database (`droidlens_projects.db`) |
| `DiffAnalyzer.kt` | 142 | Diaphora-style Small Primes Product (SPP) + string-anchor version differ |
| `DisasmRowMapper.kt` | 103 | O(F) virtualized row mapper for unlimited instructions |
| `MinimapBarView.kt` | 92 | Color-coded binary address bar |

---

## 2. Brutally Honest Audit: What Is Implemented vs. Missing From `scrap.md`

Do **not** assume features described in `/scrap.md` exist in `/android/`! Use this exact ground-truth status table:

### ✅ Implemented in Pure Kotlin / Android SDK (Working in v1.4.2)
- Zero-copy `STORED` APK slice mapping (`BinaryBuffer.fromFileSlice` + `ApkHelper.findStoredEntryDataOffset` with ZIP64 guard)
- Multi-section executable scanning (`.text` + `il2cpp`), in-place BL deduplication compaction, `1.2M` function ceiling
- Stripped ELF64 `PT_DYNAMIC` fallback + `.eh_frame_hdr` FDE start-address recovery + `RELR` count + Android 15 16 KB page & `PT_GNU_RELRO` overlap audit
- ARM64 decoder covering ALU, bitfields, bitmasks (`DecodeBitMasks` validated), LSE atomics, ARMv8 Crypto (`AESE`/`AESD`/`SHA256H`/`PMULL`), NEON, scalar FP, PAC/BTI, `LDUR*`/`STUR*`, `MOV`/`ORR` vs `STNP` fixed, caller-saved `X0..X18` ADRP tracking + `; off_XXXX` / `; [off_XXXX]` comments
- Ultra-fast 256 KB direct-byte `.lst` streaming exporter (`163.6 MB/s`) + non-blocking bottom `%` / MB / MB/s / ETA / Cancel progress bar
- Offline Itanium C++ (`_Z...`) + Rust v0 (`_R...`) demangler with LRU cache
- Live ARM64 mini-assembler + 1-tap branch inverter (`B.cond`/`CBZ`/`TBZ`) + 12-byte PIE `ADRP+ADD+BR X16` (±4 GiB) trampoline synthesizer + self-verifying unique AOB generator
- Crash-safe SQLite WAL `ProjectDatabase` (`droidlens_projects.db`) with legacy JSON auto-migration
- Diaphora-style Small Primes Product (SPP) + string-anchor version diffing (`DiffAnalyzer`)
- Itanium C++ RTTI vtable scanner (`_ZTV` + `.data.rel.ro`), multi-section 24-byte `JNINativeMethod` table scanner, ARMv8 CE + S-Box crypto scanner, TBI pointer untagging

### ⚠️ Partially Implemented (Needs Deeper Engineering)
| Area | Current State in v1.4.2 | What Is Still Missing |
|---|---|---|
| **IL2CPP (`Il2CppParser.kt`)** | Parses `global-metadata.dat` v24–v31 headers/classes/methods + heuristic `CodeGenModule` anchor (`mscorlib.dll` / `Assembly-CSharp.dll`) | Full `Il2CppCodeRegistration` + `Il2CppMetadataRegistration` resolution, exact per-method RVA binding for all 100k+ methods, `GenericMethodTable`, C# class **field byte-offset struct dumper** (e.g. `; Player->hp`), encrypted metadata scriptable decrypt hook |
| **F5 Decompiler (`PseudocodeGenerator.kt`)** | Single-pass textual lifter with basic AAPCS64 param inference and `CMP` pairing | Genuine 18-op **Braun (2013) SSA IR**, dead-flag elimination, constant folding, Ghidra-style **incremental stack-slot promotion**, `X18` Android ShadowCallStack stripping, **SAILR** compiler-aware CFG structuring (undo Clang epilogue tail-merging) |
| **CFG & `.eh_frame` (`ElfParser.kt`, `ControlFlowAnalyzer.kt`)** | Reads `.eh_frame_hdr` start addresses + single-pattern `ADRP+ADD+LDRSW+BR` switch tables | Full `.eh_frame` CIE/FDE parsing for exact `[start, end)` bounds, inter-procedural `noreturn` propagation (`abort`/`__stack_chk_fail`/`il2cpp_codegen_raise_exception`), general backward-slice switch tables (`LDRB`/`LDRH`/`ADR` + `CMP` bounds), `LDR literal` pool data-bitmap marking |
| **Android Relocations (`ElfParser.kt`)** | Counts `RELR` entries | Full `unpackRelr()` (63-bit bitmap unpacking via `numberOfTrailingZeros`) + `DT_ANDROID_RELA` (`APS2` SLEB128) unpacker into a searchable relocated-pointer index |
| **Flutter / Go (`ElfParser.kt`)** | Detects Dart AOT & Go `pclntab` magic | Full **Blutter-style Dart AOT snapshot + `X27` Object Pool (`PP`) parser** (resolving `[x27, #off]` strings/classes/methods) and full Go `pclntab` function/file-line table decoding |
| **UI Performance (`WorkspaceActivity.kt`)** | Virtualized `RecyclerView` + `SpannableStringBuilder` + `GraphView` frustum culling | Custom zero-GC **Hardware `Canvas` virtual Disasm & Hex view** (0 `Span` allocations per frame at 120 FPS) + background-threaded Sugiyama CFG layout with zoom LOD |

### ❌ Completely Missing (Requires Native Rust/C++ Cross-Compilation or New Engines)
1. **Native Rust Core (`libdroidlens_core.so`) via `cargo-ndk` + JNI `DirectByteBuffer`:**
   - Currently `android/app/src/main/jniLibs/` does **not exist** (`mergeDebugNativeLibs NO-SOURCE`).
   - Missing deterministic native `mmap`/`munmap`/`madvise` (eliminating ART's `MappedByteBuffer` virtual address leak).
2. **Spec-Generated ARM64 Disassembler (`exarmo-aarch64` or Capstone v6 Auto-Sync):**
   - Replaces hand-maintained Kotlin opcode tables (`ArmDisassembler.kt` + `ExportManager.kt` fast-path) with a single spec-verified source of truth supporting **ARMv8.9, SVE, SVE2, SME, PAC, BTI, LSE2**.
3. **Two-Pass Flat CSR Xref Graph + Roaring Bitmaps (`.dlidx` off-heap mmap sidecar):**
   - Enables instant O(1) xrefs on 150+ MB `libil2cpp.so` (~40 MB off-heap RAM for 5M xrefs instead of >2.5 GB Java heap).
4. **ARM64 NEON SIMD Two-Anchor Wildcard AOB Scanner (`vceqq_u8` + `vmaxvq_u8`):**
   - >4 GB/s byte & nibble-wildcard search directly in native ARM64 code.
5. **DWARF v5 / `.debug_info` Loader (`gimli` + `object` crates):**
   - Lazy CU-indexed DWARF v5 parsing for unstripped/debug `.so` files (struct layouts, local vars, source file/line numbers).
6. **Binary Ninja WARP-Style Cryptographic Basic-Block Function Signatures:**
   - Normalized basic-block GUIDs + downloadable offline NDK `libc++`/BoringSSL/Unity/Rust stdlib signature packs to auto-identify 40–70% of stripped boilerplate functions.
7. **Bounded Function-Scoped ARM64 Micro-Emulator (Constant Folding & OLLVM CFF Unflattening):**
   - Concrete/abstract ARM64 register+stack emulator with stubbed external calls and **fork-on-`CSEL`** to de-flatten OLLVM control-flow loops and fold obfuscated pointers/strings.
8. **Android 15 16 KB-Safe ELF64 `PT_LOAD` Segment Expander (`LIEF`-Style):**
   - Appends a clean `0x4000`-aligned `PT_LOAD (PF_R|PF_X)` code cave (preserving `PT_NOTE` BuildIDs and `p_offset % 0x4000 == p_vaddr % 0x4000`) for arbitrary-size patches via 12B PIE trampolines.
9. **Offline `.drcov` Dynamic Coverage Importer (DynamoRIO / Frida Stalker):**
   - Imports `.drcov` basic-block execution traces to highlight executed code green in `IDA VIEW-A`, `GRAPH`, `MinimapBarView`, and filter `FUNCTIONS` to hit-only functions.
10. **Embedded `QuickJS` (`rquickjs` ~1 MB) Scripting Engine:**
    - Optional full ES2020 + `BigInt` (native 64-bit address math) scripting runtime alongside the built-in Python DSL without Chaquopy's 25 MB bloat.
11. **Hybrid Neuro-Symbolic AI Assistant (`llama.cpp` On-Device GBNF Renamer + LAN PC `LLM4Decompile-Ref` / `ReSym` / `XRefer` Bridge):**
    - On-device optional downloadable `Q4_K_M` 1.5B model with strict GBNF JSON grammar strictly for variable/function renaming & 1-line summary (zero code hallucination), plus LAN bridge to desktop GPUs for `ReSym` struct recovery and `XRefer` callgraph cluster triage.

---

## 3. The GitHub Actions Native Cross-Compilation Trick

### Why Native `.so` Libraries Were Not Built Inside AI Studio
The AI Studio build sandbox shares a **4.0 GiB RAM / tmpfs** root filesystem. Installing JDK 17 + Gradle 8.7 + Android SDK 34 already leaves limited headroom; downloading Android NDK (~1.4 GB unpacked) + Rust toolchain + `aarch64-linux-android` target + Cargo crates triggers OOM/ENOSPC kills.

### The Trick: Offload Rust/C++ NDK Cross-Compilation to Free GitHub Actions (`ubuntu-latest`)
GitHub Actions `ubuntu-latest` runners provide **16 GB RAM, 4 vCPUs, 14+ GB free disk, AND pre-installed Android SDK + Android NDK** (`$ANDROID_NDK_LATEST_HOME`) out of the box!

Any AI agent or developer can use **two workflows**:
1. **Full CI Native Build:** Compile `rust-core/` -> `libdroidlens_core.so` (`arm64-v8a` with Android 15 **16 KB ELF alignment**), copy into `android/app/src/main/jniLibs/arm64-v8a/`, run `cargo test`, `gradle testDebugUnitTest`, and `gradle assembleDebug`, and upload the signed APK as a downloadable GitHub Artifact/Release.
2. **Prebuilt `.so` Drop-In Trick (for RAM-limited sandboxes):** Have GitHub Actions build **only** `libdroidlens_core.so` (typically `0.8–2.5 MB` stripped with LTO) and commit or attach it to a release so lightweight sandboxes can package it directly via `android/app/src/main/jniLibs/arm64-v8a/libdroidlens_core.so` with **zero NDK needed locally**!

### 3.1 Ready-to-Use GitHub Actions Workflow (`.github/workflows/build-droidlens-native.yml`)

```yaml
name: Build DroidLens (Rust NDK + Android ARM64 APK)

on:
  push:
    branches: [ main ]
  pull_request:
  workflow_dispatch:

env:
  # CRITICAL for Android 15+ 16 KB page-size devices!
  CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS: "-C link-arg=-Wl,-z,max-page-size=16384"

jobs:
  build-native-and-apk:
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up JDK 17
        uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: "17"
          cache: gradle

      - name: Set up Rust + aarch64-linux-android target
        uses: dtolnay/rust-toolchain@stable
        with:
          targets: aarch64-linux-android

      - name: Cache Cargo registry & target
        uses: Swatinem/rust-cache@v2
        with:
          workspaces: rust-core

      - name: Install cargo-ndk (prebuilt binary, <5s)
        uses: taiki-e/install-action@cargo-ndk

      - name: Verify pre-installed Android NDK on ubuntu-latest
        run: |
          echo "ANDROID_HOME=$ANDROID_HOME"
          echo "ANDROID_NDK_LATEST_HOME=$ANDROID_NDK_LATEST_HOME"
          ls -la "$ANDROID_NDK_LATEST_HOME"

      - name: Run Rust host unit tests (x86_64)
        working-directory: rust-core
        run: cargo test --release

      - name: Cross-compile libdroidlens_core.so for arm64-v8a (API 26+, 16 KB aligned)
        working-directory: rust-core
        env:
          ANDROID_NDK_HOME: ${{ env.ANDROID_NDK_LATEST_HOME }}
        run: |
          cargo ndk \
            -t arm64-v8a \
            -p 26 \
            -o ../android/app/src/main/jniLibs \
            build --release

      - name: Strip symbols & verify 16 KB ELF PT_LOAD alignment
        run: |
          SO="android/app/src/main/jniLibs/arm64-v8a/libdroidlens_core.so"
          "$ANDROID_NDK_LATEST_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" --strip-unneeded "$SO"
          "$ANDROID_NDK_LATEST_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf" -lW "$SO" | grep LOAD
          ls -lh "$SO"

      - name: Run Android JUnit4 unit tests
        run: gradle -p android testDebugUnitTest --no-daemon

      - name: Build Debug APK
        run: gradle -p android assembleDebug --no-daemon

      - name: Verify APK signature & metadata
        run: |
          APK="android/app/build/outputs/apk/debug/app-debug.apk"
          BUILD_TOOLS=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -n 1)
          "$BUILD_TOOLS/apksigner" verify --verbose "$APK"
          "$BUILD_TOOLS/aapt2" dump badging "$APK" | head -n 6
          sha256sum "$APK"

      - name: Upload APK & Native .so Artifacts
        uses: actions/upload-artifact@v4
        with:
          name: droidlens-arm64-artifacts
          path: |
            android/app/build/outputs/apk/debug/app-debug.apk
            android/app/src/main/jniLibs/arm64-v8a/libdroidlens_core.so
```

### 3.2 Recommended `rust-core/Cargo.toml` Skeleton

```toml
[package]
name = "droidlens_core"
version = "0.1.0"
edition = "2021"

[lib]
name = "droidlens_core"
crate-type = ["cdylib", "rlib"]

[dependencies]
jni = "0.21"
memmap2 = "0.9"
exarmo-aarch64 = "0.1"      # Official Arm ISA spec-generated AArch64/SVE2/SME decoder
object = "0.36"             # Zero-copy ELF64/PT_LOAD/PT_DYNAMIC parser
gimli = "0.31"              # Lazy CU-indexed DWARF v5 + full .eh_frame CIE/FDE parser
rustc-demangle = "0.1"      # Complete Rust v0 + legacy demangler
roaring = "0.10"            # Compressed Roaring Bitmaps for O(1) multi-filter queries
# Optional Phase 3/4 features:
# rquickjs = { version = "0.6", optional = true }
# capstone = { version = "0.12", optional = true }

[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
panic = "abort"
strip = "symbols"
```

### 3.3 Mandatory Android 15 (16 KB Page) & Gradle `build.gradle.kts` Config
When bundling `libdroidlens_core.so`, add the following inside `android { ... }` in `/android/app/build.gradle.kts`:
```kotlin
android {
    defaultConfig {
        ndk {
            abiFilters += listOf("arm64-v8a") // Strictly 64-bit ARM64 only!
        }
    }
    packaging {
        jniLibs {
            // Keeps .so uncompressed & 16 KB aligned inside APK (Android 15 requirement!)
            useLegacyPackaging = false
        }
    }
}
```
And in `gradle.properties` on GitHub Actions (you can override via `-Dorg.gradle.jvmargs=-Xmx4096m` in CI while keeping `-Xmx1024m` checked in for small sandboxes!).

### 3.4 Zero-Copy JNI `DirectByteBuffer` Pattern (NEVER Cross JNI Per-Instruction!)
Calling a JNI method 18,600,000 times (once per instruction) destroys performance. Always batch across a reusable `ByteBuffer.allocateDirect(...)`:
- **Handle-based native `mmap`:**
  - `external fun nativeOpenMmap(fd: Int, offset: Long, length: Long): Long` -> returns opaque native handle (`Box::into_raw`), calls Linux `mmap(PROT_READ, MAP_PRIVATE)` + `madvise(MADV_SEQUENTIAL)` / `MADV_RANDOM`.
  - `external fun nativeCloseMmap(handle: Long)` -> deterministic `munmap()` (fixes ART `MappedByteBuffer` leak forever!).
- **Batch decode / `.lst` streaming:**
  - `external fun nativeStreamLst(handle: Long, outFd: Int, progressCallback: ExportProgressCallback): Long` -> Rust decodes all 18.6M instructions using `exarmo-aarch64` directly into a 1 MB buffer written via Linux `write(outFd, ...)` — zero JVM heap allocations, expected **400–800+ MB/s** (saturated UFS flash speed!).
- **NEON SIMD AOB scan:**
  - `external fun nativeScanAobNeon(handle: Long, patVals: ByteArray, patMasks: ByteArray, outOffsets: IntArray, maxHits: Int): Int` -> scans 150 MB in `<40 ms` using `std::arch::aarch64::{vld1q_u8, vceqq_u8, vmaxvq_u8}`.
- **CSR Xref Index Build & Query:**
  - `external fun nativeBuildCsrIndex(handle: Long, sidecarPath: String): Long` -> builds flat `.dlidx` CSR file in 2 linear passes (~1.5s for 150 MB), then `nativeQueryXrefs(indexHandle, targetAddr, outBuf)` answers in **<0.05 ms**.

### 3.5 Cross-Compiling C/C++ Libraries (Capstone v6, `llama.cpp`, Unicorn) in the Same CI Job
If adding C/C++ libraries via CMake alongside Rust:
```bash
cmake -S external/llama.cpp -B build-arm64 \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_LATEST_HOME/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-26 \
  -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_SHARED_LINKER_FLAGS="-Wl,-z,max-page-size=16384"
cmake --build build-arm64 -j$(nproc)
```
Note: `-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` + `-Wl,-z,max-page-size=16384` is **mandatory** for Android 15+ 16 KB page-size compatibility!

---

## 4. Prioritized Roadmap: 15 Advanced Upgrades for Incoming AI Agents

### Tier 1 — Highest Leverage Native & Scaling Upgrades
1. **Rust `libdroidlens_core.so` (`exarmo-aarch64` + Native `mmap`/`munmap`):** Eliminates all hand-written decoder bugs and ART `MappedByteBuffer` leaks; unifies `ArmDisassembler` and `ExportManager` into one spec-verified backend.
2. **Two-Pass Flat CSR Xref Graph + Roaring Bitmaps (`.dlidx` sidecar):** Brings instant O(1) xrefs to 150+ MB `libil2cpp.so` with ~40 MB off-heap RAM.
3. **Two-Anchor Rare-Byte ARM64 NEON SIMD AOB Scanner:** >4 GB/s wildcard pattern search.
4. **Full `.eh_frame` CIE/FDE Parser (`gimli`) + Inter-Procedural `noreturn` Propagation:** Recovers 95–99% exact `[start, end)` stripped function bounds and severs dead fallthroughs after `abort`/`__stack_chk_fail`/`il2cpp_codegen_raise_exception`.
5. **Hardware `Canvas` Virtual Disassembly & Hex View:** Replaces `RecyclerView` + `Spannable` with a zero-GC `Canvas` renderer locked at 120 FPS + background Sugiyama CFG layout with zoom LOD.

### Tier 2 — True Decompiler & Type Recovery
6. **Braun et al. (2013) On-The-Fly SSA IR + Incremental Stack Promotion:** Replaces textual `PseudocodeGenerator.kt` with a slim 18-op ARM64 SSA IR, constant folding, dead-flag elimination, `X18` ShadowCallStack stripping, and stack-slot-to-local-variable promotion.
7. **SAILR Compiler-Aware CFG Structuring:** Inverts Clang `-O2`/`-Os` epilogue tail-merging and short-circuiting for readable C without `DREAM` code duplication.
8. **Disk-Flushed Modular Pipeline (`rev.ng` Clift Style):** Streams per-function CFG/SSA artifacts into an LRU disk cache so 350 MB `libUE4.so` never triggers Android `lmkd`.
9. **Full Android `RELR` + `DT_ANDROID_RELA` (`APS2`) Unpacker:** Unpacks all 63-bit bitmap & SLEB128 relocations into a live pointer table (unlocks stripped vtables, GOT, and IL2CPP registration tables).

### Tier 3 — Game Engine, Mobile Ecosystem & Binary Tooling
10. **Full Unity 6 / IL2CPP v24–v31+ `CodeRegistration` + `MetadataRegistration` + Struct Field-Offset Dumper:** Auto-names all 100k+ C# methods AND annotates `[x0, #0x48]` with `; ClassName->fieldName (type)`.
11. **Native Flutter / Dart AOT (`libapp.so`) Snapshot & `X27` Object-Pool (`PP`) Decoder (`Blutter` Parity):** Resolves `[x27, #off]` Dart strings, classes, and closures inline.
12. **Binary Ninja WARP-Style Basic-Block Cryptographic Signatures:** Offline NDK/Bionic/BoringSSL/Unity/Rust signature packs to auto-label 40–70% of stripped library code in seconds.
13. **Android 15 16 KB-Safe ELF64 `PT_LOAD` Segment Expander (`LIEF` Style):** Safely appends new executable code caves without touching `PT_NOTE` or breaking `PT_GNU_RELRO`, wired via our 12B PIE `ADRP+ADD+BR X16` trampoline.
14. **Offline `.drcov` Dynamic Coverage Importer:** Imports DynamoRIO/Frida Stalker execution traces to highlight executed blocks in `IDA VIEW-A`, `GRAPH`, and `MinimapBarView`.

### Tier 4 — Advanced Analysis & Neuro-Symbolic AI
15. **Bounded ARM64 Micro-Emulator + Neuro-Symbolic AI (`ReSym` / `SK²Decompile` / `XRefer`):**
    - Function-scoped micro-emulator with **fork-on-`CSEL`** for OLLVM Control-Flow Flattening recovery and static string/pointer decryption.
    - Optional downloadable on-device `llama.cpp` (`Q4_K_M` 1.5B + Q8_0 KV-cache + **strict GBNF JSON grammar** strictly for renaming & 1-line summaries) + optional LAN PC/GPU bridge running `LLM4Decompile-Ref` / `ReSym` / `XRefer` with deterministic AST/constraint verification.

---

## 5. Known Codebase Hotspots & Non-Negotiable Invariants

### Refactoring Hotspots
- **`WorkspaceActivity.kt` (`3,107` lines):** Split the 14 tabs (`IDA VIEW-A`, `PSEUDOCODE`, `GRAPH`, `HEX`, `FUNCTIONS`, `STRINGS`, `NAMES`, `IMPORTS`, `IL2CPP`, `XREFS`, `SEARCH`, `SEGMENTS`, `INFO`, `NOTES`) into dedicated `ui/tabs/*TabController.kt` classes before adding major new UI screens.
- **`ArmDisassembler.kt` (`1,742` lines) & `ExportManager.kt` (`1,581` lines):** Currently duplicate hot ARM64 opcode decoding so `.lst` streaming hits `163.6 MB/s` without object allocation. Once `exarmo-aarch64` lands in Rust, both should call the same native decoder!
- **Pre-existing `ScriptEngine.kt` (`1,384` lines):** Consider offering optional `rquickjs` (`QuickJS`) ES2020 + `BigInt` scripting alongside Python DSL for complex scripts over 64-bit addresses.

### Non-Negotiable Invariants (Verify Before Every Merge)
1. **Zero 32-bit scope creep:** DroidLens is strictly 64-bit ARM64 (`ELF64`, `EM_AARCH64`).
2. **Never break 100+ MB `libil2cpp.so` streaming:** Never call `file.readBytes()` on `.so` or `global-metadata.dat`; never cap disassembly at 1 MB; never block the UI thread during `.lst`/`.c`/`.so` export.
3. **Never regress the `MOV`/`STNP` bit-25 fix or multi-section `il2cpp` bounds:** Always keep `CoreEngineTest.kt` green (`14/14+` passing, `0` warnings).
4. **Always verify Android 15 16 KB alignment** on any native `.so` added to `jniLibs/arm64-v8a/` (`llvm-readelf -lW` must show `Align 0x4000` on all `PT_LOAD` segments).
5. **Update `/Brain.md`** and `/src/components/ApkReleaseCard.tsx` (version, exact byte size, SHA-256) whenever publishing a new APK to `/public/downloads/droidlens-debug.apk`.
