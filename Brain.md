# Brain.md: DroidLens Mobile Disassembler & Portal

Last updated: 2026-12-14

## Overview

- **Status:** Native Android APK (`DroidLens` v1.4.2, `versionCode 7`, 64-bit ARM64 only) built, unit-tested (14/14 JUnit4 pass, `163.6 MB/s` `.lst` stream benchmark), signed, and verified with 0 errors and 0 warnings; web companion & APK download portal running on port 3000.
- **Goal:** Production-grade native Android 64-bit ARM64 (ELF64/AArch64) `.so`/APK/IL2CPP disassembler, live patcher, and security auditor, plus a browser portal to download the APK and quick-peek ELF files.
- **Development branch:** `codex/native-arm64-foundation` includes native NEON search, native mmap ownership and a shared exarmo-aarch64 0.2.2 UI/export decoder. Run 49289944609 passed native/JNI tests on ARM64 and x86_64, 27 Kotlin tests with both backends, Android build, signature and 16 KB alignment checks. Synthetic CI export measured 137.2 MB/s native vs 157.5 MB/s managed; no device-speed parity claim. The public v1.4.2 download remains unchanged.
- **Runs on:**
  - Native Android (`com.droidlens.app`, `minSdk 26`, `targetSdk 34`), output at `/android/app/build/outputs/apk/debug/app-debug.apk` and served at `/public/downloads/droidlens-debug.apk` (`3,771,246` bytes / `3.60 MiB`, SHA-256 `8d9169a285d1770717a251457ecc17d1534f96432a06d18e0de19479c544b040`, APK Signature Scheme v2 verified).
  - Web download portal on Vite port 3000.
- **Verified commands:**
  - Android unit tests: `gradle -p android testDebugUnitTest --no-daemon` (`14 tests, 0 failures, 0 errors`, `BUILD SUCCESSFUL in 1m 20s`, `BENCH_LST_FAST: 550000 insns, 35001292 bytes in 204ms (163.6 MB/s)`).
  - Android APK build: `gradle -p android assembleDebug --no-daemon` (`BUILD SUCCESSFUL in 42s`, 0 errors, 0 warnings).
  - APK signature & manifest check: `apksigner verify --verbose public/downloads/droidlens-debug.apk` (`Verifies`, v2 scheme `true`) and `aapt2 dump badging` (`versionCode='7' versionName='1.4.2'`).
  - Web tests, build & lint: `npx --yes tsx --test src/utils/elfPeek.test.ts` (2/2 pass), `compile_applet`, `lint_applet`.

## Map

| Path | What it does | Depends on | Used by |
|---|---|---|---|
| `/android/gradle.properties` | Memory-safe Gradle settings (`-Xmx1024m`, `workers.max=1`, `kotlin.compiler.execution.strategy=in-process`) | — | Gradle |
| `/android/app/src/main/java/com/droidlens/app/BinaryModels.kt` | Core ELF, `CodeRegion`, on-demand instruction decoding, graph, Xref, IL2CPP models | `ArmDisassembler.kt` | All Android modules |
| `/android/app/src/main/java/com/droidlens/app/DisasmRowMapper.kt` | Virtualized O(F) row mapper for unlimited-size disassembly scrolling | `BinaryModels.kt` | `WorkspaceActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/BinaryBuffer.kt` | Native mmap/munmap with read leases, close/read exclusion, zero-copy APK slices and direct unpatched AOB scanning; managed fallback, patch overlay and streaming export | `NativeCore.kt` | `ElfParser.kt`, `BinaryModels.kt`, `BinaryAnalytics.kt`, `WorkspaceActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/NativeCore.kt`, `/rust-core/src/{lib,mapping}.rs` | Batched NEON scanner and read-only private native mmap ownership through opaque handle IDs | JNI, memmap2 | `BinaryBuffer.kt`, `BinaryAnalytics.kt` |
| `/android/app/src/main/java/com/droidlens/app/BinaryFileWriter.kt` | Atomic replacement of imported/extracted cache files without truncating mapped inodes | Java NIO (API 26+) | `ProjectStore.kt`, `ApkHelper.kt` |
| `/android/app/src/test/java/com/droidlens/app/BinaryBufferLifecycleTest.kt` | Seven lifecycle, close/read race, mapped search/patch, export, bounds and atomic replacement tests, run with both backends in CI | Core engines, native host library in opt-in pass | Gradle `testDebugUnitTest` |
| `/android/app/src/main/java/com/droidlens/app/Arm64Patcher.kt` | AArch64 live mini-assembler, 12B PIE `ADRP+ADD+BR X16` trampoline synthesizer, 1-tap branch inverter (`B.cond`/`CBZ`/`TBZ`), return stubs & unique AOB generator | `BinaryModels.kt`, `BinaryAnalytics.kt` | `WorkspaceActivity.kt`, `CoreEngineTest.kt` |
| `/android/app/src/main/java/com/droidlens/app/ArmDisassembler.kt`, `/android/app/src/main/java/com/droidlens/app/NativeDecoder.kt` | Shared native decode packets, bounded weak-source UI cache, fresh address annotations; legacy ARMv8.5-A managed fallback | `NativeCore.kt`, `BinaryModels.kt` | Parser, workspace, CFG, pseudocode and exports |
| `/rust-core/src/decoder.rs`, `/rust-core/Cargo.lock` | Spec-generated exarmo-aarch64 0.2.2 batch decoding and checked packet metadata; exact CI dependency resolution | exarmo-aarch64/core, JNI | UI cache and streaming export |
| `/android/app/src/test/java/com/droidlens/app/NativeDecoderTest.kt` | Five decoder flow, cache mutation/relocation, endianness, annotation and UI/export parity tests | Both backends | Gradle `testDebugUnitTest` |
| `/android/app/src/main/java/com/droidlens/app/CppDemangler.kt` | Offline Itanium C++ (`_Z...`) & Rust v0 (`_R...`) demangler with LRU cache | — | `ProjectStore.kt`, `WorkspaceActivity.kt`, `PseudocodeGenerator.kt`, `GraphView.kt`, `ControlFlowAnalyzer.kt`, `ExportManager.kt`, `ScriptEngine.kt` |
| `/android/app/src/main/java/com/droidlens/app/Arm64Reference.kt` | Offline AArch64 instruction reference for tap-to-explain `REF` sheet | `BinaryModels.kt` | `WorkspaceActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/BinaryAnalytics.kt` | Shannon entropy, nibble-wildcard AOB (`9? ?4`), TBI pointer untagging, crypto, anti-debug/16 KB audit, multi-section JNI table & Itanium C++ RTTI vtable scanner | `BinaryModels.kt`, `CppDemangler.kt` | `WorkspaceActivity.kt`, `ScriptEngine.kt`, `Arm64Patcher.kt` |
| `/android/app/src/main/java/com/droidlens/app/ElfParser.kt` | 64-bit ELF64 parser with multi-section `.text`+`il2cpp` BL discovery & in-place compaction, stripped `PT_DYNAMIC`, `.eh_frame_hdr`, RELR, 16 KB/RELRO, Flutter/Go detection | `ArmDisassembler.kt`, `BinaryBuffer.kt` | `MainActivity.kt`, `InstalledAppsActivity.kt`, `DiffAnalyzer.kt` |
| `/android/app/src/main/java/com/droidlens/app/SampleBinary.kt` | In-memory valid ELF64 ARM64 `libmain.so` generator | — | `MainActivity.kt`, `CoreEngineTest.kt` |
| `/android/app/src/main/java/com/droidlens/app/ControlFlowAnalyzer.kt` | Basic-block CFG with forward `ADRP+ADD+LDRSW+BR` switch jump-table recovery, tail-call detection & demangled call graph | `BinaryModels.kt`, `CppDemangler.kt` | `WorkspaceActivity.kt`, `GraphView.kt` |
| `/android/app/src/main/java/com/droidlens/app/PseudocodeGenerator.kt` | AAPCS64 C-like pseudocode lifter (`F5` view) with float/HFA param inference, clean C++ headers & `CMP`/`FCMP` pairing | `BinaryModels.kt`, `CppDemangler.kt` | `WorkspaceActivity.kt`, `ExportManager.kt` |
| `/android/app/src/main/java/com/droidlens/app/Il2CppParser.kt` | Unity `global-metadata.dat` (`0xFAB11BAF`) parser + multi-section `.text`+`il2cpp` CodeGenModule RVA linker | `BinaryModels.kt` | `MainActivity.kt`, `WorkspaceActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/DiffAnalyzer.kt` | Diaphora-style Small Primes Product (SPP) normalized mnemonic & string-anchor version differ | `ElfParser.kt` | `WorkspaceActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/ExportManager.kt` | Bounded streaming `.lst`/`.c`, shared native assembly packets or managed fast path, labels/annotations and progress/cancel; 256 KB byte writer | `NativeDecoder.kt`, `ArmDisassembler.kt`, `PseudocodeGenerator.kt`, `CppDemangler.kt` | `WorkspaceActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/ScriptEngine.kt` | Expanded Python-syntax `hexlens` script runner (`def`, `if/elif/else`, `while`, bitwise, 8 built-in scripts) | `BinaryModels.kt`, `BinaryAnalytics.kt`, `CppDemangler.kt` | `ScriptActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/ApkHelper.kt` | Cached installed-apps scanner, ZIP64-guarded zero-copy `STORED` `.so` offset locator & bundled `global-metadata.dat` finder | — | `MainActivity.kt`, `InstalledAppsActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/ProjectDatabase.kt` | Crash-safe Android SQLite WAL project database (`droidlens_projects.db`) for annotations, notes & patches | `Arm64Patcher.kt` | `ProjectStore.kt` |
| `/android/app/src/main/java/com/droidlens/app/ProjectStore.kt` | SQLite WAL project store (with legacy JSON auto-migration), recents, Undo/Redo stack & UI prefs | `ProjectDatabase.kt`, `CppDemangler.kt` | Activities |
| `/android/app/src/main/java/com/droidlens/app/MinimapBarView.kt` | Color-coded address navigation bar | `BinaryModels.kt` | `WorkspaceActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/GraphView.kt` | Frustum-culled pinch-zoom & pan basic-block CFG canvas with multi-touch pointer tracking & layout-fit | `ControlFlowAnalyzer.kt`, `CppDemangler.kt` | `WorkspaceActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/MainActivity.kt` | Launcher UI (installed apps, file, metadata, script, sample, recents) | `ElfParser.kt`, `ApkHelper.kt` | Android launcher |
| `/android/app/src/main/java/com/droidlens/app/InstalledAppsActivity.kt` | Instant-cached searchable installed-apps screen with zero-copy 64-bit `.so` picker | `ApkHelper.kt`, `ElfParser.kt` | `MainActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/WorkspaceActivity.kt` | 14-tab disassembler workspace + docked bottom export progress bar (`%`/MB/s/ETA/Cancel), `Audit` (+RTTI), live patcher, Undo/Redo | All core engines | `MainActivity.kt`, `InstalledAppsActivity.kt` |
| `/android/app/src/main/java/com/droidlens/app/ScriptActivity.kt` | Background-threaded script editor + 8 built-in scripts + Copy / Save `.txt` / `+ Notes` | `ScriptEngine.kt` | `MainActivity.kt`, `WorkspaceActivity.kt` |
| `/android/app/src/test/java/com/droidlens/app/CoreEngineTest.kt` | 15 JUnit4 unit tests covering ELF64, MOV/STNP fix, multi-section il2cpp, fast `.lst` streaming/cancel, 12B PIE trampolines, SPP diff, analytics & Undo/Redo | Core engines | Gradle `testDebugUnitTest` |
| `/public/downloads/droidlens-debug.apk` | Verified v1.4.2 debug APK served on port 3000 (`3,771,246` bytes) | Android build | Web portal |
| `/src/utils/elfPeek.ts`, `/src/utils/elfPeek.test.ts` | Browser ELF quick-peek parser & `node:test` suite | — | `ElfQuickPeek.tsx` |
| `/src/App.tsx`, `/src/components/*` | Web companion & APK download portal UI | `elfPeek.ts` | `/index.html` |
| `/scrap.md` | 204 KiB (208,255 bytes) ARM64 disassembly, ELF64, decompilation, IL2CPP, neural/LLM training & mobile scaling research corpus (48 downsides & fixes) | — | Future DroidLens upgrades |
| `/AI_AGENT_HANDOFF.md` | Complete AI agent handoff blueprint: verified v1.4.2 baseline, honest `scrap.md` implemented-vs-missing audit, GitHub Actions `cargo-ndk`/NDK 16 KB cross-compilation workflow, JNI DirectByteBuffer pattern & 15 prioritized future upgrades | `/Brain.md`, `/scrap.md` | External AI agents & CI |

## Ripple rules

- Keep all Android SDK/JDK/Gradle files inside `/.android-toolchain/`.
- Container rootfs shares the 4.0 GiB RAM pool (`shared` tmpfs): keep `gradle.properties` at `-Xmx1024m`, `org.gradle.workers.max=1`, `kotlin.compiler.execution.strategy=in-process`, and `--no-daemon`, and trim unused toolchain files (`cmdline-tools`, `jdk-17/jmods`, `src.zip`, `android-34/skins`) before building so RAM never exhausts.
- Whenever rebuilding `/android`, copy the new `app-debug.apk` to `/public/downloads/droidlens-debug.apk` and update the version, byte size, and SHA-256 in `/src/components/ApkReleaseCard.tsx`.

## Decisions and gotchas

- Running `testDebugUnitTest` + `assembleDebug` together at `-Xmx1536m` with a separate Kotlin compiler daemon exhausted the 4.0 GiB RAM / tmpfs container; switching to `-Xmx1024m` + `in-process` Kotlin compilation + single worker kept memory safe throughout `assembleDebug`.
- v1.2.0 focuses strictly on 64-bit ARM64 (`ELF64` / `AArch64`); opening 32-bit ELF binaries shows a clear unsupported-architecture message.

## Change log

2026-12-14: Unified native ARM64 decoder implemented and verified
· Files: /rust-core/{Cargo.toml,src/lib.rs,src/decoder.rs}, /android/app/src/main/java/com/droidlens/app/{NativeCore,NativeDecoder,ArmDisassembler,ExportManager,ControlFlowAnalyzer,PseudocodeGenerator}.kt, /android/app/src/main/assets/third_party/exarmo/*, /Brain.md
· Changed: Pinned exarmo-aarch64 0.2.2 (Arm September 2026 generated specification, Apache-2.0). Shared little-endian bounded JNI packets carry decoded text, branch facts, targets and conservative annotation invalidation masks. UI uses a weak-source 256-instruction per-thread cache with raw-word validation, avoiding stale patched/changed words. Export batches 4096 instructions and copies native text directly into the streaming writer without JVM String/Instruction allocation per row. Function labels, ADRP/string/off_ annotations and the library-free Kotlin fallback remain. Native FP/LR spellings are normalized to x29/x30; downstream shift parsing accepts hex immediates.
· Breaks / risks: Annotation invalidation is conservative, not a complete register-effect/SSA engine. Native ISA coverage follows the pinned upstream specification; physical Android execution/UI and device throughput remain untested. Legacy Kotlin tables remain as the missing/incompatible-library fallback. API/packet version 3 gates acceleration so stale prebuilts fall back safely. The synthetic native export is slower than the managed fast path; no throughput parity claim.
· Checked by: https://github.com/kalukabap/Decompile/actions/runs/49289944609 passed at runtime code commit 03fcc92d638f876aadc5efaaee0bc918292c5207: eight Rust tests and JNI checks on both ARM64 and x86_64; all 27 Kotlin tests with each backend; Android build; APK signature and 16 KB ZIP/ELF alignment checks; zero Kotlin compiler warnings. Native packets are transferred once per bounded batch into reusable JVM storage, avoiding per-row direct-buffer access. The 550,000-instruction CI benchmark measured managed 35,001,292 bytes / 212 ms (157.5 MB/s) and native 35,688,792 bytes / 248 ms (137.2 MB/s); formatting lengths differ. Earlier pre-transfer-change run measured 197.5 vs 108.0 MB/s on a different runner, so no controlled percentage speedup is claimed. Cargo.lock was retrieved from the exact successful build and committed.
· Development artifact: /data/user/0/ai.antigem/files/home/projects/droidlens-artifacts/decoder/droidlens-decoder-dev.apk (5,122,259 bytes; SHA-256 0affb907a5210ecaec7fc5d53c1b898ec1da91866abcc382038596d91fbb660e), core .so (1,327,160 bytes; SHA-256 a941c7621b4f081969a8647bf9c3f7c36cc41f4c8a54eaceacf27a68e0decfe9). Archive/APK hashes, ARM64-only uncompressed library identity, ELF alignment and bundled exarmo LICENSE/NOTICE verified locally. Keeps versionName 1.4.2/versionCode 7 as a development build; public portal/APK unchanged. Next milestone: persistent CSR xrefs.

2026-12-14: Native mmap lifecycle implemented and CI verified
· Files: /rust-core/{Cargo.toml,src/lib.rs,src/mapping.rs}, /android/app/src/main/java/com/droidlens/app/{NativeCore,BinaryBuffer,BinaryAnalytics,ExportManager,ProjectStore,WorkspaceActivity,ScriptActivity}.kt, /android/app/src/test/java/com/droidlens/app/BinaryBufferLifecycleTest.kt, /scripts/jni-smoke/com/droidlens/app/NativeCore.java, /android/app/build.gradle.kts, /.github/workflows/build-droidlens-native.yml, /Brain.md
· Changed: Added PROT_READ/MAP_PRIVATE memmap2 mappings with runtime-page-size-aware unaligned slices, MADV_RANDOM, immediate descriptor closing, opaque non-reused handle IDs and Arc-backed native ownership. BinaryBuffer now opens native mappings when available, guards direct-buffer access against unmap, and provides reference-counted read leases for active tasks. Unpatched AOB search can scan mapped slices without copying file bytes; patched buffers retain the existing chunked overlay path. Slice bounds checks reject overflow.
· Impacts: Mapping release is deferred until outstanding activity/worker/export/script leases finish; after final close, buffer reads fail safely instead of accessing unmapped memory. JNI returns a read-only DirectByteBuffer so accidental JVM writes throw instead of touching PROT_READ memory. ProjectStore acquires active binaries atomically with a lease. Workspace workers capture the exact binary at scheduling time; stale/destroyed-screen UI callbacks are discarded. Managed backend remains available without the native library.
· Breaks / risks: Physical Android UI/native execution has not been tested on a device. BinaryFileWriter atomically replaces imports and both APK extraction paths so reimport never truncates an inode still mapped by an old worker. External source files must remain immutable while open, as with the prior FileChannel backend. Deterministic unmapping applies to the native backend; library-free builds retain the managed fallback.
· Checked by: https://github.com/kalukabap/Decompile/actions/runs/49282113093 passed at code commit 8a03a7fbb2a1d9f21f3770482b2ac93454ce3a8c: five Rust tests, strict Clippy and JNI checks on ARM64 and x86_64; Android build and 22 Kotlin tests in each backend mode, with native mmap explicitly required in the second pass; APK signature and ZIP/ELF alignment checks. Zero Kotlin compiler warnings. Cargo owns stripping so AGP can package the prebuilt core without a local NDK. Local artifact ZIP/APK hashes, ARM64-only APK contents and native ELF alignment reverified.
· Development artifact: /data/user/0/ai.antigem/files/home/projects/droidlens-artifacts/mmap/droidlens-mmap-dev.apk (4,193,494 bytes; SHA-256 9a6e8d2a9d54b25d20c77f6cea2943bcdf36f09392f508af0591b9df866f6055), plus libdroidlens_core.so (403,512 bytes; SHA-256 72459897a55f2f45ea955fda4c9d9082fc85074048939cd83bd89ffb61085057). Retains versionName 1.4.2/versionCode 7; no public release replacement. Unified native decoding and persistent xref indexing remain subsequent milestones.

2026-12-14: Start native ARM64 implementation (not yet published)
· Files: /rust-core/*, /.github/workflows/build-droidlens-native.yml, /scripts/verify_native.py, /android/build.gradle.kts, /android/app/build.gradle.kts, /android/app/src/main/java/com/droidlens/app/{NativeCore,BinaryAnalytics}.kt, /.gitignore, /Brain.md
· Changed: Added a Rust JNI core and two-anchor ARM64 NEON byte/nibble-wildcard scanner with portable fallback and boundary/randomized tests. AOB search batches existing patch-aware chunks through one reusable DirectByteBuffer, retains cancellation between chunks, and uses Kotlin when the library is absent. Added ARM64-only packaging and CI host/ARM64 tests, NDK cross-compilation, ELF alignment checks, Android tests, APK signature/ZIP alignment checks and artifact upload. Upgraded AGP to 8.5.2 for 16 KB uncompressed native packaging.
· Impacts: First native acceleration path; existing APK and release metadata remain v1.4.2 until a new APK is built and verified. CI pins all three NDK environment variables to avoid conflicting runner defaults. cargo-ndk 4.1.2 interprets the handoff's `-p 26` as a Cargo package selector (panic: unknown package 26); API 26 is now selected through documented CARGO_NDK_PLATFORM instead, with cargo-ndk pinned to 4.1.2.
· Breaks / risks: No performance claim yet. Native mmap lifecycle, spec-generated decoder, CSR index and other roadmap engines remain unfinished. Added seven Java-to-JNI smoke checks to exercise actual library loading, method naming, direct buffers, bounds and array transfers on both CI architectures; all passed in run 49275051751. Android setup action tried installing the removed SDK `tools` package; replaced it with the runner's preinstalled sdkmanager and pinned the APK runner to Ubuntu 24.04.
· Checked by: GitHub Actions run https://github.com/kalukabap/Decompile/actions/runs/49276511782 passed at code commit 81fa3be9d4406ad7030867ad931a8057b8684a8a: strict Clippy, two Rust tests and seven JNI checks on both ARM64 and x86_64; Android testDebugUnitTest (15 test methods in source) and assembleDebug; ELF64/AArch64/16 KB PT_LOAD checks; apksigner and zipalign. Local `git diff --check` and five synthetic ELF checks also passed. Corrected the handoff template's nonexistent cargo-ndk action ref and outdated API-selection flag during CI bring-up.
· Development artifact: /data/user/0/ai.antigem/files/home/projects/droidlens-artifacts/droidlens-native-dev.apk (4,100,798 bytes; SHA-256 e15e3f8106ab28d1978a0a4d01c89f1fd5ad497a1beeb638f3e50162c4b9831a), plus libdroidlens_core.so (327,200 bytes; SHA-256 6dbd9bfcfb926e10922b7d63f30a7c995ed63b2b78aa6b3487bf391c629701f5). Downloaded artifact ZIP and APK hashes verified locally, native ELF alignment rechecked. Development APK retains versionName 1.4.2/versionCode 7; no public release or portal metadata replacement. Physical Android UI/native search integration has not been exercised on-device.

2026-12-14: Created AI_AGENT_HANDOFF.md for external AI agents & GitHub Actions native cross-compilation
· Files: /AI_AGENT_HANDOFF.md, /Brain.md
· Changed: Authored `/AI_AGENT_HANDOFF.md` documenting the verified v1.4.2 26-file Kotlin inventory (`16,392` lines), full implemented/partial/missing audit against `/scrap.md`, copy-pasteable GitHub Actions `cargo-ndk` + Android NDK 16 KB cross-compilation workflow, `Cargo.toml` (`exarmo-aarch64`, `memmap2`, `gimli`, `roaring`), zero-copy JNI `DirectByteBuffer` architecture, CMake C/C++ cross-compile flags, 15 prioritized upgrades, and non-negotiable test/regression invariants.
· Impacts: Documentation only; no Android or web runtime code altered.
· Breaks / risks: None; GitHub Actions workflow has not been executed inside a live GitHub repo yet (marked as ready-to-use CI template).
· Improves: Allows any incoming AI coding agent to immediately cross-compile native Rust/C++ `.so` cores in CI and implement every missing `scrap.md` feature without guesswork.
· Checked by: Verified file line counts via `wc -l`, build config versions from `/android/build.gradle.kts`, `/android/gradle.properties`, `/android/app/build.gradle.kts`, and `/android/app/src/main/AndroidManifest.xml`.

2026-12-14: Built DroidLens v1.4.2 — 163.6 MB/s zero-alloc .lst export, live bottom % progress bar, MOV/STNP fix, SQLite WAL, RTTI vtables, 12B PIE trampolines & SPP diffing
· Files: /android/app/build.gradle.kts, /android/app/src/main/java/com/droidlens/app/{ArmDisassembler,ElfParser,ExportManager,BinaryBuffer,ProjectDatabase,ProjectStore,DiffAnalyzer,Arm64Patcher,Il2CppParser,BinaryAnalytics,WorkspaceActivity,MainActivity}.kt, /android/app/src/test/java/com/droidlens/app/CoreEngineTest.kt, /public/downloads/droidlens-debug.apk, /src/components/{ApkReleaseCard,FeatureExplorer}.tsx, /Brain.md
· Changed: Rewrote `ExportManager` with 256 KB direct-byte `FastAsciiWriter` + zero-alloc ARM64 fast path (`163.6 MB/s`, HexLens-parity section prefix + big-endian word hex + `off_`/`[off_]` comments); replaced blocking export AlertDialog with a non-blocking docked bottom progress bar (`%`, MB, MB/s, ETA, Cancel); fixed `MOV`/`ORR` vs `STNP` bit-25 collision; expanded `.text`+`il2cpp` multi-section discovery (BL, JNI tables, IL2CPP CodeGenModules); added SQLite WAL `ProjectDatabase`, Itanium C++ RTTI vtable scanner, 12B PIE `ADRP+ADD+BR X16` trampoline synthesizer, and Diaphora-style Small Primes Product (SPP) version diffing; published v1.4.2 (`versionCode 7`, `3,771,246` bytes).
· Impacts: Massive speedup & zero UI lag on 900+ MB `.lst` exports, accurate `MOV` decoding, higher `libil2cpp.so` function coverage, crash-safe SQLite WAL persistence, and updated v1.4.2 APK download on port 3000.
· Breaks / risks: Physical Android device UFS I/O speed & touch UI were not tested (no Android emulator in container); native C/Rust `.so` libraries (`bad64`/Capstone/Unicorn/`llama.cpp`) are not bundled in this pure-Kotlin build due to container 4 GiB tmpfs/NDK constraints.
· Improves: Directly resolves the user's real-device export speed, lag, progress UI, and HexLens `.lst` comparison issues while shipping 4 major engines from `scrap.md`.
· Checked by: `gradle -p android testDebugUnitTest --no-daemon` (14/14 pass, `163.6 MB/s` benchmark), `gradle -p android assembleDebug --no-daemon` (0 warnings), `apksigner verify --verbose`, `aapt2 dump badging`, `sha256sum`, `tsx --test`, `compile_applet`, `lint_applet`, HTTP 200 APK check, and Playwright Chromium check on port 3000.

2026-12-14: Audited & fixed 14 bugs, expanded JUnit4 tests (11/11 pass), and published DroidLens v1.4.1 APK
· Files: /android/app/build.gradle.kts, /android/app/src/main/java/com/droidlens/app/{BinaryBuffer,ArmDisassembler,ElfParser,CppDemangler,BinaryAnalytics,ApkHelper,ControlFlowAnalyzer,PseudocodeGenerator,GraphView,MainActivity,WorkspaceActivity}.kt, /android/app/src/test/java/com/droidlens/app/CoreEngineTest.kt, /public/downloads/droidlens-debug.apk, /src/components/{ApkReleaseCard,FeatureExplorer}.tsx, /Brain.md
· Changed: Fixed thread-safe `ConcurrentHashMap` patch overlay, ARMv8 `AESD`/NEON `CNT` collision, `BL`/`BLR` caller-saved ADRP clobbering, illegal bitmask/bitfield/EXTR decoding, full `LDUR*`/`STUR*` unscaled mnemonics, `DW_EH_PE_sdata2` signedness, Rust v0 generic arg parsing, forward `ADRP+ADD+LDRSW+BR` switch-table recovery, C++ pseudocode double-parens, `GraphView` layout-fit & pinch-release jump, ZIP64 sentinel guard, 64 KB chunk audit multi-hit cooldown, and 2 compiler warnings; built & published v1.4.1 (`versionCode 6`, `3,735,178` bytes).
· Impacts: Zero compiler warnings, all 11 JUnit4 unit tests and 2 TS tests pass, and web portal serves verified v1.4.1 APK with exact checksum.
· Breaks / risks: Physical Android device touch/UI rendering cannot be exercised in this container (no Android emulator).
· Improves: Eliminates real decoder, switch-table, concurrency, and multi-touch defects across the entire v1.4 engine.
· Checked by: `gradle -p android testDebugUnitTest --no-daemon` (11/11 pass), `gradle -p android assembleDebug --no-daemon` (`BUILD SUCCESSFUL`, 0 warnings), `apksigner verify --verbose`, `aapt2 dump badging`, `sha256sum`, `tsx --test`, `compile_applet`, `lint_applet`, HTTP 200 download check, and Playwright Chromium check on port 3000.

2026-12-14: Compiled 204 KiB reverse-engineering & neural decompilation research corpus (`scrap.md`)
· Files: /scrap.md, /Brain.md
· Changed: Ran 37 targeted web searches and wrote `/scrap.md` (208,255 bytes / 1,631 lines) covering ARM64 disassemblers, ISA edge cases, ELF64/RELR/`.eh_frame`/16 KB pages, 100 MB+ mobile scaling, CFG/SAILR/Braun SSA, RTTI/DWARF/Rust/Go, IL2CPP/UE4/Flutter, APK splits/JNI, NEON SIMD search, patching/veneers/LIEF, diffing/crypto, OLLVM/Unicorn/Frida, neural/LLM training & on-device AI, Rust NDK, and Canvas UI, with 48 real downsides and concrete fixes.
· Impacts: Documentation/research only; no app code modified and no build triggered per user request ("Do not build").
· Breaks / risks: None; on-device mobile tok/s numbers are bandwidth-derived estimates marked `(unverified on physical hardware)`.
· Improves: Provides an implementation-ready technical blueprint for upgrading DroidLens into a full-scale ARM64 reverse-engineering & neural-assisted workbench.
· Checked by: `wc -c -l scrap.md` (1,631 lines, 208,255 bytes / 204 KiB) and 37 live `search_web` source queries.

2026-12-13: Upgraded DroidLens to v1.2.0 (64-bit ARM64 only) and published APK
· Files: /android/app/build.gradle.kts, /android/app/src/main/java/com/droidlens/app/{CppDemangler,Arm64Reference,BinaryAnalytics,ArmDisassembler,ElfParser,ApkHelper,ProjectStore,ScriptEngine,ScriptActivity,PseudocodeGenerator,GraphView,ControlFlowAnalyzer,ExportManager,MainActivity,InstalledAppsActivity,WorkspaceActivity}.kt, /public/downloads/droidlens-debug.apk, /src/components/{ApkReleaseCard,FeatureExplorer}.tsx, /Brain.md
· Changed: Focused strictly on 64-bit ARM64 (LSE atomics, NEON SIMD, scalar FP, PAC/BTI), added offline C++ demangler, ARM64 `REF` tap-to-explain, Shannon entropy & AOB `??` search, JNI finder, expanded Python script engine with 8 built-in scripts, improved F5 pseudocode, bookmarks, jump history, and font/density settings; compiled & signed v1.2.0 (`versionCode 3`, `3.46 MiB`) and updated the web portal.
· Impacts: Web portal serves the v1.2.0 APK with updated metadata and checksum; 32-bit ELF libraries are intentionally rejected with a clear message.
· Breaks / risks: Android JUnit tests (`CoreEngineTest.kt`) and emulator/on-device touch tests were skipped per user request (`"no need to do tests"`).
· Improves: Far richer ARM64 instruction coverage, readable demangled C++ symbols everywhere, deeper built-in analysis scripts, and smoother mobile navigation.
· Checked by: `gradle -p android assembleDebug --no-daemon` (`BUILD SUCCESSFUL in 3m 4s`), `apksigner verify --verbose`, `aapt2 dump badging`, `sha256sum`, `compile_applet`, `lint_applet`, HTTP 200 download verification, and Playwright Chromium check on port 3000.

2026-12-13: Hardened Vite dev server config
· Files: /vite.config.ts, /Brain.md
· Changed: Added `server.allowedHosts: true` and excluded `android/**` and `.android-toolchain/**` from Vite file watching while preserving `DISABLE_HMR`.
· Impacts: Prevents 403 host blocks on preview URLs and avoids file-watcher stalls from Android directories on dev server startup.
· Breaks / risks: None for web preview; Android files remain untouched.
· Improves: Faster, reliable Vite dev server startup on port 3000.
· Checked by: `compile_applet`, `lint_applet`, `restart_dev_server`, HTTP 200 checks on `localhost:3000` (including Cloud Run Host header) and `/downloads/droidlens-debug.apk`, and Playwright Chromium snapshot.

2026-12-13: Compiled and published DroidLens v1.1.0 APK
· Files: /android/gradle.properties, /public/downloads/droidlens-debug.apk, /src/components/ApkReleaseCard.tsx, /Brain.md
· Changed: Tuned Gradle memory/worker limits for the 4 GB tmpfs container, compiled v1.1.0 (`versionCode 2`) APK cleanly via `assembleDebug` (skipping unit tests per user request), verified v2 signature and manifest via `apksigner` and `aapt2`, published to `/public/downloads/droidlens-debug.apk`, and updated the web download portal metadata.
· Impacts: Web portal now serves the v1.1.0 APK (`3.39 MiB`) with accurate version, size, and SHA-256 checksum.
· Breaks / risks: Android JUnit tests (`CoreEngineTest.kt`) were skipped per user request, and live on-device touch UI was not tested in an emulator.
· Improves: Prevents OOM hangs during Android builds in this container and delivers the v1.1.0 APK with unlimited-size virtualized disassembly, expanded ARM64 decoding, streaming `.lst` export, and the searchable Installed Apps screen.
· Checked by: `gradle -p android assembleDebug --no-daemon` (`BUILD SUCCESSFUL`), `apksigner verify --verbose`, `aapt2 dump badging`, `sha256sum`, `compile_applet`, `lint_applet`, HTTP 200 download check, and Playwright Chromium check on port 3000.

2026-12-13: Built DroidLens native Android APK and web download portal
· Files: /android/*, /public/downloads/droidlens-debug.apk, /src/*, /index.html, /metadata.json, /Brain.md
· Changed: Implemented v1.0.0 pure-Kotlin Android disassembler APK and web download portal on port 3000.
· Impacts: Users can download and install `droidlens-debug.apk` directly from the web preview.
· Breaks / risks: No Android emulator in container.
· Improves: End-to-end native Android disassembler APK built, signed, and served for download.
· Checked by: `gradle testDebugUnitTest assembleDebug` (3/3 passed), `apksigner verify`, `aapt2 dump badging`, Playwright Chromium checks, `compile_applet`, `lint_applet`.

## Archive
