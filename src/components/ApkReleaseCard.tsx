import { Download, CheckCircle2, Smartphone, ShieldCheck } from 'lucide-react';

export const APK_METADATA = {
  fileName: 'droidlens-debug.apk',
  downloadUrl: '/downloads/droidlens-debug.apk',
  packageId: 'com.droidlens.app',
  versionName: '1.4.2',
  minSdk: '26 (Android 8.0)',
  targetSdk: '34 (Android 14)',
  sizeBytes: 3771246,
  sizeLabel: '3.60 MiB',
  sha256: '8d9169a285d1770717a251457ecc17d1534f96432a06d18e0de19479c544b040',
};

export function ApkReleaseCard() {
  return (
    <section
      id="download"
      className="border border-slate-800 bg-[#141920] rounded-xl p-6 md:p-8"
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-8">
        <div className="space-y-4 max-w-2xl">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400 font-mono tabular-nums">
            <span>{APK_METADATA.packageId}</span>
            <span aria-hidden="true">·</span>
            <span>Version {APK_METADATA.versionName}</span>
            <span aria-hidden="true">·</span>
            <span>64-Bit ARM64 · Signed v2 APK</span>
          </div>

          <h1 className="text-3xl md:text-4xl font-semibold tracking-tight text-slate-50 text-balance">
            Native Android 64-Bit ARM64 Disassembler
          </h1>

          <p className="text-slate-300 text-base leading-relaxed">
            Built in pure Kotlin for instant zero-copy inspection of 100+ MB ELF64/AArch64 libraries,
            ultra-fast zero-alloc streaming .lst export with live percentage/MB/s progress bar,
            SQLite WAL project storage, Itanium C++ RTTI vtable recovery, and 12-byte PIE trampolines.
          </p>

          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 pt-1 text-sm text-slate-300">
            <span className="inline-flex items-center gap-2">
              <Smartphone className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>Android {APK_METADATA.minSdk} – {APK_METADATA.targetSdk}</span>
            </span>
            <span className="inline-flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              <span>Verified APK Signature v2</span>
            </span>
          </div>
        </div>

        <div className="flex flex-col items-stretch sm:items-start lg:items-end gap-3 shrink-0">
          <a
            href={APK_METADATA.downloadUrl}
            download={APK_METADATA.fileName}
            className="inline-flex items-center justify-center gap-2.5 px-6 py-3.5 rounded-lg bg-[#2997FF] hover:bg-[#1e86eb] text-slate-950 font-semibold text-sm transition-colors whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400"
          >
            <Download className="w-4 h-4" aria-hidden="true" />
            <span>Download {APK_METADATA.fileName}</span>
          </a>
          <div className="text-xs text-slate-400 font-mono tabular-nums">
            {APK_METADATA.sizeLabel} ({APK_METADATA.sizeBytes.toLocaleString()} bytes)
          </div>
        </div>
      </div>

      <div className="mt-6 pt-5 border-t border-slate-800/80 grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
        <div>
          <div className="text-slate-400 mb-1">Build Verification</div>
          <div className="text-slate-200 font-mono inline-flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
            <span>Gradle assembleDebug + v2 signature verified</span>
          </div>
        </div>
        <div className="md:col-span-2">
          <div className="text-slate-400 mb-1">SHA-256 Checksum</div>
          <div className="text-slate-200 font-mono break-all tabular-nums">
            {APK_METADATA.sha256}
          </div>
        </div>
      </div>
    </section>
  );
}
