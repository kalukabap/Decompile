import { ApkReleaseCard, APK_METADATA } from './components/ApkReleaseCard';
import { FeatureExplorer } from './components/FeatureExplorer';
import { ElfQuickPeek } from './components/ElfQuickPeek';

export default function App() {
  return (
    <div className="min-h-screen bg-[#0F1318] text-slate-100 flex flex-col">
      <header className="border-b border-slate-800 bg-[#0F1318]/95 sticky top-0 z-20 backdrop-blur-sm">
        <div className="max-w-6xl mx-auto px-6 py-4 flex items-center justify-between gap-8">
          <a
            href="#download"
            className="text-lg font-bold tracking-tight text-slate-50 whitespace-nowrap shrink-0"
          >
            DroidLens
          </a>

          <nav
            aria-label="Primary"
            className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-300"
          >
            <a
              href="#download"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Download
            </a>
            <a
              href="#features"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Features
            </a>
            <a
              href="#quick-peek"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Quick Peek
            </a>
            <a
              href="#install"
              className="hover:text-white transition-colors whitespace-nowrap shrink-0"
            >
              Install Guide
            </a>
          </nav>

          <a
            href={APK_METADATA.downloadUrl}
            download={APK_METADATA.fileName}
            className="px-4 py-2 text-xs font-semibold text-slate-950 bg-[#2997FF] hover:bg-[#1e86eb] rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Download APK
          </a>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-10 space-y-12">
        <ApkReleaseCard />
        <FeatureExplorer />
        <ElfQuickPeek />

        <section
          id="install"
          className="border border-slate-800 bg-[#141920] rounded-xl p-6 space-y-3"
        >
          <h2 className="text-lg font-semibold text-slate-100">
            Installing on Your Android Phone
          </h2>
          <ol className="list-decimal list-inside space-y-1.5 text-sm text-slate-300">
            <li>
              Tap <span className="text-slate-100 font-medium">Download droidlens-debug.apk</span>{' '}
              above on your phone (or transfer the file from your computer via USB).
            </li>
            <li>
              Open the downloaded file and allow your browser or file manager to install apps from
              this source when Android prompts you.
            </li>
            <li>
              Launch <span className="text-slate-100 font-medium">DroidLens</span> and tap{' '}
              <span className="font-mono text-slate-200">Sample library (libmain.so)</span>,{' '}
              <span className="font-mono text-slate-200">Installed apps...</span>, or{' '}
              <span className="font-mono text-slate-200">File (.so / ELF / APK)...</span>.
            </li>
          </ol>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 py-6 text-center text-xs text-slate-500">
        DroidLens Android APK · Source located in <span className="font-mono">/android</span>
      </footer>
    </div>
  );
}
