import { useState, type ChangeEvent } from 'react';
import { FileCode2, Upload } from 'lucide-react';
import { buildDemoElfHeaderBytes, parseElfPeek, type ElfPeekSummary } from '../utils/elfPeek';

export function ElfQuickPeek() {
  const [summary, setSummary] = useState<ElfPeekSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleLoadSample = () => {
    try {
      setError(null);
      const demoBytes = buildDemoElfHeaderBytes();
      setSummary(parseElfPeek('libmain.so', demoBytes));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to parse sample ELF');
    }
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      setError(null);
      const buf = new Uint8Array(await file.arrayBuffer());
      setSummary(parseElfPeek(file.name, buf));
    } catch (err) {
      setSummary(null);
      setError(err instanceof Error ? err.message : 'Could not parse file as ELF');
    }
  };

  return (
    <section id="quick-peek" className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-100">
            Browser ELF Quick-Peek
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Inspect an ELF header, sections, and strings locally before transferring to your phone.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={handleLoadSample}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-200 bg-[#1B212B] hover:bg-[#232B38] border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <FileCode2 className="w-4 h-4 text-sky-400" aria-hidden="true" />
            <span>Load Sample ELF</span>
          </button>

          <label className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-950 bg-slate-100 hover:bg-white rounded-lg cursor-pointer transition-colors whitespace-nowrap shrink-0">
            <Upload className="w-4 h-4" aria-hidden="true" />
            <span>Inspect Local .so / ELF</span>
            <input
              type="file"
              accept=".so,.elf,.o,*"
              onChange={handleFileChange}
              className="sr-only"
            />
          </label>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="border border-red-800/70 bg-red-950/40 text-red-200 text-sm rounded-lg px-4 py-3"
        >
          {error}
        </div>
      )}

      {!summary ? (
        <div className="border border-slate-800 bg-[#141920] rounded-xl p-8 text-center text-sm text-slate-400">
          Select any <span className="font-mono text-slate-200">.so</span> or ELF binary from your
          computer, or click <span className="text-slate-200 font-medium">Load Sample ELF</span> to
          verify local header and section parsing.
        </div>
      ) : (
        <div className="border border-slate-800 bg-[#141920] rounded-xl p-6 space-y-6">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4 pb-5 border-b border-slate-800 text-xs">
            <div>
              <div className="text-slate-400">File</div>
              <div className="text-slate-100 font-mono mt-1 truncate">{summary.fileName}</div>
            </div>
            <div>
              <div className="text-slate-400">Architecture</div>
              <div className="text-slate-100 font-mono mt-1">{summary.machine}</div>
            </div>
            <div>
              <div className="text-slate-400">Class / Endian</div>
              <div className="text-slate-100 font-mono mt-1">
                {summary.is64Bit ? 'ELF64' : 'ELF32'} · {summary.littleEndian ? 'LE' : 'BE'}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Entry Point</div>
              <div className="text-amber-300 font-mono tabular-nums mt-1">
                {summary.entryPointHex}
              </div>
            </div>
            <div>
              <div className="text-slate-400">File Size</div>
              <div className="text-slate-100 font-mono tabular-nums mt-1">
                {summary.sizeBytes.toLocaleString()} B
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div>
              <h3 className="text-sm font-medium text-slate-200 mb-3">
                Sections ({summary.sections.length})
              </h3>
              <div className="border border-slate-800 rounded-lg overflow-hidden">
                <table className="w-full text-left text-xs font-mono tabular-nums">
                  <thead className="bg-[#0B0E12] text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 px-3">Name</th>
                      <th className="py-2 px-3">Addr</th>
                      <th className="py-2 px-3 text-right">Size</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {summary.sections.slice(0, 12).map((sec) => (
                      <tr key={`${sec.name}-${sec.offsetHex}`} className="hover:bg-slate-800/30">
                        <td className="py-2 px-3 text-sky-300">{sec.name}</td>
                        <td className="py-2 px-3 text-slate-300">{sec.addrHex}</td>
                        <td className="py-2 px-3 text-right text-slate-300">
                          {sec.sizeBytes.toLocaleString()} B
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div>
              <h3 className="text-sm font-medium text-slate-200 mb-3">
                Extracted Strings ({summary.strings.length})
              </h3>
              <div className="border border-slate-800 bg-[#0B0E12] rounded-lg p-3 max-h-64 overflow-y-auto font-mono text-xs space-y-1.5">
                {summary.strings.length === 0 ? (
                  <div className="text-slate-500">No printable ASCII strings found.</div>
                ) : (
                  summary.strings.map((s, idx) => (
                    <div key={`${idx}-${s}`} className="text-rose-300 break-all">
                      &quot;{s}&quot;
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
