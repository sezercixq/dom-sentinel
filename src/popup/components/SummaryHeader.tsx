import React from 'react';
import { Download, Globe, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { Severity } from '../../types/findings';

interface SummaryHeaderProps {
  domain: string;
  totalCount: number;
  severityCounts: Record<Severity, number>;
  isScanning: boolean;
  onRescan: () => void;
  onOpenExport: () => void;
}

const SEVERITY_PILL_STYLES: Record<Severity, string> = {
  CRITICAL: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  HIGH: 'bg-red-500/15 text-red-300 border-red-500/40',
  MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  LOW: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  INFO: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
};

const SEVERITY_LIST: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export const SummaryHeader: React.FC<SummaryHeaderProps> = ({
  domain,
  totalCount,
  severityCounts,
  isScanning,
  onRescan,
  onOpenExport,
}) => {
  const hasHighRisk = severityCounts.CRITICAL > 0 || severityCounts.HIGH > 0;

  return (
    <header className="border-b border-cyber-border bg-cyber-surface px-4 py-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${
              hasHighRisk
                ? 'border-red-500/40 bg-red-500/10 text-red-400'
                : 'border-sky-500/40 bg-sky-500/10 text-sky-400'
            }`}
          >
            {hasHighRisk ? (
              <ShieldAlert className="h-5 w-5" />
            ) : (
              <ShieldCheck className="h-5 w-5" />
            )}
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold tracking-wide text-slate-100">
                DOMSentinel
              </h1>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-sky-400">
                Passive
              </span>
            </div>
            <div className="mt-0.5 flex items-center gap-1.5 text-xs text-slate-400">
              <Globe className="h-3.5 w-3.5 shrink-0 text-slate-500" />
              <span className="truncate font-mono" title={domain}>
                {domain || 'No active page'}
              </span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={onRescan}
            disabled={isScanning}
            title="Re-scan active tab"
            className="inline-flex items-center gap-1.5 rounded-md border border-cyber-border bg-cyber-panel px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-sky-500/50 hover:text-sky-300 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isScanning ? 'animate-spin text-sky-400' : ''}`}
            />
            <span>Re-scan</span>
          </button>

          <button
            type="button"
            onClick={onOpenExport}
            title="Export audit report"
            className="inline-flex items-center justify-center rounded-md border border-cyber-border bg-cyber-panel p-1.5 text-slate-300 transition hover:border-sky-500/50 hover:text-sky-300"
          >
            <Download className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Severity distribution pills */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-1.5">
        <div className="flex flex-wrap items-center gap-1.5">
          {SEVERITY_LIST.map((sev) => (
            <span
              key={sev}
              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold tracking-wide ${
                SEVERITY_PILL_STYLES[sev]
              } ${severityCounts[sev] === 0 ? 'opacity-45' : ''}`}
            >
              <span>{sev}</span>
              <span className="font-mono">{severityCounts[sev]}</span>
            </span>
          ))}
        </div>
        <span className="text-[11px] font-medium text-slate-400">
          Total: <strong className="font-mono text-slate-200">{totalCount}</strong>
        </span>
      </div>
    </header>
  );
};
