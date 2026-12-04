import React from 'react';
import {
  Download,
  Eye,
  EyeOff,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';

interface SummaryHeaderProps {
  domain: string;
  totalCount: number;
  lowInfoCount: number;
  showLowInfo: boolean;
  hasHighRisk: boolean;
  isScanning: boolean;
  onToggleLowInfo: () => void;
  onRescan: () => void;
  onOpenExport: () => void;
}

export const SummaryHeader: React.FC<SummaryHeaderProps> = ({
  domain,
  totalCount,
  lowInfoCount,
  showLowInfo,
  hasHighRisk,
  isScanning,
  onToggleLowInfo,
  onRescan,
  onOpenExport,
}) => {
  return (
    <header className="border-b border-cyber-border bg-cyber-surface px-3.5 py-2.5">
      <div className="flex items-center justify-between gap-2">
        {/* Left: Shield + Domain + Auto-Scan Active */}
        <div className="flex min-w-0 items-center gap-2.5">
          <div
            className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${
              hasHighRisk
                ? 'border-red-500/40 bg-red-500/10 text-red-400'
                : 'border-sky-500/40 bg-sky-500/10 text-sky-400'
            }`}
          >
            {hasHighRisk ? (
              <ShieldAlert className="h-4 w-4" />
            ) : (
              <ShieldCheck className="h-4 w-4" />
            )}
          </div>

          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span
                className="truncate font-mono text-xs font-semibold text-slate-100"
                title={domain}
              >
                {domain || 'No active page'}
              </span>
              <span className="shrink-0 rounded-full bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-300">
                {totalCount}
              </span>
            </div>

            <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-slate-400">
              <span className="relative flex h-1.5 w-1.5">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-emerald-400" />
              </span>
              <span className="font-medium text-emerald-400/90">
                Auto-Scan Active
              </span>
              <span className="text-slate-600">·</span>
              <span>DOMSentinel</span>
            </div>
          </div>
        </div>

        {/* Right: Compact Icon Actions */}
        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            onClick={onRescan}
            disabled={isScanning}
            title="Re-scan active tab"
            aria-label="Re-scan active tab"
            className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-cyber-border bg-cyber-panel text-slate-300 transition hover:border-sky-500/50 hover:text-sky-300 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isScanning ? 'animate-spin text-sky-400' : ''}`}
            />
          </button>

          <button
            type="button"
            onClick={onToggleLowInfo}
            title={
              showLowInfo
                ? `Hide Low & Info (${lowInfoCount})`
                : `Show Low & Info (${lowInfoCount})`
            }
            aria-label={showLowInfo ? 'Hide Low and Info' : 'Show Low and Info'}
            className={`relative inline-flex h-7 items-center gap-1 rounded-md border px-2 text-[10px] font-medium transition ${
              showLowInfo
                ? 'border-sky-500/50 bg-sky-500/15 text-sky-300'
                : 'border-cyber-border bg-cyber-panel text-slate-400 hover:border-slate-600 hover:text-slate-200'
            }`}
          >
            {showLowInfo ? (
              <Eye className="h-3.5 w-3.5" />
            ) : (
              <EyeOff className="h-3.5 w-3.5" />
            )}
            <span className="font-mono">{lowInfoCount}</span>
          </button>

          <button
            type="button"
            onClick={onOpenExport}
            title="Export audit report (.md / .json)"
            aria-label="Export audit report"
            className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-cyber-border bg-cyber-panel text-slate-300 transition hover:border-sky-500/50 hover:text-sky-300"
          >
            <Download className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </header>
  );
};
