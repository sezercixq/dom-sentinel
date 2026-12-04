import React, { useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Wrench,
} from 'lucide-react';
import type { Finding, Severity } from '../../types/findings';
import { copyTextToClipboard } from '../../utils/report-exporter';

interface FindingCardProps {
  finding: Finding;
}

type DetailTab = 'evidence' | 'remediation';

const SEVERITY_BADGE: Record<Severity, string> = {
  CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/50',
  HIGH: 'bg-red-500/20 text-red-300 border-red-500/50',
  MEDIUM: 'bg-amber-500/20 text-amber-300 border-amber-500/50',
  LOW: 'bg-sky-500/20 text-sky-300 border-sky-500/50',
  INFO: 'bg-slate-600/25 text-slate-300 border-slate-500/40',
};

const SEVERITY_SHORT: Record<Severity, string> = {
  CRITICAL: 'CRIT',
  HIGH: 'HIGH',
  MEDIUM: 'MED',
  LOW: 'LOW',
  INFO: 'INFO',
};

const SEVERITY_ACCENT: Record<Severity, string> = {
  CRITICAL: 'border-l-rose-500',
  HIGH: 'border-l-red-500',
  MEDIUM: 'border-l-amber-500',
  LOW: 'border-l-sky-500',
  INFO: 'border-l-slate-500',
};

export const FindingCard: React.FC<FindingCardProps> = ({ finding }) => {
  const [expanded, setExpanded] = useState(false);
  const [activeTab, setActiveTab] = useState<DetailTab>('evidence');
  const [copied, setCopied] = useState(false);

  const handleCopyEvidence = async () => {
    const ok = await copyTextToClipboard(finding.evidence);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    }
  };

  return (
    <article
      className={`rounded-lg border border-cyber-border border-l-[3px] ${
        SEVERITY_ACCENT[finding.severity]
      } bg-cyber-surface/95 transition hover:border-slate-700`}
    >
      {/* Compact 2-line summary row */}
      <button
        type="button"
        onClick={() => setExpanded((prev) => !prev)}
        className="flex w-full items-center justify-between gap-2 px-2.5 py-2 text-left"
        aria-expanded={expanded}
      >
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <span
              className={`shrink-0 rounded border px-1.5 py-0.2 text-[9px] font-bold tracking-wider ${
                SEVERITY_BADGE[finding.severity]
              }`}
            >
              {SEVERITY_SHORT[finding.severity]}
            </span>
            <h3 className="truncate text-xs font-medium text-slate-100">
              {finding.title}
            </h3>
          </div>
          <p className="mt-0.5 truncate font-mono text-[10px] text-slate-400">
            {finding.location}
          </p>
        </div>

        <span className="shrink-0 text-slate-500">
          {expanded ? (
            <ChevronDown className="h-3.5 w-3.5" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5" />
          )}
        </span>
      </button>

      {/* Expandable Tabbed Details */}
      {expanded && (
        <div className="border-t border-cyber-border/80 px-2.5 pb-2.5 pt-2 text-xs">
          <p className="mb-2 text-[11px] leading-relaxed text-slate-300">
            {finding.description}
          </p>

          {/* Evidence / Remediation Sub-tabs */}
          <div className="mb-2 flex items-center justify-between border-b border-cyber-border/70 pb-1.5">
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setActiveTab('evidence')}
                className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10px] font-semibold transition ${
                  activeTab === 'evidence'
                    ? 'bg-sky-500/15 text-sky-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Code2 className="h-3 w-3" />
                <span>Evidence</span>
              </button>

              <button
                type="button"
                onClick={() => setActiveTab('remediation')}
                className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10px] font-semibold transition ${
                  activeTab === 'remediation'
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Wrench className="h-3 w-3" />
                <span>Remediation</span>
              </button>
            </div>

            {activeTab === 'evidence' && (
              <button
                type="button"
                onClick={handleCopyEvidence}
                className="inline-flex items-center gap-1 rounded border border-cyber-border bg-cyber-panel px-1.5 py-0.5 text-[10px] font-medium text-slate-300 transition hover:border-sky-500/50 hover:text-sky-300"
              >
                {copied ? (
                  <>
                    <Check className="h-2.5 w-2.5 text-emerald-400" />
                    <span className="text-emerald-300">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-2.5 w-2.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            )}
          </div>

          {activeTab === 'evidence' ? (
            <div className="space-y-1.5">
              <div className="truncate rounded border border-cyber-border bg-cyber-bg px-2 py-1 font-mono text-[10px] text-sky-300">
                {finding.location}
              </div>
              <pre className="max-h-32 overflow-auto whitespace-pre-wrap break-all rounded border border-cyber-border bg-cyber-bg p-2 font-mono text-[10px] leading-relaxed text-slate-200">
                {finding.evidence}
              </pre>
            </div>
          ) : (
            <div className="rounded-md border border-emerald-500/25 bg-emerald-500/5 p-2 text-[11px] leading-relaxed text-emerald-100/90">
              {finding.remediation}
            </div>
          )}
        </div>
      )}
    </article>
  );
};
