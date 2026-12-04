import React, { useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Code2,
  MapPin,
  Wrench,
} from 'lucide-react';
import type { Category, Finding, Severity } from '../../types/findings';

interface FindingCardProps {
  finding: Finding;
}

const SEVERITY_BADGE: Record<Severity, string> = {
  CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/50',
  HIGH: 'bg-red-500/20 text-red-300 border-red-500/50',
  MEDIUM: 'bg-amber-500/20 text-amber-300 border-amber-500/50',
  LOW: 'bg-sky-500/20 text-sky-300 border-sky-500/50',
  INFO: 'bg-slate-600/25 text-slate-300 border-slate-500/40',
};

const SEVERITY_ACCENT: Record<Severity, string> = {
  CRITICAL: 'border-l-rose-500',
  HIGH: 'border-l-red-500',
  MEDIUM: 'border-l-amber-500',
  LOW: 'border-l-sky-500',
  INFO: 'border-l-slate-500',
};

const CATEGORY_LABEL: Record<Category, string> = {
  RUNTIME_POSTMESSAGE: 'Runtime & postMessage',
  SUPPLY_CHAIN: 'Supply-Chain & SRI',
  PHISHING_GUARD: 'Phishing Guard',
};

export const FindingCard: React.FC<FindingCardProps> = ({ finding }) => {
  const [expanded, setExpanded] = useState(
    finding.severity === 'CRITICAL' || finding.severity === 'HIGH'
  );

  return (
    <article
      className={`rounded-lg border border-cyber-border border-l-4 ${
        SEVERITY_ACCENT[finding.severity]
      } bg-cyber-surface/90 transition hover:border-slate-700`}
    >
      <button
        type="button"
        onClick={() => setExpanded((prev) => !prev)}
        className="flex w-full items-start justify-between gap-2.5 p-3 text-left"
        aria-expanded={expanded}
      >
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span
              className={`rounded border px-1.5 py-0.5 text-[10px] font-bold tracking-wider ${
                SEVERITY_BADGE[finding.severity]
              }`}
            >
              {finding.severity}
            </span>
            <span className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
              {CATEGORY_LABEL[finding.category]}
            </span>
          </div>
          <h3 className="mt-1.5 text-xs font-semibold leading-snug text-slate-100">
            {finding.title}
          </h3>
          {!expanded && (
            <p className="mt-1 truncate font-mono text-[11px] text-slate-400">
              {finding.location}
            </p>
          )}
        </div>

        <span className="mt-0.5 shrink-0 text-slate-400">
          {expanded ? (
            <ChevronDown className="h-4 w-4" />
          ) : (
            <ChevronRight className="h-4 w-4" />
          )}
        </span>
      </button>

      {expanded && (
        <div className="space-y-3 border-t border-cyber-border/80 px-3 pb-3 pt-2.5 text-xs">
          <p className="leading-relaxed text-slate-300">{finding.description}</p>

          <div>
            <div className="mb-1 flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              <MapPin className="h-3 w-3 text-sky-400" />
              <span>Location</span>
            </div>
            <div className="break-all rounded border border-cyber-border bg-cyber-bg px-2 py-1.5 font-mono text-[11px] text-sky-300">
              {finding.location}
            </div>
          </div>

          <div>
            <div className="mb-1 flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              <Code2 className="h-3 w-3 text-amber-400" />
              <span>Evidence</span>
            </div>
            <pre className="max-h-36 overflow-auto whitespace-pre-wrap break-all rounded border border-cyber-border bg-cyber-bg p-2 font-mono text-[11px] leading-relaxed text-slate-200">
              {finding.evidence}
            </pre>
          </div>

          <div className="rounded-md border border-emerald-500/25 bg-emerald-500/5 p-2.5">
            <div className="mb-1 flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-emerald-400">
              <Wrench className="h-3 w-3" />
              <span>Remediation</span>
            </div>
            <p className="leading-relaxed text-emerald-100/90">
              {finding.remediation}
            </p>
          </div>
        </div>
      )}
    </article>
  );
};
