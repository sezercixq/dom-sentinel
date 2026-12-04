import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode, FileText, X } from 'lucide-react';
import type { TabAuditState } from '../../types/findings';
import {
  copyTextToClipboard,
  downloadReport,
  formatReportAsJson,
  formatReportAsMarkdown,
} from '../../utils/report-exporter';

interface ExportModalProps {
  auditState: TabAuditState;
  onClose: () => void;
}

export const ExportModal: React.FC<ExportModalProps> = ({
  auditState,
  onClose,
}) => {
  const [format, setFormat] = useState<'md' | 'json'>('md');
  const [copied, setCopied] = useState(false);

  const previewContent = useMemo(
    () =>
      format === 'md'
        ? formatReportAsMarkdown(auditState)
        : formatReportAsJson(auditState),
    [auditState, format]
  );

  const handleCopy = async () => {
    const ok = await copyTextToClipboard(previewContent);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };

  const handleDownload = () => {
    downloadReport(previewContent, auditState.domain, format);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-3 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Export Audit Report"
    >
      <div className="flex max-h-[540px] w-full flex-col rounded-xl border border-cyber-border bg-cyber-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-cyber-border px-4 py-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Export Audit Report
            </h2>
            <p className="text-[11px] text-slate-400">
              {auditState.domain} · {auditState.findings.length} finding
              {auditState.findings.length === 1 ? '' : 's'}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-slate-400 transition hover:bg-cyber-panel hover:text-slate-100"
            aria-label="Close export modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Format Selector */}
        <div className="flex gap-2 border-b border-cyber-border px-4 py-2.5">
          <button
            type="button"
            onClick={() => setFormat('md')}
            className={`flex flex-1 items-center justify-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition ${
              format === 'md'
                ? 'border-sky-500/60 bg-sky-500/15 text-sky-300'
                : 'border-cyber-border bg-cyber-panel text-slate-400 hover:text-slate-200'
            }`}
          >
            <FileText className="h-3.5 w-3.5" />
            <span>Markdown (.md)</span>
          </button>

          <button
            type="button"
            onClick={() => setFormat('json')}
            className={`flex flex-1 items-center justify-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition ${
              format === 'json'
                ? 'border-sky-500/60 bg-sky-500/15 text-sky-300'
                : 'border-cyber-border bg-cyber-panel text-slate-400 hover:text-slate-200'
            }`}
          >
            <FileCode className="h-3.5 w-3.5" />
            <span>JSON (.json)</span>
          </button>
        </div>

        {/* Preview */}
        <div className="min-h-0 flex-1 overflow-auto p-3">
          <pre className="whitespace-pre-wrap break-all rounded-lg border border-cyber-border bg-cyber-bg p-3 font-mono text-[11px] leading-relaxed text-slate-300">
            {previewContent}
          </pre>
        </div>

        {/* Actions */}
        <div className="flex items-center justify-end gap-2 border-t border-cyber-border px-4 py-3">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyber-border bg-cyber-panel px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-sky-500/50 hover:text-sky-300"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" />
                <span className="text-emerald-300">Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                <span>Copy</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-1.5 rounded-md bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-sky-400"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Download .{format}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
