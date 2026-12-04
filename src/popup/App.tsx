import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import {
  SEVERITY_ORDER,
  type Category,
  type RuntimeMessage,
  type TabAuditState,
} from '../types/findings';
import { getSeverityCounts } from '../utils/report-exporter';
import { ExportModal } from './components/ExportModal';
import { FindingCard } from './components/FindingCard';
import { SummaryHeader } from './components/SummaryHeader';

type FilterTab = 'ALL' | Category;

const FILTER_TABS: { id: FilterTab; label: string }[] = [
  { id: 'ALL', label: 'All' },
  { id: 'RUNTIME_POSTMESSAGE', label: 'Runtime & postMessage' },
  { id: 'SUPPLY_CHAIN', label: 'Supply-Chain & SRI' },
  { id: 'PHISHING_GUARD', label: 'Phishing Guard' },
];

function extractDomain(url?: string): string {
  if (!url) return 'No active page';
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'file:') return 'local-file';
    return parsed.hostname || parsed.origin;
  } catch {
    return url;
  }
}

export const App: React.FC = () => {
  const [auditState, setAuditState] = useState<TabAuditState | null>(null);
  const [activeTabId, setActiveTabId] = useState<number | null>(null);
  const [activeFilter, setActiveFilter] = useState<FilterTab>('ALL');
  const [isScanning, setIsScanning] = useState(false);
  const [showExport, setShowExport] = useState(false);

  const loadActiveTabState = useCallback(async () => {
    try {
      const [tab] = await chrome.tabs.query({
        active: true,
        currentWindow: true,
      });
      if (!tab?.id) return;

      setActiveTabId(tab.id);
      const fallbackState: TabAuditState = {
        tabId: tab.id,
        url: tab.url ?? '',
        domain: extractDomain(tab.url),
        findings: [],
        scannedAt: Date.now(),
      };

      chrome.runtime.sendMessage(
        { type: 'GET_TAB_STATE', tabId: tab.id } satisfies RuntimeMessage,
        (response?: { state?: TabAuditState | null }) => {
          if (chrome.runtime.lastError) {
            setAuditState(fallbackState);
            return;
          }
          setAuditState(response?.state ?? fallbackState);
        }
      );
    } catch {
      // Fallback when previewed outside Chrome extension runtime
      setAuditState({
        tabId: -1,
        url: '',
        domain: 'extension-preview',
        findings: [],
        scannedAt: Date.now(),
      });
    }
  }, []);

  useEffect(() => {
    void loadActiveTabState();

    // Live-update popup when background updates storage for this tab
    const handleStorageChange = (
      changes: Record<string, chrome.storage.StorageChange>
    ) => {
      if (activeTabId === null) return;
      const key = `dom_sentinel_tab_${activeTabId}`;
      if (changes[key]?.newValue) {
        setAuditState(changes[key].newValue as TabAuditState);
        setIsScanning(false);
      }
    };

    chrome.storage?.onChanged?.addListener(handleStorageChange);
    return () => {
      chrome.storage?.onChanged?.removeListener(handleStorageChange);
    };
  }, [activeTabId, loadActiveTabState]);

  const handleRescan = useCallback(() => {
    if (activeTabId === null) return;
    setIsScanning(true);

    chrome.runtime.sendMessage(
      { type: 'RESCAN_TAB', tabId: activeTabId } satisfies RuntimeMessage,
      () => {
        void chrome.runtime.lastError;
        setTimeout(() => {
          void loadActiveTabState();
          setIsScanning(false);
        }, 450);
      }
    );
  }, [activeTabId, loadActiveTabState]);

  const sortedFindings = useMemo(() => {
    const list = auditState?.findings ?? [];
    return [...list].sort(
      (a, b) =>
        SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
        b.timestamp - a.timestamp
    );
  }, [auditState]);

  const severityCounts = useMemo(
    () => getSeverityCounts(sortedFindings),
    [sortedFindings]
  );

  const filteredFindings = useMemo(() => {
    if (activeFilter === 'ALL') return sortedFindings;
    return sortedFindings.filter((f) => f.category === activeFilter);
  }, [sortedFindings, activeFilter]);

  const categoryCounts = useMemo(() => {
    const counts: Record<FilterTab, number> = {
      ALL: sortedFindings.length,
      RUNTIME_POSTMESSAGE: 0,
      SUPPLY_CHAIN: 0,
      PHISHING_GUARD: 0,
    };
    for (const f of sortedFindings) {
      counts[f.category] += 1;
    }
    return counts;
  }, [sortedFindings]);

  const effectiveState: TabAuditState = auditState ?? {
    tabId: activeTabId ?? -1,
    url: '',
    domain: 'Loading...',
    findings: [],
    scannedAt: Date.now(),
  };

  return (
    <div className="flex h-[560px] w-[440px] flex-col bg-cyber-bg text-slate-100">
      <SummaryHeader
        domain={effectiveState.domain}
        totalCount={sortedFindings.length}
        severityCounts={severityCounts}
        isScanning={isScanning}
        onRescan={handleRescan}
        onOpenExport={() => setShowExport(true)}
      />

      {/* Filter Tabs */}
      <nav
        className="flex gap-1 overflow-x-auto border-b border-cyber-border bg-cyber-surface/60 px-3 py-2"
        aria-label="Finding Categories"
      >
        {FILTER_TABS.map((tab) => {
          const isActive = activeFilter === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveFilter(tab.id)}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                isActive
                  ? 'bg-sky-500/20 text-sky-300 ring-1 ring-inset ring-sky-500/40'
                  : 'text-slate-400 hover:bg-cyber-panel hover:text-slate-200'
              }`}
            >
              <span>{tab.label}</span>
              <span
                className={`rounded-full px-1.5 py-0.2 font-mono text-[10px] ${
                  isActive
                    ? 'bg-sky-500/30 text-sky-200'
                    : 'bg-slate-800 text-slate-400'
                }`}
              >
                {categoryCounts[tab.id]}
              </span>
            </button>
          );
        })}
      </nav>

      {/* Findings Feed */}
      <main className="min-h-0 flex-1 overflow-y-auto p-3">
        {filteredFindings.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center px-6 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-full border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <h2 className="mt-3 text-sm font-semibold text-slate-200">
              {sortedFindings.length === 0
                ? 'No Security Issues Detected'
                : 'No Findings in This Category'}
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {sortedFindings.length === 0
                ? 'DOMSentinel is passively monitoring postMessage handlers, third-party SRI integrity, and form targets on this tab.'
                : 'Switch to "All" or another category tab to inspect findings from other modules.'}
            </p>
          </div>
        ) : (
          <div className="space-y-2.5">
            {filteredFindings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>
        )}
      </main>

      {/* Footer */}
      <footer className="flex items-center justify-between border-t border-cyber-border bg-cyber-surface px-4 py-2 text-[10px] text-slate-500">
        <span>DOMSentinel v1.0.0 · Read-Only Passive Auditor</span>
        <span className="font-mono">
          {new Date(effectiveState.scannedAt).toLocaleTimeString()}
        </span>
      </footer>

      {showExport && (
        <ExportModal
          auditState={effectiveState}
          onClose={() => setShowExport(false)}
        />
      )}
    </div>
  );
};

export default App;
