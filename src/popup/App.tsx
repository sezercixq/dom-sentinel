import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Search, ShieldCheck, X } from 'lucide-react';
import {
  SEVERITY_ORDER,
  type Category,
  type RuntimeMessage,
  type Severity,
  type TabAuditState,
} from '../types/findings';
import { getSeverityCounts } from '../utils/report-exporter';
import { ExportModal } from './components/ExportModal';
import { FindingCard } from './components/FindingCard';
import { SummaryHeader } from './components/SummaryHeader';

type FilterTab = 'ALL' | Category;
type PrimarySeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM';

const FILTER_TABS: { id: FilterTab; label: string }[] = [
  { id: 'ALL', label: 'All' },
  { id: 'RUNTIME_POSTMESSAGE', label: 'Runtime' },
  { id: 'SUPPLY_CHAIN', label: 'Supply-Chain' },
  { id: 'PHISHING_GUARD', label: 'Phishing' },
];

const SEVERITY_CHIPS: {
  id: PrimarySeverity;
  label: string;
  activeClass: string;
}[] = [
  {
    id: 'CRITICAL',
    label: 'Critical',
    activeClass: 'border-rose-500/60 bg-rose-500/20 text-rose-200',
  },
  {
    id: 'HIGH',
    label: 'High',
    activeClass: 'border-red-500/60 bg-red-500/20 text-red-200',
  },
  {
    id: 'MEDIUM',
    label: 'Medium',
    activeClass: 'border-amber-500/60 bg-amber-500/20 text-amber-200',
  },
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

function getQueryTabId(): number | null {
  try {
    const raw = new URLSearchParams(window.location.search).get('tabId');
    if (!raw) return null;
    const parsed = Number.parseInt(raw, 10);
    return Number.isFinite(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export const App: React.FC = () => {
  const [auditState, setAuditState] = useState<TabAuditState | null>(null);
  const [activeTabId, setActiveTabId] = useState<number | null>(null);
  const [activeFilter, setActiveFilter] = useState<FilterTab>('ALL');
  const [severityFilter, setSeverityFilter] = useState<Severity | null>(null);
  const [showLowInfo, setShowLowInfo] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [showExport, setShowExport] = useState(false);

  const loadActiveTabState = useCallback(async (allowAutoScan = true) => {
    try {
      const overrideTabId = getQueryTabId();
      let tab: chrome.tabs.Tab | undefined;

      if (overrideTabId !== null) {
        tab = await chrome.tabs.get(overrideTabId);
      } else {
        const [activeTab] = await chrome.tabs.query({
          active: true,
          currentWindow: true,
        });
        tab = activeTab;
      }

      if (!tab?.id) return;
      const tabId = tab.id;
      setActiveTabId(tabId);

      const fallbackState: TabAuditState = {
        tabId,
        url: tab.url ?? '',
        domain: extractDomain(tab.url),
        findings: [],
        scannedAt: Date.now(),
      };

      chrome.runtime.sendMessage(
        { type: 'GET_TAB_STATE', tabId } satisfies RuntimeMessage,
        (response?: { state?: TabAuditState | null }) => {
          if (chrome.runtime.lastError) {
            setAuditState(fallbackState);
            return;
          }
          if (response?.state) {
            setAuditState(response.state);
          } else {
            setAuditState(fallbackState);
            // Automatically trigger an instant scan if this tab has no cached state yet
            if (allowAutoScan) {
              chrome.runtime.sendMessage(
                { type: 'RESCAN_TAB', tabId } satisfies RuntimeMessage,
                () => {
                  void chrome.runtime.lastError;
                }
              );
            }
          }
        }
      );
    } catch {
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
    void loadActiveTabState(true);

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
          void loadActiveTabState(false);
          setIsScanning(false);
        }, 300);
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

  const lowInfoCount = severityCounts.LOW + severityCounts.INFO;

  const visibleBaseFindings = useMemo(() => {
    if (showLowInfo) return sortedFindings;
    return sortedFindings.filter(
      (f) => f.severity !== 'LOW' && f.severity !== 'INFO'
    );
  }, [sortedFindings, showLowInfo]);

  const categoryCounts = useMemo(() => {
    const counts: Record<FilterTab, number> = {
      ALL: visibleBaseFindings.length,
      RUNTIME_POSTMESSAGE: 0,
      SUPPLY_CHAIN: 0,
      PHISHING_GUARD: 0,
    };
    for (const f of visibleBaseFindings) {
      counts[f.category] += 1;
    }
    return counts;
  }, [visibleBaseFindings]);

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return visibleBaseFindings.filter((f) => {
      if (activeFilter !== 'ALL' && f.category !== activeFilter) return false;
      if (severityFilter && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.location.toLowerCase().includes(q) ||
        f.evidence.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q)
      );
    });
  }, [visibleBaseFindings, activeFilter, severityFilter, searchQuery]);

  const effectiveState: TabAuditState = auditState ?? {
    tabId: activeTabId ?? -1,
    url: '',
    domain: 'Loading...',
    findings: [],
    scannedAt: Date.now(),
  };

  const hasHighRisk = severityCounts.CRITICAL > 0 || severityCounts.HIGH > 0;

  return (
    <div className="flex h-[560px] w-[420px] flex-col bg-cyber-bg text-slate-100">
      <SummaryHeader
        domain={effectiveState.domain}
        totalCount={sortedFindings.length}
        lowInfoCount={lowInfoCount}
        showLowInfo={showLowInfo}
        hasHighRisk={hasHighRisk}
        isScanning={isScanning}
        onToggleLowInfo={() => setShowLowInfo((prev) => !prev)}
        onRescan={handleRescan}
        onOpenExport={() => setShowExport(true)}
      />

      {/* Clean Category + Severity Filter Bar */}
      <div className="space-y-2 border-b border-cyber-border bg-cyber-surface/60 px-3 py-2">
        <nav className="flex items-center gap-1" aria-label="Categories">
          {FILTER_TABS.map((tab) => {
            const isActive = activeFilter === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveFilter(tab.id)}
                className={`inline-flex flex-1 items-center justify-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium transition ${
                  isActive
                    ? 'bg-sky-500/20 text-sky-300 ring-1 ring-inset ring-sky-500/40'
                    : 'text-slate-400 hover:bg-cyber-panel hover:text-slate-200'
                }`}
              >
                <span>{tab.label}</span>
                <span
                  className={`font-mono text-[10px] ${
                    isActive ? 'text-sky-200' : 'text-slate-500'
                  }`}
                >
                  {categoryCounts[tab.id]}
                </span>
              </button>
            );
          })}
        </nav>

        <div className="flex items-center justify-between gap-2">
          {/* Severity filter chips */}
          <div className="flex items-center gap-1">
            {SEVERITY_CHIPS.map((chip) => {
              const count = severityCounts[chip.id];
              const isSelected = severityFilter === chip.id;
              return (
                <button
                  key={chip.id}
                  type="button"
                  onClick={() =>
                    setSeverityFilter((prev) =>
                      prev === chip.id ? null : chip.id
                    )
                  }
                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold transition ${
                    isSelected
                      ? chip.activeClass
                      : 'border-cyber-border bg-cyber-panel/80 text-slate-400 hover:text-slate-200'
                  } ${count === 0 && !isSelected ? 'opacity-45' : ''}`}
                >
                  <span>{chip.label}</span>
                  <span className="font-mono">{count}</span>
                </button>
              );
            })}
          </div>

          {severityFilter && (
            <button
              type="button"
              onClick={() => setSeverityFilter(null)}
              className="text-[10px] text-slate-400 transition hover:text-sky-300"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {/* Quick Search Input */}
      <div className="px-3 pt-2.5">
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by keyword, script URL, or sink…"
            className="w-full rounded-md border border-cyber-border bg-cyber-surface py-1.5 pl-8 pr-7 text-[11px] text-slate-100 placeholder-slate-500 outline-none transition focus:border-sky-500/60"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              aria-label="Clear search"
              className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-200"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Findings Feed */}
      <main className="min-h-0 flex-1 overflow-y-auto p-3">
        {filteredFindings.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center px-6 text-center">
            <div className="flex h-11 w-11 items-center justify-center rounded-full border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <h2 className="mt-2.5 text-xs font-semibold text-slate-200">
              {sortedFindings.length === 0
                ? 'No Security Issues Detected'
                : 'No Matching Findings'}
            </h2>
            <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
              {sortedFindings.length === 0
                ? 'Auto-scan is actively monitoring postMessage handlers, SRI integrity, and forms on this tab.'
                : !showLowInfo && lowInfoCount > 0 && visibleBaseFindings.length === 0
                  ? `${lowInfoCount} Low/Info finding(s) hidden. Click the eye icon above to view them.`
                  : 'Try clearing your search or switching category/severity filters.'}
            </p>
          </div>
        ) : (
          <div className="space-y-1.5">
            {filteredFindings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>
        )}
      </main>

      {/* Compact Footer */}
      <footer className="flex items-center justify-between border-t border-cyber-border bg-cyber-surface px-3.5 py-1.5 text-[10px] text-slate-500">
        <span>DOMSentinel v1.1.0 · Passive Auditor</span>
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
