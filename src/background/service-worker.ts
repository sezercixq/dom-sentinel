import {
  createFindingSignature,
  SEVERITY_ORDER,
  type Finding,
  type RuntimeMessage,
  type TabAuditState,
} from '../types/findings';

const KEY_PREFIX = 'dom_sentinel_tab_';

function getStorageArea(): chrome.storage.StorageArea {
  return chrome.storage.session ?? chrome.storage.local;
}

function tabKey(tabId: number): string {
  return `${KEY_PREFIX}${tabId}`;
}

async function readTabState(tabId: number): Promise<TabAuditState | null> {
  const storage = getStorageArea();
  const key = tabKey(tabId);
  const result = await storage.get(key);
  return (result[key] as TabAuditState | undefined) ?? null;
}

async function writeTabState(state: TabAuditState): Promise<void> {
  const storage = getStorageArea();
  await storage.set({ [tabKey(state.tabId)]: state });
}

async function clearTabState(tabId: number): Promise<void> {
  const storage = getStorageArea();
  await storage.remove(tabKey(tabId));
  try {
    await chrome.action.setBadgeText({ tabId, text: '' });
  } catch {
    // Tab may already be closed
  }
}

function getBadgeColor(findings: Finding[]): string {
  if (findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH')) {
    return '#EF4444';
  }
  if (findings.some((f) => f.severity === 'MEDIUM')) {
    return '#F59E0B';
  }
  return '#3B82F6';
}

async function updateBadge(tabId: number, findings: Finding[]): Promise<void> {
  const count = findings.length;
  const text = count === 0 ? '' : count > 99 ? '99+' : String(count);

  try {
    await chrome.action.setBadgeText({ tabId, text });
    if (count > 0) {
      await chrome.action.setBadgeBackgroundColor({
        tabId,
        color: getBadgeColor(findings),
      });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ tabId, color: '#FFFFFF' });
      }
    }
  } catch {
    // Tab may have been closed between message and badge update
  }
}

function mergeFindings(existing: Finding[], incoming: Finding[]): Finding[] {
  const bySignature = new Map<string, Finding>();
  for (const item of existing) {
    bySignature.set(createFindingSignature(item), item);
  }
  for (const item of incoming) {
    bySignature.set(createFindingSignature(item), item);
  }
  return Array.from(bySignature.values()).sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      b.timestamp - a.timestamp
  );
}

chrome.runtime.onMessage.addListener(
  (message: RuntimeMessage, sender, sendResponse) => {
    if (!message || typeof message !== 'object') return false;

    if (message.type === 'FINDINGS_BATCH') {
      const tabId = sender.tab?.id;
      if (typeof tabId !== 'number') {
        sendResponse({ ok: false });
        return false;
      }

      (async () => {
        const existing = await readTabState(tabId);
        const isSameUrl = existing?.url === message.url;
        const merged = mergeFindings(
          isSameUrl ? existing.findings : [],
          message.findings
        );

        const nextState: TabAuditState = {
          tabId,
          url: message.url,
          domain: message.domain,
          findings: merged,
          scannedAt: Date.now(),
        };

        await writeTabState(nextState);
        await updateBadge(tabId, merged);
        sendResponse({ ok: true, count: merged.length });
      })();
      return true;
    }

    if (message.type === 'GET_TAB_STATE') {
      (async () => {
        const state = await readTabState(message.tabId);
        sendResponse({ state });
      })();
      return true;
    }

    if (message.type === 'RESCAN_TAB') {
      (async () => {
        await clearTabState(message.tabId);
        try {
          await chrome.tabs.sendMessage(message.tabId, {
            type: 'TRIGGER_RESCAN',
          } satisfies RuntimeMessage);
          sendResponse({ ok: true });
        } catch {
          sendResponse({ ok: false, error: 'Unable to reach content script on this tab.' });
        }
      })();
      return true;
    }

    return false;
  }
);

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading' || changeInfo.url) {
    void clearTabState(tabId);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void clearTabState(tabId);
});
