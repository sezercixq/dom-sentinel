import {
  analyzeIncomingMessage,
  analyzeMessageListener,
} from '../analyzers/origin-analyzer';
import { runPhishingGuard } from '../analyzers/phishing-guard';
import {
  auditDetectedLibraries,
  observeDynamicSri,
  scanDomForSri,
} from '../analyzers/sri-auditor';
import {
  createFindingSignature,
  type Finding,
  type RuntimeMessage,
  type TelemetryEventDetail,
} from '../types/findings';

const TELEMETRY_EVENT = '__DOM_SENTINEL_TELEMETRY__';
const READY_EVENT = '__DOM_SENTINEL_READY__';
const RESCAN_EVENT = '__DOM_SENTINEL_RESCAN__';

(() => {
  const seenSignatures = new Set<string>();
  const pendingBatch: Finding[] = [];
  let flushTimer: ReturnType<typeof setTimeout> | null = null;

  function getDomainLabel(): string {
    if (window.location.hostname) return window.location.hostname;
    if (window.location.protocol === 'file:') return 'local-file';
    return window.location.origin || 'unknown';
  }

  function flushFindings(): void {
    if (flushTimer !== null) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    if (pendingBatch.length === 0) return;

    const batch = pendingBatch.splice(0, pendingBatch.length);
    const payload: RuntimeMessage = {
      type: 'FINDINGS_BATCH',
      url: window.location.href,
      domain: getDomainLabel(),
      findings: batch,
    };

    try {
      chrome.runtime.sendMessage(payload, () => {
        // Consume lastError silently if service worker is waking up or tab closed
        void chrome.runtime.lastError;
      });
    } catch {
      // Extension context may be invalidated on reload
    }
  }

  function enqueueFindings(findings: Finding[]): void {
    let added = false;
    for (const finding of findings) {
      const signature = createFindingSignature(finding);
      if (seenSignatures.has(signature)) continue;
      seenSignatures.add(signature);
      pendingBatch.push(finding);
      added = true;
    }

    if (added && flushTimer === null) {
      flushTimer = setTimeout(flushFindings, 150);
    }
  }

  function runDomAudits(): void {
    enqueueFindings(scanDomForSri(document));
    enqueueFindings(runPhishingGuard());
  }

  // Listen for passive telemetry dispatched from MAIN world page-hook.ts
  window.addEventListener(TELEMETRY_EVENT, (event: Event) => {
    const detail = (event as CustomEvent<TelemetryEventDetail>).detail;
    if (!detail || typeof detail !== 'object') return;

    if (detail.kind === 'LISTENER_REGISTERED') {
      const findings = analyzeMessageListener({
        sourceCode: detail.sourceCode,
        stack: detail.stack,
        timestamp: detail.timestamp,
      });
      enqueueFindings(findings);
    } else if (detail.kind === 'MESSAGE_RECEIVED') {
      const finding = analyzeIncomingMessage(
        {
          origin: detail.origin,
          dataType: detail.dataType,
          preview: detail.preview,
          timestamp: detail.timestamp,
        },
        window.location.origin
      );
      if (finding) enqueueFindings([finding]);
    } else if (detail.kind === 'LIBRARY_SNAPSHOT') {
      const findings = auditDetectedLibraries(detail.libraries);
      enqueueFindings(findings);
    }
  });

  // Notify MAIN world hook that ISOLATED bridge is ready to receive buffered telemetry
  window.dispatchEvent(new CustomEvent(READY_EVENT));

  // Run DOM-based audits once DOM is ready and observe dynamic mutations
  function initDomObservers(): void {
    runDomAudits();
    observeDynamicSri((newFindings) => enqueueFindings(newFindings));
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initDomObservers, { once: true });
  } else {
    initDomObservers();
  }

  // Secondary pass after full load for late-rendered SPA forms/scripts
  window.addEventListener(
    'load',
    () => {
      setTimeout(runDomAudits, 350);
    },
    { once: true }
  );

  // Handle manual Re-scan requests from the popup / service worker
  chrome.runtime.onMessage.addListener(
    (message: RuntimeMessage, _sender, sendResponse) => {
      if (message?.type === 'TRIGGER_RESCAN') {
        seenSignatures.clear();
        runDomAudits();
        window.dispatchEvent(new CustomEvent(RESCAN_EVENT));
        setTimeout(() => {
          flushFindings();
          sendResponse({ ok: true });
        }, 200);
        return true;
      }
      return false;
    }
  );
})();
