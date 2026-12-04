import {
  analyzeIncomingMessage,
  analyzeMessageListener,
} from '../analyzers/origin-analyzer';
import { runPhishingGuard } from '../analyzers/phishing-guard';
import {
  auditDetectedLibraries,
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
const ROUTE_CHANGE_EVENT = '__DOM_SENTINEL_ROUTE_CHANGE__';
const MUTATION_DEBOUNCE_MS = 300;

(() => {
  const seenSignatures = new Set<string>();
  const pendingBatch: Finding[] = [];
  let flushScheduled = false;
  let pendingReset = false;
  let mutationTimer: ReturnType<typeof setTimeout> | null = null;
  let observerStarted = false;

  function getDomainLabel(): string {
    if (window.location.hostname) return window.location.hostname;
    if (window.location.protocol === 'file:') return 'local-file';
    return window.location.origin || 'unknown';
  }

  function flushFindings(): void {
    flushScheduled = false;
    if (pendingBatch.length === 0 && !pendingReset) return;

    const batch = pendingBatch.splice(0, pendingBatch.length);
    const reset = pendingReset;
    pendingReset = false;

    const payload: RuntimeMessage = {
      type: 'FINDINGS_BATCH',
      url: window.location.href,
      domain: getDomainLabel(),
      findings: batch,
      reset,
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

  function scheduleFlush(): void {
    if (flushScheduled) return;
    flushScheduled = true;
    // Flush on next microtask so synchronous findings coalesce with zero perceptible lag
    queueMicrotask(flushFindings);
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

    if (added) {
      scheduleFlush();
    }
  }

  function runDomAudits(): void {
    if (!document.documentElement) return;
    enqueueFindings(runPhishingGuard());
    enqueueFindings(scanDomForSri(document));
  }

  function performFullRescan(resetState = true): void {
    seenSignatures.clear();
    if (resetState) {
      pendingReset = true;
    }
    runDomAudits();
    window.dispatchEvent(new CustomEvent(RESCAN_EVENT));
    scheduleFlush();
  }

  function startMutationObserver(): void {
    if (observerStarted || !document.documentElement) return;
    observerStarted = true;

    const observer = new MutationObserver((mutations) => {
      let relevant = false;
      for (const mutation of mutations) {
        if (mutation.addedNodes.length > 0) {
          relevant = true;
          break;
        }
      }
      if (!relevant) return;

      if (mutationTimer !== null) {
        clearTimeout(mutationTimer);
      }
      mutationTimer = setTimeout(() => {
        mutationTimer = null;
        runDomAudits();
      }, MUTATION_DEBOUNCE_MS);
    });

    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
    });
  }

  // Listen for passive telemetry dispatched from MAIN world page-hook.ts
  window.addEventListener(TELEMETRY_EVENT, (event: Event) => {
    const detail = (event as CustomEvent<TelemetryEventDetail>).detail;
    if (!detail || typeof detail !== 'object') return;

    if (detail.kind === 'LISTENER_REGISTERED') {
      enqueueFindings(
        analyzeMessageListener({
          sourceCode: detail.sourceCode,
          stack: detail.stack,
          timestamp: detail.timestamp,
        })
      );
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
      enqueueFindings(auditDetectedLibraries(detail.libraries));
    }
  });

  // Automatically re-audit on SPA route changes (pushState / replaceState / popstate)
  window.addEventListener(ROUTE_CHANGE_EVENT, () => {
    performFullRescan(true);
  });

  // Notify MAIN world hook that ISOLATED bridge is ready to receive buffered telemetry
  window.dispatchEvent(new CustomEvent(READY_EVENT));

  // Immediate pass as soon as documentElement is available (zero delay)
  if (document.documentElement) {
    runDomAudits();
    startMutationObserver();
  }

  // Follow-up pass on DOMContentLoaded (no waiting for window.onload)
  if (document.readyState === 'loading') {
    document.addEventListener(
      'DOMContentLoaded',
      () => {
        runDomAudits();
        startMutationObserver();
        // Flush even if 0 findings so tab state is initialized immediately
        if (seenSignatures.size === 0) {
          pendingReset = true;
          scheduleFlush();
        }
      },
      { once: true }
    );
  } else if (seenSignatures.size === 0) {
    pendingReset = true;
    scheduleFlush();
  }

  // Handle manual Re-scan or service-worker tab-sync requests
  chrome.runtime.onMessage.addListener(
    (message: RuntimeMessage, _sender, sendResponse) => {
      if (message?.type === 'TRIGGER_RESCAN') {
        performFullRescan(true);
        sendResponse({ ok: true });
        return true;
      }
      return false;
    }
  );
})();
