import type { LibraryInfo, TelemetryEventDetail } from '../types/findings';

const TELEMETRY_EVENT = '__DOM_SENTINEL_TELEMETRY__';
const READY_EVENT = '__DOM_SENTINEL_READY__';
const RESCAN_EVENT = '__DOM_SENTINEL_RESCAN__';
const ROUTE_CHANGE_EVENT = '__DOM_SENTINEL_ROUTE_CHANGE__';
const MAX_SOURCE_LENGTH = 2000;
const MAX_PREVIEW_LENGTH = 200;
const MAX_BUFFER_SIZE = 200;

declare global {
  interface Window {
    __DOM_SENTINEL_HOOKED__?: boolean;
  }
}

(() => {
  if (window.__DOM_SENTINEL_HOOKED__) return;
  window.__DOM_SENTINEL_HOOKED__ = true;

  const telemetryBuffer: TelemetryEventDetail[] = [];
  let lastUrl = window.location.href;

  const originalAddEventListener = window.addEventListener;
  const originalFnToString = Function.prototype.toString;
  const originalPushState = history.pushState;
  const originalReplaceState = history.replaceState;
  const maskedFunctions = new WeakMap<Function, string>();

  function emitTelemetry(detail: TelemetryEventDetail, buffer = true): void {
    if (buffer) {
      if (telemetryBuffer.length >= MAX_BUFFER_SIZE) {
        telemetryBuffer.shift();
      }
      telemetryBuffer.push(detail);
    }

    try {
      window.dispatchEvent(
        new CustomEvent<TelemetryEventDetail>(TELEMETRY_EVENT, { detail })
      );
    } catch {
      // Fail silently to remain strictly non-intrusive
    }
  }

  function notifyRouteChange(): void {
    const currentUrl = window.location.href;
    if (currentUrl === lastUrl) return;
    lastUrl = currentUrl;
    try {
      window.dispatchEvent(
        new CustomEvent(ROUTE_CHANGE_EVENT, {
          detail: { url: currentUrl, timestamp: Date.now() },
        })
      );
    } catch {
      // Ignore dispatch errors
    }
  }

  function sanitizeMessagePreview(data: unknown): string {
    try {
      if (data === null) return 'null';
      if (data === undefined) return 'undefined';
      if (typeof data === 'string') {
        return data.length > MAX_PREVIEW_LENGTH
          ? `${data.slice(0, MAX_PREVIEW_LENGTH)}…`
          : data;
      }
      if (typeof data === 'number' || typeof data === 'boolean') {
        return String(data);
      }
      if (Array.isArray(data)) {
        return `Array(${data.length})`;
      }
      if (typeof data === 'object') {
        const keys = Object.keys(data as Record<string, unknown>);
        const preview = `{ keys: [${keys.slice(0, 12).join(', ')}]${keys.length > 12 ? ', …' : ''} }`;
        return preview.slice(0, MAX_PREVIEW_LENGTH);
      }
      return typeof data;
    } catch {
      return '[unreadable payload]';
    }
  }

  function collectGlobalLibraries(): LibraryInfo[] {
    const win = window as unknown as Record<string, unknown>;
    const detected: LibraryInfo[] = [];

    try {
      const jq = (win.jQuery ?? win.$) as
        | { fn?: { jquery?: string } }
        | undefined;
      if (jq?.fn?.jquery && typeof jq.fn.jquery === 'string') {
        detected.push({
          name: 'jQuery',
          version: jq.fn.jquery,
          globalPath: win.jQuery ? 'window.jQuery.fn.jquery' : 'window.$.fn.jquery',
        });
      }
    } catch {
      // Ignore getter errors
    }

    try {
      const angular = win.angular as { version?: { full?: string } } | undefined;
      if (angular?.version?.full && typeof angular.version.full === 'string') {
        detected.push({
          name: 'AngularJS',
          version: angular.version.full,
          globalPath: 'window.angular.version.full',
        });
      }
    } catch {
      // Ignore getter errors
    }

    try {
      const vue = win.Vue as { version?: string } | undefined;
      if (vue?.version && typeof vue.version === 'string') {
        detected.push({
          name: 'Vue',
          version: vue.version,
          globalPath: 'window.Vue.version',
        });
      }
    } catch {
      // Ignore getter errors
    }

    try {
      const bs = win.bootstrap as
        | { Tooltip?: { VERSION?: string }; Alert?: { VERSION?: string } }
        | undefined;
      const bsVersion = bs?.Tooltip?.VERSION ?? bs?.Alert?.VERSION;
      if (bsVersion && typeof bsVersion === 'string') {
        detected.push({
          name: 'Bootstrap',
          version: bsVersion,
          globalPath: 'window.bootstrap.Tooltip.VERSION',
        });
      }
    } catch {
      // Ignore getter errors
    }

    try {
      const react = win.React as { version?: string } | undefined;
      if (react?.version && typeof react.version === 'string') {
        detected.push({
          name: 'React',
          version: react.version,
          globalPath: 'window.React.version',
        });
      }
    } catch {
      // Ignore getter errors
    }

    return detected;
  }

  function emitLibrarySnapshot(): void {
    const libraries = collectGlobalLibraries();
    if (libraries.length > 0) {
      emitTelemetry(
        {
          kind: 'LIBRARY_SNAPSHOT',
          libraries,
          timestamp: Date.now(),
        },
        false
      );
    }
  }

  // Safely wrap window.addEventListener to observe 'message' listener registration
  const wrappedAddEventListener: typeof window.addEventListener = function (
    this: Window,
    type: string,
    listener: EventListenerOrEventListenerObject | null,
    options?: boolean | AddEventListenerOptions
  ) {
    if (type === 'message' && listener) {
      try {
        let sourceCode = '';
        if (typeof listener === 'function') {
          sourceCode = originalFnToString.call(listener);
        } else if (
          typeof listener === 'object' &&
          typeof listener.handleEvent === 'function'
        ) {
          sourceCode = originalFnToString.call(listener.handleEvent);
        }

        if (sourceCode) {
          emitTelemetry({
            kind: 'LISTENER_REGISTERED',
            sourceCode: sourceCode.slice(0, MAX_SOURCE_LENGTH),
            stack: new Error().stack ?? '',
            timestamp: Date.now(),
          });
        }
      } catch {
        // Never interfere with page listener registration
      }
    }

    return originalAddEventListener.call(
      this,
      type,
      listener as EventListenerOrEventListenerObject,
      options
    );
  };

  // Hook SPA History API navigations (pushState / replaceState)
  const wrappedPushState: typeof history.pushState = function (
    this: History,
    ...args: Parameters<typeof history.pushState>
  ) {
    const result = originalPushState.apply(this, args);
    notifyRouteChange();
    return result;
  };

  const wrappedReplaceState: typeof history.replaceState = function (
    this: History,
    ...args: Parameters<typeof history.replaceState>
  ) {
    const result = originalReplaceState.apply(this, args);
    notifyRouteChange();
    return result;
  };

  // Preserve native toString() output for wrapped functions so page scripts do not break
  try {
    maskedFunctions.set(
      wrappedAddEventListener,
      originalFnToString.call(originalAddEventListener)
    );
    maskedFunctions.set(
      wrappedPushState,
      originalFnToString.call(originalPushState)
    );
    maskedFunctions.set(
      wrappedReplaceState,
      originalFnToString.call(originalReplaceState)
    );

    const wrappedFnToString = function (this: Function): string {
      if (maskedFunctions.has(this)) {
        return maskedFunctions.get(this)!;
      }
      return originalFnToString.call(this);
    };

    maskedFunctions.set(
      wrappedFnToString,
      originalFnToString.call(originalFnToString)
    );

    Object.defineProperty(Function.prototype, 'toString', {
      value: wrappedFnToString,
      writable: true,
      configurable: true,
    });
  } catch {
    // Ignore if environment freezes Function.prototype
  }

  try {
    Object.defineProperty(window, 'addEventListener', {
      value: wrappedAddEventListener,
      writable: true,
      configurable: true,
    });
  } catch {
    // Ignore if addEventListener is non-configurable
  }

  try {
    history.pushState = wrappedPushState;
    history.replaceState = wrappedReplaceState;
  } catch {
    // Ignore if history methods are frozen
  }

  // Passively observe SPA browser back/forward navigations
  originalAddEventListener.call(window, 'popstate', notifyRouteChange, {
    passive: true,
  });

  // Passively observe incoming MessageEvents using the original unwrapped addEventListener
  originalAddEventListener.call(
    window,
    'message',
    (event: Event) => {
      const msgEvent = event as MessageEvent;
      emitTelemetry({
        kind: 'MESSAGE_RECEIVED',
        origin: msgEvent.origin || 'unknown',
        dataType: typeof msgEvent.data,
        preview: sanitizeMessagePreview(msgEvent.data),
        timestamp: Date.now(),
      });
    },
    { capture: true, passive: true }
  );

  // Replay buffered telemetry when ISOLATED bridge connects or requests a rescan
  originalAddEventListener.call(window, READY_EVENT, () => {
    for (const item of telemetryBuffer) {
      emitTelemetry(item, false);
    }
    emitLibrarySnapshot();
  });

  originalAddEventListener.call(window, RESCAN_EVENT, () => {
    for (const item of telemetryBuffer) {
      emitTelemetry(item, false);
    }
    emitLibrarySnapshot();
  });

  // Snapshot exposed global libraries immediately once DOM is parsed
  if (document.readyState !== 'loading') {
    emitLibrarySnapshot();
  } else {
    originalAddEventListener.call(
      window,
      'DOMContentLoaded',
      () => {
        emitLibrarySnapshot();
      },
      { once: true }
    );
  }
})();
