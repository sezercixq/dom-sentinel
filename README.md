# DOMSentinel — Client-Side Runtime & Supply-Chain Security Auditor

<div align="center">
  <img src="assets/preview.png" alt="DOMSentinel Preview" width="420" />
</div>

**DOMSentinel** is a strictly passive, read-only Chrome Manifest V3 security auditing extension built for developers, AppSec engineers, and security auditors. It automatically inspects live pages and single-page applications (SPAs) for `postMessage` origin-validation flaws, dangerous DOM sink exposure, third-party Subresource Integrity (SRI) gaps, outdated client-side libraries, and phishing indicators.

---

## Key Capabilities

- **Instant Auto-Scan & SPA Route Detection (`v1.1.0`)**
  - Runs immediately as soon as `document.documentElement` is available (zero `window.onload` delay), followed by a `DOMContentLoaded` pass and a debounced `MutationObserver` (300ms) for dynamically injected scripts and forms.
  - Hooks `history.pushState`, `history.replaceState`, and `popstate` in the `MAIN` world to automatically re-audit on SPA client-side route transitions without manual re-scans.
  - Synchronizes active tab state via `chrome.tabs.onActivated` and `chrome.tabs.onUpdated` so the badge and popup are always live and up to date.
- **Runtime & `postMessage` Hygiene (`origin-analyzer.ts`)**
  - Passively hooks `window.addEventListener('message', ...)` at `document_start` in the page's `MAIN` world.
  - Flags handlers missing `event.origin` checks (`HIGH` when paired with dangerous sinks such as `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, `new Function`, `document.write`, or `location.href =`; `MEDIUM` otherwise).
  - Flags bypassable substring origin checks such as `.origin.indexOf()` and `.origin.includes()` (`MEDIUM`).
  - Records cross-origin `MessageEvent` metadata (`origin`, `dataType`, sanitized preview) for audit visibility.
- **Supply-Chain & SRI Auditing (`sri-auditor.ts`)**
  - Audits `<script src>` and `<link rel="stylesheet" href>` elements on initial load and via `MutationObserver`.
  - Flags external third-party static libraries missing `integrity` or `crossorigin` attributes (`MEDIUM`).
  - Inspects exposed global library versions (`jQuery`, `AngularJS`, `Vue`, `Bootstrap`, `React`) and flags known vulnerable/EOL branches (e.g., `jQuery < 3.5.0` as `HIGH`).
- **Phishing Guard (`phishing-guard.ts`)**
  - Detects Punycode (`xn--`) IDN hostnames and decodes them to highlight potential homograph spoofing (`HIGH`).
  - Detects `<form>` elements containing `<input type="password">` that submit to a different registrable domain (`CRITICAL`).
  - Detects mixed-content form submissions (`HTTPS` page submitting to `HTTP`, `HIGH`).
- **Streamlined UI & One-Click Reporting (`v1.1.0`)**
  - Compact `420px` dark dashboard with live `Auto-Scan Active` indicator, Hide/Show Low & Info toggle, category + severity filter chips, instant keyword/URL/sink search, and collapsible cards with tabbed **Evidence** (1-click Copy) and **Remediation** views.
  - Export or copy the full per-tab audit report in **Markdown (`.md`)** or **JSON (`.json`)**.

---

## Architecture

```mermaid
flowchart LR
    subgraph Page["Inspected Web Page"]
        MAIN["page-hook.ts\n(MV3 world: MAIN, document_start)\n• Wraps addEventListener('message')\n• Hooks pushState / replaceState / popstate\n• Observes incoming MessageEvents\n• Snapshots window library versions"]
        ISOLATED["bridge.ts\n(MV3 world: ISOLATED, document_start)\n• Immediate DOM scan + 300ms MutationObserver\n• Auto re-audit on SPA route changes\n• origin-analyzer, sri-auditor, phishing-guard\n• Deduplication & microtask batching"]
        MAIN -- "CustomEvents\n__DOM_SENTINEL_TELEMETRY__\n__DOM_SENTINEL_ROUTE_CHANGE__" --> ISOLATED
    end

    subgraph Extension["Chrome Extension Runtime"]
        SW["service-worker.ts\n• Per-tab state in chrome.storage.session\n• Badge count & severity color\n• Active tab sync & auto-cleanup"]
        POPUP["Streamlined React + Tailwind Popup\n• Auto-Scan Active top bar + Low/Info toggle\n• Category tabs, severity chips & search\n• Collapsible FindingCards (Evidence / Fix)\n• ExportModal (.md / .json)"]
    end

    ISOLATED -- "chrome.runtime.sendMessage\n(FINDINGS_BATCH)" --> SW
    SW <--> POPUP
```

---

## Security Design Philosophy

1. **Strictly Passive & Non-Intrusive:** DOMSentinel never injects exploit payloads, never replays or fuzzes `postMessage` channels, never modifies DOM state, and never exfiltrates page data to external servers. All findings remain local in `chrome.storage.session` (with fallback to `chrome.storage.local`) and are automatically cleared when a tab navigates or closes.
2. **MV3 `MAIN` vs. `ISOLATED` World Separation:**
   - Only the minimal telemetry collector (`src/content/page-hook.ts`) runs in `"world": "MAIN"`, where it wraps `window.addEventListener` and History API methods (while preserving native `Function.prototype.toString()` behavior so page scripts do not break) and forwards metadata over `CustomEvent`s.
   - All security analysis, DOM scanning, deduplication, and `chrome.runtime` messaging run safely inside `"world": "ISOLATED"` (`src/content/bridge.ts`), preventing untrusted page scripts from accessing extension APIs.
3. **Low False-Positive Allowlisting:** Dynamic tag managers, analytics, payment SDKs, and anti-bot scripts cannot use static SRI hashes because their contents rotate frequently. `sri-auditor.ts` explicitly excludes first-party same-origin resources and known dynamic hosts (`googletagmanager.com`, `google-analytics.com`, `connect.facebook.net`, `challenges.cloudflare.com`, `js.stripe.com`) so findings stay high-signal.

---

## Installation & Build Instructions

### Quick Install (Pre-built Release)
1. Download the latest `dom-sentinel-v*.zip` from [GitHub Releases](https://github.com/sezercixq/dom-sentinel/releases).
2. Extract the archive to a local folder (`manifest.json` is at the archive root).
3. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the extracted folder.

### Build from Source

```bash
npm install
npm run build
```

This runs strict TypeScript type-checking (`tsc --noEmit`) and bundles the complete Manifest V3 extension into `dist/`. Load `dist/` via **Load unpacked** in `chrome://extensions`.

---

## Testing with `test-lab/vulnerable-sample.html`

A safe, self-contained HTML fixture is included at `test-lab/vulnerable-sample.html`:

1. Serve `test-lab/` locally (e.g., `npx serve test-lab`) or open `test-lab/vulnerable-sample.html` directly in Chrome (with *Allow access to file URLs* enabled).
2. Observe the **DOMSentinel** toolbar badge immediately light up red (`#EF4444`) with the finding count.
3. Click the extension icon to inspect all 5 detected findings across every module (`CRITICAL` cross-origin password form, `HIGH` unvalidated `postMessage` + `innerHTML` sink, `HIGH` outdated jQuery `v3.4.1`, `MEDIUM` weak `.origin.includes()` check, and `MEDIUM` third-party script missing SRI).
4. Click the **Export** icon in the top bar to copy or download the Markdown or JSON report.

---

## License

Released under the [MIT License](https://opensource.org/licenses/MIT).
