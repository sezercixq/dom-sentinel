# DOMSentinel — Client-Side Runtime & Supply-Chain Security Auditor

**DOMSentinel** is a strictly passive, read-only Chrome Manifest V3 security auditing extension built for developers, AppSec engineers, and security auditors. It inspects live pages for `postMessage` origin-validation flaws, dangerous DOM sink exposure, third-party Subresource Integrity (SRI) gaps, outdated client-side libraries, and phishing indicators.

---

## Key Capabilities

- **Runtime & `postMessage` Hygiene (`origin-analyzer.ts`)**
  - Passively hooks `window.addEventListener('message', ...)` at `document_start` in the page's `MAIN` world.
  - Flags handlers missing `event.origin` checks (`HIGH` when paired with dangerous sinks such as `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, `new Function`, `document.write`, or `location.href =`; `MEDIUM` otherwise).
  - Flags bypassable substring origin checks such as `.origin.indexOf()` and `.origin.includes()` (`MEDIUM`).
  - Records cross-origin `MessageEvent` metadata (`origin`, `dataType`, sanitized preview) for audit visibility.
- **Supply-Chain & SRI Auditing (`sri-auditor.ts`)**
  - Audits `<script src>` and `<link rel="stylesheet" href>` elements at `DOMContentLoaded` and via `MutationObserver` for dynamically injected tags.
  - Flags external third-party static libraries missing `integrity` or `crossorigin` attributes (`MEDIUM`).
  - Inspects exposed global library versions (`jQuery`, `AngularJS`, `Vue`, `Bootstrap`, `React`) and flags known vulnerable/EOL branches (e.g., `jQuery < 3.5.0` as `HIGH`).
- **Phishing Guard (`phishing-guard.ts`)**
  - Detects Punycode (`xn--`) IDN hostnames and decodes them to highlight potential homograph spoofing (`HIGH`).
  - Detects `<form>` elements containing `<input type="password">` that submit to a different registrable domain (`CRITICAL`).
  - Detects mixed-content form submissions (`HTTPS` page submitting to `HTTP`, `HIGH`).
- **One-Click Reporting (`report-exporter.ts`)**
  - Export or copy the full per-tab audit report in **Markdown (`.md`)** (ready for GitHub issues or pentest reports) or **JSON (`.json`)**.

---

## Architecture

```mermaid
flowchart LR
    subgraph Page["Inspected Web Page"]
        MAIN["page-hook.ts\n(MV3 world: MAIN, document_start)\n• Wraps addEventListener('message')\n• Observes incoming MessageEvents\n• Snapshots window library versions"]
        ISOLATED["bridge.ts\n(MV3 world: ISOLATED, document_start)\n• origin-analyzer.ts\n• sri-auditor.ts (DOM + MutationObserver)\n• phishing-guard.ts\n• Deduplication & batching"]
        MAIN -- "CustomEvent\n__DOM_SENTINEL_TELEMETRY__" --> ISOLATED
    end

    subgraph Extension["Chrome Extension Runtime"]
        SW["service-worker.ts\n• Per-tab state in chrome.storage.session\n• Badge count & severity color\n• Auto-cleanup on navigation/close"]
        POPUP["React + Tailwind Popup UI\n• SummaryHeader & severity pills\n• Category filter tabs\n• Expandable FindingCards\n• ExportModal (.md / .json)"]
    end

    ISOLATED -- "chrome.runtime.sendMessage\n(FINDINGS_BATCH)" --> SW
    SW <--> POPUP
```

---

## Security Design Philosophy

1. **Strictly Passive & Non-Intrusive:** DOMSentinel never injects exploit payloads, never replays or fuzzes `postMessage` channels, never modifies DOM state, and never exfiltrates page data to external servers. All findings remain local in `chrome.storage.session` (with fallback to `chrome.storage.local`) and are automatically cleared when a tab navigates or closes.
2. **MV3 `MAIN` vs. `ISOLATED` World Separation:**
   - Only the minimal telemetry collector (`src/content/page-hook.ts`) runs in `"world": "MAIN"`, where it wraps `window.addEventListener` (while preserving native `Function.prototype.toString()` behavior so page scripts do not break) and forwards metadata over a `CustomEvent`.
   - All security analysis, DOM scanning, deduplication, and `chrome.runtime` messaging run safely inside `"world": "ISOLATED"` (`src/content/bridge.ts`), preventing untrusted page scripts from accessing extension APIs.
3. **Low False-Positive Allowlisting:** Dynamic tag managers, analytics, payment SDKs, and anti-bot scripts cannot use static SRI hashes because their contents rotate frequently. `sri-auditor.ts` explicitly excludes first-party same-origin resources and known dynamic hosts (`googletagmanager.com`, `google-analytics.com`, `connect.facebook.net`, `challenges.cloudflare.com`, `js.stripe.com`) so findings stay high-signal.

---

## Installation & Build Instructions

### Prerequisites
- Node.js 18+ and npm

### Build from Source

```bash
npm install
npm run build
```

This runs strict TypeScript type-checking (`tsc --noEmit`) and bundles the complete Manifest V3 extension into `dist/`.

### Load into Chrome

1. Open `chrome://extensions` in Google Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the generated `dist/` directory.
4. *(Optional, for local `file://` test lab files)* Click **Details** on DOMSentinel and enable **Allow access to file URLs**.

---

## Testing with `test-lab/vulnerable-sample.html`

A safe, self-contained HTML fixture is included at `test-lab/vulnerable-sample.html`:

1. Either serve the repository locally (e.g., `npx serve test-lab`) or open `test-lab/vulnerable-sample.html` directly in Chrome (with *Allow access to file URLs* enabled).
2. Observe the **DOMSentinel** toolbar badge turn red (`#EF4444`) with the finding count.
3. Click the extension icon to verify all modules:
   - **CRITICAL:** Cross-Origin Password Form Submission (`https://external-auth-example.invalid/login`)
   - **HIGH:** Unvalidated `postMessage` Handler with Dangerous Sink (`innerHTML`)
   - **HIGH:** Outdated jQuery `v3.4.1` Detected (`< 3.5.0`)
   - **MEDIUM:** Weak Substring Origin Validation (`.origin.includes()`)
   - **MEDIUM:** Third-Party Script Missing SRI Integrity Attribute (`cdn.jsdelivr.net`)
4. Click the **Export** icon in the header to copy or download the Markdown or JSON report.

---

## License

Released under the [MIT License](https://opensource.org/licenses/MIT).
