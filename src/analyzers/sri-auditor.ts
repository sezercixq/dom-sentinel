import type { Finding, LibraryInfo } from '../types/findings';

/**
 * Explicit allowlist of dynamic third-party tag managers, analytics, payment,
 * and anti-bot scripts whose contents change frequently and cannot use static SRI hashes.
 */
export const SRI_DYNAMIC_ALLOWLIST: readonly string[] = [
  'googletagmanager.com',
  'google-analytics.com',
  'connect.facebook.net',
  'challenges.cloudflare.com',
  'js.stripe.com',
];

function isAllowlistedHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  return SRI_DYNAMIC_ALLOWLIST.some(
    (allowed) => normalized === allowed || normalized.endsWith(`.${allowed}`)
  );
}

function stableHash(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(36);
}

function parseSemver(version: string): [number, number, number] | null {
  const match = version.trim().match(/^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!match) return null;
  return [
    Number.parseInt(match[1], 10),
    Number.parseInt(match[2] ?? '0', 10),
    Number.parseInt(match[3] ?? '0', 10),
  ];
}

function isVersionLessThan(current: string, target: string): boolean {
  const a = parseSemver(current);
  const b = parseSemver(target);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i += 1) {
    if (a[i] < b[i]) return true;
    if (a[i] > b[i]) return false;
  }
  return false;
}

/**
 * Audits a single <script src="..."> or <link rel="stylesheet" href="..."> element
 * for Subresource Integrity (SRI) and crossorigin attributes.
 */
export function auditResourceElement(
  el: Element,
  pageOrigin: string = window.location.origin
): Finding | null {
  const isScript = el.tagName.toLowerCase() === 'script';
  const rawUrl = isScript ? el.getAttribute('src') : el.getAttribute('href');
  if (!rawUrl) return null;

  let resolved: URL;
  try {
    resolved = new URL(rawUrl, window.location.href);
  } catch {
    return null;
  }

  // Only audit HTTP(S) external resources
  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
    return null;
  }

  // Skip first-party same-origin assets
  if (pageOrigin !== 'null' && resolved.origin === pageOrigin) {
    return null;
  }

  // Skip known dynamic tag managers / analytics / payment SDKs
  if (isAllowlistedHost(resolved.hostname)) {
    return null;
  }

  const integrity = el.getAttribute('integrity')?.trim() ?? '';
  const crossorigin = el.getAttribute('crossorigin');
  const tagName = isScript ? 'script' : 'link[rel="stylesheet"]';
  const cleanUrl = `${resolved.origin}${resolved.pathname}`;
  const evidence = el.outerHTML.slice(0, 350);

  if (!integrity) {
    return {
      id: `sri-missing-${stableHash(cleanUrl)}`,
      category: 'SUPPLY_CHAIN',
      severity: 'MEDIUM',
      title: `Third-Party ${isScript ? 'Script' : 'Stylesheet'} Missing SRI Integrity Attribute`,
      description: `External ${tagName} loaded from "${resolved.hostname}" does not declare a Subresource Integrity (integrity) hash. If the upstream CDN or third-party host is compromised, arbitrary malicious code could execute in the page context.`,
      evidence,
      location: cleanUrl,
      remediation:
        'Pin the third-party asset to an exact immutable version and add integrity="sha384-..." along with crossorigin="anonymous" to the element, or self-host the library.',
      timestamp: Date.now(),
    };
  }

  if (crossorigin === null) {
    return {
      id: `sri-no-cors-${stableHash(cleanUrl)}`,
      category: 'SUPPLY_CHAIN',
      severity: 'MEDIUM',
      title: `SRI-Protected ${isScript ? 'Script' : 'Stylesheet'} Missing crossorigin Attribute`,
      description: `External ${tagName} from "${resolved.hostname}" defines an integrity attribute without crossorigin="anonymous". Browsers require CORS verification to enforce Subresource Integrity on cross-origin resources.`,
      evidence,
      location: cleanUrl,
      remediation:
        'Add crossorigin="anonymous" alongside the integrity attribute and ensure the CDN responds with Access-Control-Allow-Origin headers.',
      timestamp: Date.now(),
    };
  }

  return null;
}

/**
 * Scans all currently mounted external scripts and stylesheets in the DOM.
 */
export function scanDomForSri(root: Document | Element = document): Finding[] {
  const findings: Finding[] = [];
  const elements = root.querySelectorAll(
    'script[src], link[rel="stylesheet"][href]'
  );
  elements.forEach((el) => {
    const finding = auditResourceElement(el);
    if (finding) {
      findings.push(finding);
    }
  });
  return findings;
}

/**
 * Evaluates detected client-side library versions (typically reported from the
 * MAIN world via page-hook.ts) against known vulnerable / EOL baselines.
 */
export function auditDetectedLibraries(libraries: LibraryInfo[]): Finding[] {
  const findings: Finding[] = [];
  const now = Date.now();

  for (const lib of libraries) {
    if (!lib.version) continue;

    if (lib.name === 'jQuery' && isVersionLessThan(lib.version, '3.5.0')) {
      findings.push({
        id: `lib-jquery-${stableHash(lib.version)}`,
        category: 'SUPPLY_CHAIN',
        severity: 'HIGH',
        title: `Outdated jQuery v${lib.version} Detected (< 3.5.0)`,
        description: `The page exposes jQuery ${lib.version} at ${lib.globalPath}. Versions prior to 3.5.0 are affected by known DOM XSS vulnerabilities (CVE-2020-11022, CVE-2020-11023) when passing untrusted HTML to DOM manipulation methods.`,
        evidence: `${lib.globalPath} === "${lib.version}"`,
        location: lib.globalPath,
        remediation:
          'Upgrade jQuery to 3.7.x or the latest 3.5.0+ release and audit calls to .html(), .append(), and $() with untrusted input.',
        timestamp: now,
      });
      continue;
    }

    if (lib.name === 'AngularJS' && isVersionLessThan(lib.version, '2.0.0')) {
      findings.push({
        id: `lib-angularjs-${stableHash(lib.version)}`,
        category: 'SUPPLY_CHAIN',
        severity: 'HIGH',
        title: `End-of-Life AngularJS v${lib.version} Detected`,
        description: `The page exposes legacy AngularJS ${lib.version} at ${lib.globalPath}. AngularJS 1.x reached End-of-Life and no longer receives security patches for template injection or XSS issues.`,
        evidence: `${lib.globalPath} === "${lib.version}"`,
        location: lib.globalPath,
        remediation:
          'Migrate to a supported modern framework (Angular 17+, React, or Vue 3) or apply strict CSP and template sanitization controls.',
        timestamp: now,
      });
      continue;
    }

    if (lib.name === 'Bootstrap' && isVersionLessThan(lib.version, '4.3.1')) {
      findings.push({
        id: `lib-bootstrap-${stableHash(lib.version)}`,
        category: 'SUPPLY_CHAIN',
        severity: 'MEDIUM',
        title: `Outdated Bootstrap v${lib.version} Detected (< 4.3.1)`,
        description: `Bootstrap ${lib.version} was detected at ${lib.globalPath}. Versions prior to 4.3.1 contain known XSS vulnerabilities in tooltip/popover data-template handling (CVE-2019-8331).`,
        evidence: `${lib.globalPath} === "${lib.version}"`,
        location: lib.globalPath,
        remediation:
          'Upgrade Bootstrap to 5.x (or at minimum 4.6.x) and ensure HTML sanitization is enabled for dynamic tooltip/popover content.',
        timestamp: now,
      });
      continue;
    }

    if (lib.name === 'Vue' && isVersionLessThan(lib.version, '2.7.0')) {
      findings.push({
        id: `lib-vue-${stableHash(lib.version)}`,
        category: 'SUPPLY_CHAIN',
        severity: 'MEDIUM',
        title: `Legacy Vue v${lib.version} Detected (< 2.7.0)`,
        description: `Vue ${lib.version} was detected at ${lib.globalPath}. Legacy Vue 2.x releases prior to 2.7 have reached End-of-Life.`,
        evidence: `${lib.globalPath} === "${lib.version}"`,
        location: lib.globalPath,
        remediation:
          'Upgrade to Vue 3.x to stay on a security-supported release branch.',
        timestamp: now,
      });
      continue;
    }

    findings.push({
      id: `lib-info-${stableHash(`${lib.name}-${lib.version}`)}`,
      category: 'SUPPLY_CHAIN',
      severity: 'INFO',
      title: `Client Library Inventory: ${lib.name} v${lib.version}`,
      description: `Detected exposed global library ${lib.name} (${lib.version}) via ${lib.globalPath}. Recorded for supply-chain inventory and patch tracking.`,
      evidence: `${lib.globalPath} === "${lib.version}"`,
      location: lib.globalPath,
      remediation:
        'Keep third-party libraries updated to their latest supported versions and avoid unnecessary global exposure when bundling.',
      timestamp: now,
    });
  }

  return findings;
}

/**
 * Observes dynamically injected <script> and <link rel="stylesheet"> elements
 * and invokes `onFindings` when new SRI issues are detected.
 */
export function observeDynamicSri(
  onFindings: (findings: Finding[]) => void
): MutationObserver {
  const observer = new MutationObserver((mutations) => {
    const discovered: Finding[] = [];

    for (const mutation of mutations) {
      mutation.addedNodes.forEach((node) => {
        if (!(node instanceof Element)) return;

        if (
          node.matches('script[src], link[rel="stylesheet"][href]')
        ) {
          const finding = auditResourceElement(node);
          if (finding) discovered.push(finding);
        }

        if (node.childElementCount > 0) {
          discovered.push(...scanDomForSri(node));
        }
      });
    }

    if (discovered.length > 0) {
      onFindings(discovered);
    }
  });

  if (document.documentElement) {
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
    });
  }

  return observer;
}
