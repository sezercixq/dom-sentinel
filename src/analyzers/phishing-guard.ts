import type { Finding } from '../types/findings';

const MULTI_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'com.cn',
  'com.mx',
  'co.in',
  'co.nz',
  'co.za',
]);

function stableHash(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(36);
}

/**
 * Minimal RFC 3492 Punycode decoder for displaying Unicode equivalents of xn-- labels.
 */
function decodePunycodeLabel(input: string): string {
  if (!input.toLowerCase().startsWith('xn--')) return input;
  const encoded = input.slice(4).toLowerCase();
  const base = 36;
  const tMin = 1;
  const tMax = 26;
  const skew = 38;
  const damp = 700;
  const initialBias = 72;
  const initialN = 128;

  const output: number[] = [];
  let basicEnd = encoded.lastIndexOf('-');
  if (basicEnd < 0) basicEnd = 0;

  for (let j = 0; j < basicEnd; j += 1) {
    output.push(encoded.charCodeAt(j));
  }

  let n = initialN;
  let i = 0;
  let bias = initialBias;
  let idx = basicEnd > 0 ? basicEnd + 1 : 0;

  const adapt = (delta: number, numPoints: number, firstTime: boolean): number => {
    let d = firstTime ? Math.floor(delta / damp) : delta >> 1;
    d += Math.floor(d / numPoints);
    let k = 0;
    while (d > ((base - tMin) * tMax) >> 1) {
      d = Math.floor(d / (base - tMin));
      k += base;
    }
    return k + Math.floor(((base - tMin + 1) * d) / (d + skew));
  };

  while (idx < encoded.length) {
    const oldI = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (idx >= encoded.length) return input;
      const cp = encoded.charCodeAt(idx++);
      const digit =
        cp - 48 < 10
          ? cp - 22
          : cp - 65 < 26
            ? cp - 65
            : cp - 97 < 26
              ? cp - 97
              : base;
      if (digit >= base) return input;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }

    const outLen = output.length + 1;
    bias = adapt(i - oldI, outLen, oldI === 0);
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i, 0, n);
    i += 1;
  }

  try {
    return String.fromCodePoint(...output);
  } catch {
    return input;
  }
}

export function decodeIdnHostname(hostname: string): string {
  return hostname
    .split('.')
    .map((label) => decodePunycodeLabel(label))
    .join('.');
}

export function getRegistrableDomain(hostname: string): string {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (!host || host === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return host;
  }
  const parts = host.split('.');
  if (parts.length <= 2) return host;

  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

/**
 * Checks the current page hostname for Punycode (IDN homograph risk).
 */
export function auditPunycodeDomain(
  hostname: string = window.location.hostname
): Finding | null {
  if (!hostname) return null;

  const labels = hostname.toLowerCase().split('.');
  const hasPunycode = labels.some((label) => label.startsWith('xn--'));
  if (!hasPunycode) return null;

  const decoded = decodeIdnHostname(hostname);
  return {
    id: `phish-punycode-${stableHash(hostname)}`,
    category: 'PHISHING_GUARD',
    severity: 'HIGH',
    title: 'Punycode / IDN Homograph Domain Detected',
    description: `The current hostname "${hostname}" uses Punycode (xn--) encoding (decoded: "${decoded}"). Attackers frequently abuse Internationalized Domain Names (IDNs) with visually similar Unicode characters to impersonate trusted brands.`,
    evidence: `Raw hostname: ${hostname}\nDecoded IDN:  ${decoded}`,
    location: hostname,
    remediation:
      'Verify the exact ASCII Punycode domain and TLS certificate owner before entering credentials or sensitive information.',
    timestamp: Date.now(),
  };
}

/**
 * Audits all <form> elements for cross-origin credential submission
 * and mixed-content (HTTPS -> HTTP) form actions.
 */
export function auditFormsForPhishing(root: Document | Element = document): Finding[] {
  const findings: Finding[] = [];
  const currentUrl = window.location.href;
  const currentProtocol = window.location.protocol;
  const currentHost = window.location.hostname.toLowerCase();
  const currentRegistrable = getRegistrableDomain(currentHost);

  const forms = root.querySelectorAll('form');
  forms.forEach((form, index) => {
    const rawAction = form.getAttribute('action')?.trim();
    let actionUrl: URL;
    try {
      actionUrl = new URL(rawAction || currentUrl, currentUrl);
    } catch {
      return;
    }

    const actionHost = actionUrl.hostname.toLowerCase();
    const actionRegistrable = getRegistrableDomain(actionHost);
    const hasPasswordInput = form.querySelector('input[type="password"]') !== null;
    const formDescriptor = form.id
      ? `form#${form.id}`
      : form.name
        ? `form[name="${form.name}"]`
        : `form:nth-of-type(${index + 1})`;
    const evidence = `<form action="${actionUrl.href}" method="${(form.getAttribute('method') || 'GET').toUpperCase()}"> (${formDescriptor})`;

    // 1. Cross-origin password form submission
    if (
      hasPasswordInput &&
      actionHost &&
      actionRegistrable !== currentRegistrable
    ) {
      findings.push({
        id: `phish-xorigin-pwd-${stableHash(actionUrl.href + formDescriptor)}`,
        category: 'PHISHING_GUARD',
        severity: 'CRITICAL',
        title: 'Cross-Origin Password Form Submission Detected',
        description: `A form containing a password input submits credentials to a different registrable domain ("${actionHost}" vs current host "${currentHost || 'local-file'}"). Cross-domain credential posting is a primary indicator of credential-harvesting phishing pages or compromised forms.`,
        evidence,
        location: actionUrl.href,
        remediation:
          'Verify that the form action host is an authorized identity provider. Never submit credentials to unrecognized third-party domains, and enforce strict form-action directives in Content-Security-Policy (CSP).',
        timestamp: Date.now(),
      });
    }

    // 2. Mixed-content form submission (HTTPS page submitting to HTTP)
    if (currentProtocol === 'https:' && actionUrl.protocol === 'http:') {
      findings.push({
        id: `phish-mixed-form-${stableHash(actionUrl.href + formDescriptor)}`,
        category: 'PHISHING_GUARD',
        severity: 'HIGH',
        title: 'Mixed-Content Insecure Form Submission (HTTPS → HTTP)',
        description: `An HTTPS page contains a form submitting data over unencrypted HTTP ("${actionUrl.href}"). Form fields transmitted over plaintext HTTP can be intercepted or modified by network attackers.`,
        evidence,
        location: actionUrl.href,
        remediation:
          'Update the form action URL to use HTTPS and deploy the upgrade-insecure-requests and form-action https: Content-Security-Policy directives.',
        timestamp: Date.now(),
      });
    }
  });

  return findings;
}

/**
 * Runs all Phishing Guard checks on the current document.
 */
export function runPhishingGuard(): Finding[] {
  const findings: Finding[] = [];
  const punycodeFinding = auditPunycodeDomain();
  if (punycodeFinding) {
    findings.push(punycodeFinding);
  }
  findings.push(...auditFormsForPhishing(document));
  return findings;
}
