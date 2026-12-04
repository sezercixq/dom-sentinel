import type { Finding } from '../types/findings';

export interface ListenerTelemetry {
  sourceCode: string;
  stack: string;
  timestamp: number;
}

export interface IncomingMessageTelemetry {
  origin: string;
  dataType: string;
  preview: string;
  timestamp: number;
}

const ORIGIN_CHECK_PATTERNS: RegExp[] = [
  /\b(?:event|e|evt|ev|msg|message|[a-zA-Z_$][\w$]*)\s*\.\s*origin\b/,
  /\borigin\s*(?:===|!==|==|!=)/,
  /(?:===|!==|==|!=)\s*origin\b/,
  /\{\s*[^}]*\borigin\b[^}]*\}\s*=/,
];

const WEAK_ORIGIN_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /\.origin\s*\.\s*indexOf\s*\(/, label: '.origin.indexOf()' },
  { pattern: /\.origin\s*\.\s*includes\s*\(/, label: '.origin.includes()' },
  { pattern: /\.origin\s*\.\s*startsWith\s*\(/, label: '.origin.startsWith()' },
  { pattern: /\.origin\s*\.\s*endsWith\s*\(/, label: '.origin.endsWith()' },
  { pattern: /\.origin\s*\.\s*search\s*\(/, label: '.origin.search()' },
  { pattern: /\.origin\s*\.\s*match\s*\(/, label: '.origin.match()' },
  { pattern: /\borigin\s*\.\s*indexOf\s*\(/, label: 'origin.indexOf()' },
  { pattern: /\borigin\s*\.\s*includes\s*\(/, label: 'origin.includes()' },
];

const DANGEROUS_SINKS: { pattern: RegExp; name: string }[] = [
  { pattern: /\.\s*innerHTML\s*(?:=|\+=)/, name: 'innerHTML' },
  { pattern: /\.\s*outerHTML\s*(?:=|\+=)/, name: 'outerHTML' },
  { pattern: /\.\s*insertAdjacentHTML\s*\(/, name: 'insertAdjacentHTML()' },
  { pattern: /\beval\s*\(/, name: 'eval()' },
  { pattern: /\bnew\s+Function\s*\(/, name: 'new Function()' },
  { pattern: /\bdocument\s*\.\s*write(?:ln)?\s*\(/, name: 'document.write()' },
  { pattern: /\blocation\s*\.\s*href\s*=/, name: 'location.href =' },
  { pattern: /\blocation\s*\.\s*(?:assign|replace)\s*\(/, name: 'location.assign/replace()' },
  { pattern: /\.\s*srcdoc\s*=/, name: 'iframe.srcdoc' },
];

function extractCallerLocation(stack: string): string {
  if (!stack) return 'inline-script';
  const lines = stack
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);

  for (const line of lines) {
    if (
      line.startsWith('Error') ||
      line.includes('page-hook') ||
      line.includes('__DOM_SENTINEL__')
    ) {
      continue;
    }
    const urlMatch = line.match(/(https?:\/\/[^\s)]+|file:\/\/[^\s)]+)/);
    if (urlMatch) {
      return urlMatch[1];
    }
    return line.replace(/^at\s+/, '').slice(0, 140);
  }
  return 'window.addEventListener("message")';
}

function stableHash(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(36);
}

function stripCommentsAndStringsForCheck(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ');
}

/**
 * Passively analyzes a registered `window.addEventListener('message', fn)` handler
 * for missing or bypassable `event.origin` validation and dangerous DOM sinks.
 */
export function analyzeMessageListener(telemetry: ListenerTelemetry): Finding[] {
  const findings: Finding[] = [];
  const rawSource = telemetry.sourceCode || '';

  // Ignore native / bound wrappers with no inspectable body
  if (!rawSource || rawSource.includes('[native code]')) {
    return findings;
  }

  const cleaned = stripCommentsAndStringsForCheck(rawSource);
  const location = extractCallerLocation(telemetry.stack);
  const snippet = rawSource.length > 600 ? `${rawSource.slice(0, 600)}…` : rawSource;

  const hasOriginCheck = ORIGIN_CHECK_PATTERNS.some((re) => re.test(cleaned));
  const matchedSinks = DANGEROUS_SINKS.filter((s) => s.pattern.test(cleaned)).map(
    (s) => s.name
  );
  const matchedWeakChecks = WEAK_ORIGIN_PATTERNS.filter((w) =>
    w.pattern.test(cleaned)
  ).map((w) => w.label);

  if (!hasOriginCheck) {
    const hasSink = matchedSinks.length > 0;
    const sinkSummary = matchedSinks.join(', ');
    const id = `pm-no-origin-${stableHash(location + rawSource.slice(0, 120))}`;

    findings.push({
      id,
      category: 'RUNTIME_POSTMESSAGE',
      severity: hasSink ? 'HIGH' : 'MEDIUM',
      title: hasSink
        ? `Unvalidated postMessage Handler with Dangerous Sink (${sinkSummary})`
        : 'postMessage Listener Missing Origin Validation',
      description: hasSink
        ? `A window "message" event listener does not verify event.origin and references dangerous DOM/execution sink(s): ${sinkSummary}. Any cross-origin window or iframe can send untrusted data into this handler, potentially leading to DOM-based XSS.`
        : 'A window "message" event listener was registered without an observable event.origin validation check. Accepting messages from arbitrary origins exposes internal state and logic to cross-origin callers.',
      evidence: snippet,
      location,
      remediation: hasSink
        ? 'Strictly validate event.origin against an explicit allowlist using exact equality (e.g., if (event.origin !== "https://trusted.example.com") return;) before reading event.data, and replace unsafe DOM sinks (innerHTML, eval) with textContent or a vetted sanitizer such as DOMPurify.'
        : 'Add an exact-match origin check at the top of the message listener: if (event.origin !== "https://trusted.example.com") return; and validate the schema of event.data before processing.',
      timestamp: telemetry.timestamp,
    });

    return findings;
  }

  if (matchedWeakChecks.length > 0) {
    const weakList = matchedWeakChecks.join(', ');
    const id = `pm-weak-origin-${stableHash(location + weakList)}`;

    findings.push({
      id,
      category: 'RUNTIME_POSTMESSAGE',
      severity: 'MEDIUM',
      title: `Weak Substring Origin Validation (${weakList})`,
      description: `The message listener validates event.origin using a substring or pattern method (${weakList}). Substring checks are frequently bypassable via attacker-controlled domains (e.g., https://trusted.com.attacker.tld or https://evil-trusted.com).`,
      evidence: snippet,
      location,
      remediation:
        'Replace substring checks with strict equality against a Set or array of exact trusted origins (scheme + host + port), e.g., const ALLOWED = new Set(["https://app.example.com"]); if (!ALLOWED.has(event.origin)) return;.',
      timestamp: telemetry.timestamp,
    });
  }

  return findings;
}

/**
 * Passively records cross-origin postMessage traffic as informational telemetry
 * so security auditors can inspect active cross-origin channels.
 */
export function analyzeIncomingMessage(
  telemetry: IncomingMessageTelemetry,
  currentOrigin: string
): Finding | null {
  if (!telemetry.origin || telemetry.origin === currentOrigin) {
    return null;
  }

  const id = `pm-rx-${stableHash(telemetry.origin + telemetry.dataType)}`;
  return {
    id,
    category: 'RUNTIME_POSTMESSAGE',
    severity: 'INFO',
    title: `Cross-Origin postMessage Observed from ${telemetry.origin}`,
    description: `The page received a cross-origin MessageEvent from "${telemetry.origin}" with payload type "${telemetry.dataType}". Verify that all active message listeners explicitly authorize this origin.`,
    evidence: `origin: ${telemetry.origin}\ndataType: ${telemetry.dataType}\npreview: ${telemetry.preview}`,
    location: telemetry.origin,
    remediation:
      'Audit all registered message handlers to confirm this sender origin is intentionally allowlisted and that incoming message payloads are strictly validated.',
    timestamp: telemetry.timestamp,
  };
}
