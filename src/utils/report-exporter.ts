import {
  SEVERITY_ORDER,
  type Category,
  type Finding,
  type Severity,
  type TabAuditState,
} from '../types/findings';

const CATEGORY_LABELS: Record<Category, string> = {
  RUNTIME_POSTMESSAGE: 'Runtime & postMessage',
  SUPPLY_CHAIN: 'Supply-Chain & SRI',
  PHISHING_GUARD: 'Phishing Guard',
};

function sanitizeFilename(domain: string): string {
  return (domain || 'audit')
    .replace(/[^a-zA-Z0-9.-]/g, '_')
    .replace(/_+/g, '_')
    .slice(0, 60);
}

export function getSeverityCounts(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };
  for (const f of findings) {
    counts[f.severity] += 1;
  }
  return counts;
}

/**
 * Formats a TabAuditState into a structured Markdown report suitable for
 * GitHub Issues, pull request reviews, or security audit documentation.
 */
export function formatReportAsMarkdown(state: TabAuditState): string {
  const sorted = [...state.findings].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
  );
  const counts = getSeverityCounts(sorted);
  const scannedIso = new Date(state.scannedAt).toISOString();

  const lines: string[] = [
    `# DOMSentinel Security Audit Report`,
    '',
    `- **Target Domain:** \`${state.domain}\``,
    `- **Target URL:** ${state.url}`,
    `- **Scanned At:** ${scannedIso}`,
    `- **Total Findings:** ${sorted.length}`,
    '',
    '## Severity Summary',
    '',
    '| CRITICAL | HIGH | MEDIUM | LOW | INFO |',
    '| :---: | :---: | :---: | :---: | :---: |',
    `| ${counts.CRITICAL} | ${counts.HIGH} | ${counts.MEDIUM} | ${counts.LOW} | ${counts.INFO} |`,
    '',
  ];

  if (sorted.length === 0) {
    lines.push('No passive security findings were detected on this page.');
    return lines.join('\n');
  }

  lines.push('## Detailed Findings', '');

  sorted.forEach((finding, idx) => {
    lines.push(
      `### ${idx + 1}. [${finding.severity}] ${finding.title}`,
      '',
      `- **Category:** ${CATEGORY_LABELS[finding.category]}`,
      `- **Location:** \`${finding.location}\``,
      `- **Finding ID:** \`${finding.id}\``,
      '',
      `**Description:**`,
      finding.description,
      '',
      '**Evidence:**',
      '```text',
      finding.evidence,
      '```',
      '',
      `**Remediation:**`,
      finding.remediation,
      '',
      '---',
      ''
    );
  });

  return lines.join('\n');
}

/**
 * Formats a TabAuditState into a pretty-printed JSON string.
 */
export function formatReportAsJson(state: TabAuditState): string {
  const counts = getSeverityCounts(state.findings);
  return JSON.stringify(
    {
      tool: 'DOMSentinel',
      version: '1.1.0',
      exportedAt: new Date().toISOString(),
      target: {
        domain: state.domain,
        url: state.url,
        scannedAt: new Date(state.scannedAt).toISOString(),
      },
      summary: {
        total: state.findings.length,
        bySeverity: counts,
      },
      findings: state.findings,
    },
    null,
    2
  );
}

/**
 * Triggers a browser file download of the generated report.
 */
export function downloadReport(
  content: string,
  domain: string,
  format: 'md' | 'json'
): void {
  const mimeType =
    format === 'json' ? 'application/json;charset=utf-8' : 'text/markdown;charset=utf-8';
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const stamp = new Date().toISOString().slice(0, 10);
  const filename = `dom-sentinel-${sanitizeFilename(domain)}-${stamp}.${format}`;

  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Copies text to the clipboard with a safe fallback for restricted contexts.
 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      const copied = document.execCommand('copy');
      document.body.removeChild(textarea);
      return copied;
    } catch {
      return false;
    }
  }
}
