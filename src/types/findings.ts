export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type Category =
  | 'RUNTIME_POSTMESSAGE'
  | 'SUPPLY_CHAIN'
  | 'PHISHING_GUARD';

export interface Finding {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  description: string;
  evidence: string;
  location: string;
  remediation: string;
  timestamp: number;
}

export interface TabAuditState {
  tabId: number;
  url: string;
  domain: string;
  findings: Finding[];
  scannedAt: number;
}

export interface LibraryInfo {
  name: string;
  version: string;
  globalPath: string;
}

export type TelemetryEventDetail =
  | {
      kind: 'LISTENER_REGISTERED';
      sourceCode: string;
      stack: string;
      timestamp: number;
    }
  | {
      kind: 'MESSAGE_RECEIVED';
      origin: string;
      dataType: string;
      preview: string;
      timestamp: number;
    }
  | {
      kind: 'LIBRARY_SNAPSHOT';
      libraries: LibraryInfo[];
      timestamp: number;
    };

export type RuntimeMessage =
  | {
      type: 'FINDINGS_BATCH';
      url: string;
      domain: string;
      findings: Finding[];
      reset?: boolean;
    }
  | {
      type: 'GET_TAB_STATE';
      tabId: number;
    }
  | {
      type: 'RESCAN_TAB';
      tabId: number;
    }
  | {
      type: 'TRIGGER_RESCAN';
    };

export const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

export function createFindingSignature(
  finding: Pick<Finding, 'category' | 'title' | 'location'>
): string {
  return `${finding.category}::${finding.title}::${finding.location}`;
}
