/**
 * Serializes any JSON-compatible value safely for embedding inside HTML <script type="application/json">.
 * Escapes characters that could close a script tag or break JS/HTML parsing.
 */
export function safeJsonForScript(value: unknown): string {
  return JSON.stringify(value)
    .replaceAll('<', '\\u003c')
    .replaceAll('>', '\\u003e')
    .replaceAll('&', '\\u0026')
    .replaceAll('\u2028', '\\u2028')
    .replaceAll('\u2029', '\\u2029');
}

export interface NormalizedAuditFinding {
  id: string;
  category: string;
  name: string;
  version: string;
  evidenceState: 'observed_live' | 'configured' | 'capable' | 'classical_only' | 'unknown';
  evidenceKind?: 'negotiated' | 'advertised' | 'configured' | 'binary_capability' | 'unknown';
  evidenceLabel: string;
  method: string;
  source: string;
  endpoint?: string;
  certVerifyStatus?: string;
  confidence: string;
  summary: string;
  evidenceDetail: string;
  limitations: string;
  algorithmsFound: string[];
  remediation: string;
}

export interface NormalizedHostReport {
  schema: string;
  redactionMode?: 'none' | 'host' | 'full';
  clientProfile?: string;
  hostname: string;
  os: string;
  kernel: string;
  arch: string;
  scannedAt: string;
  probeVersion: string;
  privacyBoundary: string;
  coverage: {
    totalItems: number;
    observedLive: number;
    configured: number;
    capable: number;
    classicalOnly: number;
    unknown: number;
  };
  listenersFound: string[];
  findings: NormalizedAuditFinding[];
}
