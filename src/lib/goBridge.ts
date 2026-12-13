import { execFile } from 'node:child_process';
import path from 'node:path';
import { existsSync } from 'node:fs';

const MAX_SCAN_RESPONSE_BYTES = 512 * 1024;
const REMOTE_SCAN_TIMEOUT_MS = 13_500;
const TOTAL_REMOTE_BUDGET_MS = 14_500;
const IPV6_ASSIST_MAX_TIMEOUT_MS = 6_500;
const IPV6_ASSIST_MIN_BUDGET_MS = 2_000;
const IPV6_ASSIST_SERIALIZE_RESERVE_MS = 500;

export interface DualStackEndpointSummary {
  ip?: string;
  family?: string;
  tlsVersion?: string;
  negotiatedGroup?: string;
  isHybridMlKem?: boolean;
  isPureMlKem?: boolean;
  leafFingerprintSha256?: string;
  handshakeMs?: number;
  error?: string;
}

export interface DualStackSummary {
  status?: string;
  ipv4Count?: number;
  ipv6Count?: number;
  primary?: DualStackEndpointSummary;
  secondary?: DualStackEndpointSummary;
  differences?: string[];
  summary?: string;
  ipv6Assisted?: boolean;
  observationScope?: string;
}

export class GoScanError extends Error {
  readonly status: number;
  readonly publicMessage: string;

  constructor(status: number, publicMessage: string, internalDetail?: string) {
    super(internalDetail || publicMessage);
    this.name = 'GoScanError';
    this.status = status;
    this.publicMessage = publicMessage;
  }
}

function resolveGoEngineBinary(): string {
  const envBin = process.env.UPDATETLS_BIN?.trim();
  if (envBin && existsSync(envBin)) return envBin;
  const localBin = path.resolve(process.cwd(), 'bin/updatetls');
  if (existsSync(localBin)) return localBin;
  return 'updatetls';
}

async function readBoundedResponseText(resp: Response, maxBytes: number): Promise<string> {
  const cl = resp.headers.get('content-length');
  if (cl !== null) {
    const parsed = Number.parseInt(cl, 10);
    if (!Number.isNaN(parsed) && parsed > maxBytes) {
      throw new GoScanError(502, 'Scanner worker response exceeded size limit.');
    }
  }
  if (!resp.body) return '';
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new GoScanError(502, 'Scanner worker response exceeded size limit.');
      }
      chunks.push(value);
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(merged);
}

export interface RunGoScanOptions {
  protocol?: string;
  isDefaultProtocol?: boolean;
}

function isValidEndpointHandshake(ep: unknown, expectedFamily: 'ipv4' | 'ipv6'): ep is DualStackEndpointSummary {
  if (!ep || typeof ep !== 'object' || Array.isArray(ep)) return false;
  const obj = ep as DualStackEndpointSummary;
  if (obj.family !== expectedFamily) return false;
  if (typeof obj.error === 'string' && obj.error.trim().length > 0) return false;
  if (typeof obj.ip !== 'string' || obj.ip.trim().length === 0) return false;
  if (typeof obj.tlsVersion !== 'string' || obj.tlsVersion.trim().length === 0) return false;
  if (typeof obj.negotiatedGroup !== 'string' || obj.negotiatedGroup.trim().length === 0) return false;
  return true;
}

export function shouldAttemptIpv6Assist(
  primaryResult: Record<string, unknown>,
  opts?: RunGoScanOptions
): boolean {
  if (opts?.protocol && opts.protocol !== 'https') return false;
  const ds = primaryResult.dualStack as DualStackSummary | undefined;
  if (!ds || typeof ds !== 'object' || Array.isArray(ds)) return false;
  if (ds.status !== 'dual_stack_secondary_unreachable') return false;
  if (typeof ds.ipv6Count !== 'number' || ds.ipv6Count <= 0) return false;
  if (!isValidEndpointHandshake(ds.primary, 'ipv4')) return false;
  if (!ds.secondary || ds.secondary.family !== 'ipv6') return false;
  return true;
}

/**
 * Merges a verified IPv6 handshake from an auxiliary IPv6-capable scanner worker into
 * a primary IPv4-only scanner result, preserving exact Go dual-stack comparison semantics
 * (`dual_stack_consistent` / `dual_stack_different`) while explicitly marking cross-node provenance.
 */
export function mergeIpv6AssistedDualStack(
  primaryResult: Record<string, unknown>,
  ipv6Result: Record<string, unknown>
): Record<string, unknown> {
  if (!shouldAttemptIpv6Assist(primaryResult)) return primaryResult;
  const primaryDs = primaryResult.dualStack as DualStackSummary;
  const auxDs = ipv6Result.dualStack as DualStackSummary | undefined;
  if (!auxDs || typeof auxDs !== 'object' || Array.isArray(auxDs)) return primaryResult;

  const auxIpv6 = isValidEndpointHandshake(auxDs.secondary, 'ipv6')
    ? auxDs.secondary
    : isValidEndpointHandshake(auxDs.primary, 'ipv6')
      ? auxDs.primary
      : null;

  if (!auxIpv6 || !primaryDs.primary) return primaryResult;

  const p = primaryDs.primary;
  const s: DualStackEndpointSummary = {
    ip: auxIpv6.ip,
    family: 'ipv6',
    tlsVersion: auxIpv6.tlsVersion,
    negotiatedGroup: auxIpv6.negotiatedGroup,
    isHybridMlKem: Boolean(auxIpv6.isHybridMlKem),
    isPureMlKem: Boolean(auxIpv6.isPureMlKem),
    leafFingerprintSha256: typeof auxIpv6.leafFingerprintSha256 === 'string' ? auxIpv6.leafFingerprintSha256 : '',
    handshakeMs: typeof auxIpv6.handshakeMs === 'number' ? auxIpv6.handshakeMs : undefined,
  };

  const differences: string[] = [];
  if (p.tlsVersion !== s.tlsVersion) {
    differences.push(`tls_version (${p.tlsVersion} vs ${s.tlsVersion})`);
  }
  if (p.negotiatedGroup !== s.negotiatedGroup) {
    differences.push(`negotiated_group (${p.negotiatedGroup} vs ${s.negotiatedGroup})`);
  }
  const pHasPqc = Boolean(p.isHybridMlKem || p.isPureMlKem);
  const sHasPqc = Boolean(s.isHybridMlKem || s.isPureMlKem);
  if (pHasPqc !== sHasPqc) {
    differences.push('pqc_key_exchange_support_differs');
  }
  if (
    typeof p.leafFingerprintSha256 === 'string' &&
    p.leafFingerprintSha256.length > 0 &&
    typeof s.leafFingerprintSha256 === 'string' &&
    s.leafFingerprintSha256.length > 0 &&
    p.leafFingerprintSha256 !== s.leafFingerprintSha256
  ) {
    differences.push('leaf_certificate_differs');
  }

  const status = differences.length === 0 ? 'dual_stack_consistent' : 'dual_stack_different';
  const summary =
    differences.length === 0
      ? `Cross-node dual-stack observation: primary ipv4 (${p.ip}) and IPv6-assisted secondary ipv6 (${s.ip}) negotiated matching ${p.tlsVersion} / ${p.negotiatedGroup} and leaf certificate.`
      : `Cross-node dual-stack observation: primary ipv4 (${p.ip}) and IPv6-assisted secondary ipv6 (${s.ip}) exhibited observable differences: ${differences.join('; ')}.`;

  return {
    ...primaryResult,
    dualStack: {
      ...primaryDs,
      status,
      secondary: s,
      differences,
      summary,
      ipv6Assisted: true,
      observationScope: 'cross_node_ipv6_assisted',
    },
  };
}

function isPrivateInternalHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;
  if (h === 'localhost' || h === '::1' || h === '127.0.0.1') return true;
  if (h.startsWith('127.') || h.startsWith('10.') || h.startsWith('192.168.')) return true;
  if (h.startsWith('172.')) {
    const second = Number.parseInt(h.split('.')[1] || '', 10);
    if (second >= 16 && second <= 31) return true;
  }
  if (h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80:')) return true;
  // Docker/Kubernetes internal single-label or .internal/.local service names
  if (!h.includes('.') || h.endsWith('.internal') || h.endsWith('.local') || h.endsWith('.svc')) return true;
  return false;
}

function buildMinimalGoEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH || '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
  };
  for (const key of ['HOME', 'TZ', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'UPDATETLS_DNS_RESOLVER']) {
    const val = process.env[key];
    if (val !== undefined && val !== '') {
      env[key] = val;
    }
  }
  return env;
}

async function runRemoteScannerWorker(
  remoteBaseUrl: string,
  token: string,
  host: string,
  timeoutMs: number,
  signal?: AbortSignal,
  opts?: RunGoScanOptions
): Promise<Record<string, unknown>> {
  let targetUrl: URL;
  try {
    targetUrl = new URL('/internal/scan', remoteBaseUrl);
    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      throw new Error('invalid scheme');
    }
    if (
      targetUrl.protocol === 'http:' &&
      process.env.ALLOW_INSECURE_INTERNAL_HTTP !== 'true' &&
      !isPrivateInternalHost(targetUrl.hostname)
    ) {
      throw new Error('plaintext http prohibited for public remote scanner URL');
    }
  } catch {
    console.error('[updatetls] invalid remote scanner URL configuration');
    throw new GoScanError(503, 'Probe engine is misconfigured.');
  }

  if (token.length < 16) {
    console.error('[updatetls] remote scanner URL set without valid internal token (>=16 chars)');
    throw new GoScanError(503, 'Probe engine is temporarily unavailable.');
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const onParentAbort = () => ctrl.abort();
  if (signal) {
    if (signal.aborted) {
      clearTimeout(timer);
      throw new GoScanError(504, 'TLS observation was cancelled.');
    }
    signal.addEventListener('abort', onParentAbort, { once: true });
  }

  try {
    // Omit `protocol` when it matches the port's default protocol so rolling upgrades against older
    // `DisallowUnknownFields` scanner workers remain compatible for default scans (Codex P1-8).
    const reqPayload: Record<string, string> = { host };
    if (opts?.protocol && !opts.isDefaultProtocol) {
      reqPayload.protocol = opts.protocol;
    }

    const resp = await fetch(targetUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(reqPayload),
      signal: ctrl.signal,
      redirect: 'error',
    });

    const text = await readBoundedResponseText(resp, MAX_SCAN_RESPONSE_BYTES);
    let parsed: Record<string, unknown> | null = null;
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = null;
    }

    if (!resp.ok) {
      if (resp.status === 400 && parsed && typeof parsed.error === 'string') {
        throw new GoScanError(400, parsed.error.slice(0, 300));
      }
      if (resp.status === 503) {
        throw new GoScanError(503, 'Probe engine is currently at capacity. Please retry in a few seconds.');
      }
      console.error('[updatetls] isolated scanner worker returned HTTP', resp.status);
      throw new GoScanError(502, 'TLS observation failed due to an internal probe error.');
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new GoScanError(502, 'Invalid output returned from probe engine.');
    }
    return parsed;
  } catch (err) {
    if (err instanceof GoScanError) throw err;
    if (err instanceof Error && err.name === 'AbortError') {
      throw new GoScanError(504, 'TLS observation timed out before completing.');
    }
    console.error('[updatetls] isolated scanner worker transport error');
    throw new GoScanError(502, 'TLS observation failed due to an internal probe error.');
  } finally {
    clearTimeout(timer);
    if (signal) {
      signal.removeEventListener('abort', onParentAbort);
    }
  }
}

async function runRemoteWithOptionalIpv6Assist(
  remoteBaseUrl: string,
  host: string,
  signal?: AbortSignal,
  opts?: RunGoScanOptions
): Promise<Record<string, unknown>> {
  const startedAt = Date.now();
  const primaryToken = process.env.SCANNER_INTERNAL_TOKEN?.trim() || '';
  const primaryResult = await runRemoteScannerWorker(
    remoteBaseUrl,
    primaryToken,
    host,
    REMOTE_SCAN_TIMEOUT_MS,
    signal,
    opts
  );

  const ipv6RemoteUrl = process.env.SCANNER_IPV6_REMOTE_URL?.trim();
  if (!ipv6RemoteUrl || signal?.aborted || !shouldAttemptIpv6Assist(primaryResult, opts)) {
    return primaryResult;
  }

  const ipv6Token = process.env.SCANNER_IPV6_INTERNAL_TOKEN?.trim() || '';
  if (ipv6Token.length < 16) {
    console.warn('[updatetls] SCANNER_IPV6_REMOTE_URL configured without dedicated SCANNER_IPV6_INTERNAL_TOKEN (>=16 chars); skipping IPv6 assist');
    return primaryResult;
  }

  const remainingMs = TOTAL_REMOTE_BUDGET_MS - (Date.now() - startedAt) - IPV6_ASSIST_SERIALIZE_RESERVE_MS;
  if (remainingMs < IPV6_ASSIST_MIN_BUDGET_MS) {
    return primaryResult;
  }

  const assistTimeoutMs = Math.min(IPV6_ASSIST_MAX_TIMEOUT_MS, remainingMs);
  try {
    const auxResult = await runRemoteScannerWorker(
      ipv6RemoteUrl,
      ipv6Token,
      host,
      assistTimeoutMs,
      signal,
      { protocol: 'https', isDefaultProtocol: true }
    );
    return mergeIpv6AssistedDualStack(primaryResult, auxResult);
  } catch {
    // Graceful degradation: auxiliary IPv6 assist failure must never fail the primary scan.
    console.warn('[updatetls] IPv6-assisted dual-stack lookup failed or timed out; returning primary observation');
    return primaryResult;
  }
}

export function runGoUnifiedScan(
  host: string,
  signal?: AbortSignal,
  opts?: RunGoScanOptions
): Promise<Record<string, unknown>> {
  const remoteBaseUrl = process.env.SCANNER_REMOTE_URL?.trim();
  if (remoteBaseUrl) {
    return runRemoteWithOptionalIpv6Assist(remoteBaseUrl, host, signal, opts);
  }

  const binPath = resolveGoEngineBinary();
  const args = ['scan', '--host', host, '--timeout', '12'];
  // Omit --protocol for default port protocols so rolling upgrades against older local binaries stay compatible (Codex P1-1).
  if (opts?.protocol && !opts.isDefaultProtocol) {
    args.push('--protocol', opts.protocol);
  }
  return new Promise((resolve, reject) => {
    execFile(
      binPath,
      args,
      {
        timeout: REMOTE_SCAN_TIMEOUT_MS,
        maxBuffer: MAX_SCAN_RESPONSE_BYTES,
        env: buildMinimalGoEnv(),
        signal,
      },
      (error, stdout, stderr) => {
        if (error) {
          const rawErr = (stderr || stdout || '').trim();
          // Structured error JSON emitted by updatetls CLI itself (safe user-facing domain/TLS/SSRF message)
          try {
            const parsed = JSON.parse(rawErr) as { error?: string };
            if (parsed.error && typeof parsed.error === 'string') {
              reject(new GoScanError(400, parsed.error.slice(0, 300)));
              return;
            }
          } catch {
            // fall through to classified internal error (never leak host paths or spawn messages!)
          }

          const nodeErr = error as NodeJS.ErrnoException & { killed?: boolean; signal?: string };
          if (nodeErr.code === 'ENOENT' || nodeErr.code === 'EACCES') {
            console.error('[updatetls] probe engine binary unavailable:', nodeErr.code);
            reject(new GoScanError(503, 'Probe engine is temporarily unavailable.'));
            return;
          }
          if (nodeErr.killed || nodeErr.code === 'ETIMEDOUT' || nodeErr.name === 'AbortError') {
            reject(new GoScanError(504, 'TLS observation timed out before completing.'));
            return;
          }
          console.error('[updatetls] probe subprocess failure:', nodeErr.message);
          reject(new GoScanError(502, 'TLS observation failed due to an internal probe error.'));
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as Record<string, unknown>;
          resolve(parsed);
        } catch {
          reject(new GoScanError(502, 'Invalid output returned from probe engine.'));
        }
      }
    );
  });
}
