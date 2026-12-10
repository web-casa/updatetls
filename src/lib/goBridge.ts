import { execFile } from 'node:child_process';
import path from 'node:path';
import { existsSync } from 'node:fs';

const MAX_SCAN_RESPONSE_BYTES = 512 * 1024;
const REMOTE_SCAN_TIMEOUT_MS = 13_500;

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

async function runRemoteScannerWorker(
  remoteBaseUrl: string,
  host: string,
  signal?: AbortSignal,
  opts?: RunGoScanOptions
): Promise<Record<string, unknown>> {
  let targetUrl: URL;
  try {
    targetUrl = new URL('/internal/scan', remoteBaseUrl);
    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      throw new Error('invalid scheme');
    }
  } catch {
    console.error('[updatetls] invalid SCANNER_REMOTE_URL configuration');
    throw new GoScanError(503, 'Probe engine is misconfigured.');
  }

  const token = process.env.SCANNER_INTERNAL_TOKEN?.trim() || '';
  if (token.length < 16) {
    console.error('[updatetls] SCANNER_REMOTE_URL set without valid SCANNER_INTERNAL_TOKEN (>=16 chars)');
    throw new GoScanError(503, 'Probe engine is temporarily unavailable.');
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), REMOTE_SCAN_TIMEOUT_MS);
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

export function runGoUnifiedScan(
  host: string,
  signal?: AbortSignal,
  opts?: RunGoScanOptions
): Promise<Record<string, unknown>> {
  const remoteBaseUrl = process.env.SCANNER_REMOTE_URL?.trim();
  if (remoteBaseUrl) {
    return runRemoteScannerWorker(remoteBaseUrl, host, signal, opts);
  }

  const binPath = resolveGoEngineBinary();
  const args = ['scan', '--host', host, '--timeout', '12'];
  // Omit --protocol for default port protocols so rolling upgrades against older local binaries stay compatible (Codex P1-1).
  if (opts?.protocol && !opts.isDefaultProtocol) {
    args.push('--protocol', opts.protocol);
  }
  return new Promise((resolve, reject) => {
    const child = execFile(
      binPath,
      args,
      {
        timeout: REMOTE_SCAN_TIMEOUT_MS,
        maxBuffer: MAX_SCAN_RESPONSE_BYTES,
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

    if (signal) {
      signal.addEventListener(
        'abort',
        () => {
          child.kill('SIGTERM');
        },
        { once: true }
      );
    }
  });
}
