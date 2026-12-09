import { execFile } from 'node:child_process';
import path from 'node:path';
import { existsSync } from 'node:fs';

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

export function runGoUnifiedScan(host: string, signal?: AbortSignal): Promise<Record<string, unknown>> {
  const binPath = resolveGoEngineBinary();
  return new Promise((resolve, reject) => {
    const child = execFile(
      binPath,
      ['scan', '--host', host, '--timeout', '12'],
      {
        timeout: 13_500,
        maxBuffer: 512 * 1024,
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
