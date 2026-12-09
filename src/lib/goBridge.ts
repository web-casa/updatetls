import { execFile } from 'node:child_process';
import path from 'node:path';
import { existsSync } from 'node:fs';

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
      ['scan', '--host', host, '--timeout', '10'],
      {
        timeout: 11_000,
        maxBuffer: 512 * 1024,
        signal,
      },
      (error, stdout, stderr) => {
        if (error) {
          const rawErr = (stderr || stdout || '').trim();
          try {
            const parsed = JSON.parse(rawErr) as { error?: string };
            if (parsed.error) {
              reject(new Error(parsed.error));
              return;
            }
          } catch {
            // fall through
          }
          reject(new Error(rawErr || 'TLS observation failed or timed out.'));
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as Record<string, unknown>;
          resolve(parsed);
        } catch {
          reject(new Error('Invalid output returned from Go probe engine.'));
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
