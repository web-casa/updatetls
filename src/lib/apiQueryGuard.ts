/**
 * Shared query-parameter validation guard for /api/v1/* endpoints.
 * Prevents unbounded CDN cache-key cardinality via unknown, duplicate, or oversized query params.
 */

export interface QueryGuardError {
  code: 'unknown_param' | 'duplicate_param' | 'param_too_long';
  error: string;
}

export function validateQueryParams(
  searchParams: URLSearchParams,
  allowedParams: ReadonlySet<string>,
  maxLengths: Readonly<Record<string, number>> = {}
): QueryGuardError | null {
  const seen = new Set<string>();
  for (const [key, val] of searchParams.entries()) {
    if (!allowedParams.has(key)) {
      return {
        code: 'unknown_param',
        error: `unknown query parameter "${key.slice(0, 64)}"`,
      };
    }
    if (seen.has(key)) {
      return {
        code: 'duplicate_param',
        error: `duplicate query parameter "${key}"`,
      };
    }
    seen.add(key);
    const maxLen = maxLengths[key] ?? 64;
    if (val.length > maxLen) {
      return {
        code: 'param_too_long',
        error: `query parameter "${key}" exceeds max length (${maxLen})`,
      };
    }
  }
  return null;
}
