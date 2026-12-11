import test from 'node:test';
import assert from 'node:assert/strict';
import {
  mergeIpv6AssistedDualStack,
  shouldAttemptIpv6Assist,
  runGoUnifiedScan,
} from '../src/lib/goBridge.ts';

const primaryUnreachableFixture = {
  host: 'cloudflare.com',
  dualStack: {
    status: 'dual_stack_secondary_unreachable',
    ipv4Count: 2,
    ipv6Count: 2,
    primary: {
      ip: '104.16.133.229',
      family: 'ipv4',
      tlsVersion: 'TLSv1.3',
      negotiatedGroup: 'X25519MLKEM768',
      isHybridMlKem: true,
      isPureMlKem: false,
      leafFingerprintSha256: 'aaaa1111',
      handshakeMs: 6,
    },
    secondary: {
      ip: '2606:4700::6810:85e5',
      family: 'ipv6',
      isHybridMlKem: false,
      isPureMlKem: false,
      error: 'TCP connect to pinned IP [2606:4700::6810:85e5]:443 failed',
    },
    differences: [],
    summary: 'primary succeeded, secondary unreachable',
  },
};

const auxConsistentFixture = {
  host: 'cloudflare.com',
  dualStack: {
    status: 'dual_stack_consistent',
    ipv4Count: 2,
    ipv6Count: 2,
    primary: {
      ip: '104.16.132.229',
      family: 'ipv4',
      tlsVersion: 'TLSv1.3',
      negotiatedGroup: 'X25519MLKEM768',
      isHybridMlKem: true,
      isPureMlKem: false,
      leafFingerprintSha256: 'aaaa1111',
      handshakeMs: 50,
    },
    secondary: {
      ip: '2606:4700::6810:85e5',
      family: 'ipv6',
      tlsVersion: 'TLSv1.3',
      negotiatedGroup: 'X25519MLKEM768',
      isHybridMlKem: true,
      isPureMlKem: false,
      leafFingerprintSha256: 'aaaa1111',
      handshakeMs: 20,
    },
  },
};

test('shouldAttemptIpv6Assist triggers only on HTTPS dual_stack_secondary_unreachable with ipv6Count > 0', () => {
  assert.equal(shouldAttemptIpv6Assist(primaryUnreachableFixture), true);
  assert.equal(shouldAttemptIpv6Assist(primaryUnreachableFixture, { protocol: 'https' }), true);
  assert.equal(shouldAttemptIpv6Assist(primaryUnreachableFixture, { protocol: 'smtps' }), false);
  assert.equal(shouldAttemptIpv6Assist(auxConsistentFixture), false);
});

test('mergeIpv6AssistedDualStack merges matching IPv6 handshake into dual_stack_consistent with cross-node provenance', () => {
  const merged = mergeIpv6AssistedDualStack(primaryUnreachableFixture, auxConsistentFixture);
  const ds = merged.dualStack as Record<string, unknown>;
  assert.equal(ds.status, 'dual_stack_consistent');
  assert.equal(ds.ipv6Assisted, true);
  assert.equal(ds.observationScope, 'cross_node_ipv6_assisted');
  assert.deepEqual(ds.differences, []);
  assert.match(String(ds.summary), /Cross-node dual-stack observation/);
});

test('mergeIpv6AssistedDualStack emits dual_stack_different (exact Go contract) when group/PQC/cert differs', () => {
  const auxDiff = {
    host: 'example.com',
    dualStack: {
      status: 'dual_stack_consistent',
      secondary: {
        ip: '2606:4700::6810:85e5',
        family: 'ipv6',
        tlsVersion: 'TLSv1.3',
        negotiatedGroup: 'X25519',
        isHybridMlKem: false,
        isPureMlKem: false,
        leafFingerprintSha256: 'bbbb2222',
        handshakeMs: 25,
      },
    },
  };
  const merged = mergeIpv6AssistedDualStack(primaryUnreachableFixture, auxDiff);
  const ds = merged.dualStack as Record<string, unknown>;
  assert.equal(ds.status, 'dual_stack_different');
  assert.deepEqual(ds.differences, [
    'negotiated_group (X25519MLKEM768 vs X25519)',
    'pqc_key_exchange_support_differs',
    'leaf_certificate_differs',
  ]);
});

test('mergeIpv6AssistedDualStack ignores malformed auxiliary IPv6 responses missing tlsVersion or negotiatedGroup', () => {
  const malformedAux = {
    host: 'cloudflare.com',
    dualStack: {
      secondary: {
        ip: '2606:4700::6810:85e5',
        family: 'ipv6',
      },
    },
  };
  const merged = mergeIpv6AssistedDualStack(primaryUnreachableFixture, malformedAux);
  const ds = merged.dualStack as Record<string, unknown>;
  assert.equal(ds.status, 'dual_stack_secondary_unreachable');
  assert.equal(ds.ipv6Assisted, undefined);
});

test('runGoUnifiedScan gracefully returns primary result if auxiliary IPv6 worker fails', async () => {
  const origFetch = globalThis.fetch;
  process.env.SCANNER_REMOTE_URL = 'http://primary.local:8787';
  process.env.SCANNER_INTERNAL_TOKEN = 'primary-token-1234567890';
  process.env.SCANNER_IPV6_REMOTE_URL = 'http://ipv6.local:20240';
  process.env.SCANNER_IPV6_INTERNAL_TOKEN = 'ipv6-token-1234567890';

  let calls = 0;
  globalThis.fetch = (async () => {
    calls++;
    if (calls === 1) {
      return new Response(JSON.stringify(primaryUnreachableFixture), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response('gateway error', { status: 502 });
  }) as typeof fetch;

  try {
    const res = await runGoUnifiedScan('cloudflare.com');
    assert.equal(calls, 2);
    assert.equal((res.dualStack as Record<string, unknown>).status, 'dual_stack_secondary_unreachable');
  } finally {
    globalThis.fetch = origFetch;
    delete process.env.SCANNER_REMOTE_URL;
    delete process.env.SCANNER_INTERNAL_TOKEN;
    delete process.env.SCANNER_IPV6_REMOTE_URL;
    delete process.env.SCANNER_IPV6_INTERNAL_TOKEN;
  }
});
