import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeScanTarget, normalizeTargetKey } from '../src/lib/scanGate.ts';

test('scanGate supports all 8 allowlisted public protocols with default and explicit matching ports', () => {
  const cases: Array<[string, string | undefined, string, number, string, boolean]> = [
    ['cloudflare.com', undefined, 'https', 443, 'v2:https:cloudflare.com:443', true],
    ['https://CloudFlare.com:8443/path', undefined, 'https', 8443, 'v2:https:cloudflare.com:8443', true],
    ['dns.google', 'dot', 'dot', 853, 'v2:dot:dns.google:853', true],
    ['dns.google', 'doq', 'doq', 853, 'v2:doq:dns.google:853', false],
    ['dns.google:853', 'doq', 'doq', 853, 'v2:doq:dns.google:853', false],
    ['smtp.gmail.com', 'smtps', 'smtps', 465, 'v2:smtps:smtp.gmail.com:465', true],
    ['smtp.gmail.com', 'smtp-starttls', 'smtp-starttls', 587, 'v2:smtp-starttls:smtp.gmail.com:587', true],
    ['smtp.gmail.com:587', undefined, 'smtp-starttls', 587, 'v2:smtp-starttls:smtp.gmail.com:587', true],
    ['imap.gmail.com', 'imaps', 'imaps', 993, 'v2:imaps:imap.gmail.com:993', true],
    ['imap.mail.me.com', 'imap-starttls', 'imap-starttls', 143, 'v2:imap-starttls:imap.mail.me.com:143', true],
    ['pop.gmail.com', 'pop3s', 'pop3s', 995, 'v2:pop3s:pop.gmail.com:995', true],
  ];

  for (const [host, proto, wantProto, wantPort, wantCache, wantDefault] of cases) {
    const res = normalizeScanTarget(host, proto);
    assert.ok(res, `expected valid target for ${host} (${proto})`);
    assert.equal(res.protocol, wantProto);
    assert.equal(res.port, wantPort);
    assert.equal(res.cacheKey, wantCache);
    assert.equal(res.isDefaultProtocol, wantDefault);
  }
});

test('scanGate isolates dot vs doq cache keys while aggregating rate-limit key on host:port', () => {
  const dot = normalizeScanTarget('dns.google', 'dot');
  const doq = normalizeScanTarget('dns.google', 'doq');
  assert.ok(dot);
  assert.ok(doq);
  assert.notEqual(dot.cacheKey, doq.cacheKey);
  assert.equal(dot.rateLimitKey, 'dns.google:853');
  assert.equal(doq.rateLimitKey, 'dns.google:853');
});

test('scanGate rejects conflicting protocol/port, unknown protocols, high-risk ports, raw IPs, and internal suffixes', () => {
  const invalid: Array<[string, string | undefined]> = [
    ['example.com:443', 'dot'],
    ['example.com:443', 'doq'],
    ['example.com:465', 'smtp-starttls'],
    ['example.com:993', 'imap-starttls'],
    ['example.com', 'ssh'],
    ['example.com', 'postgres'],
    ['example.com', 'tlcp'],
    ['example.com:22', undefined],
    ['example.com:25', undefined],
    ['example.com:5432', undefined],
    ['example.com:3306', undefined],
    ['example.com:6379', undefined],
    ['127.0.0.1', 'https'],
    ['10.0.0.1:443', undefined],
    ['server.internal', 'https'],
    ['printer.local', undefined],
    ['foo.localhost', undefined],
  ];

  for (const [host, proto] of invalid) {
    assert.equal(normalizeScanTarget(host, proto), null, `expected reject for ${host} (${proto})`);
  }
  assert.equal(normalizeTargetKey('example.com:22'), null);
  assert.equal(normalizeTargetKey('smtp.example.com:587'), 'smtp.example.com:587');
});
