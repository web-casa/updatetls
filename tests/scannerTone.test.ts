import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_SCAN_HOST,
  PROTOCOL_EXAMPLE_SITES,
  QUICK_DOMAINS,
  QUICK_EXAMPLE_SITES,
  computeBrowserTlsTone,
  computeChrome2027Tone,
  computeLifecycleTone,
  computeOverallScanTone,
} from '../src/components/scanner/scannerConfig.ts';

test('QUICK_EXAMPLE_SITES exposes 8 canonical green/orange/red domains, defaults to cloudflare.com, and covers all protocols', () => {
  assert.equal(DEFAULT_SCAN_HOST, 'cloudflare.com');
  assert.equal(QUICK_EXAMPLE_SITES.length, 8);
  assert.deepEqual(
    QUICK_EXAMPLE_SITES.map((s) => `${s.host}:${s.tone}`),
    [
      'google.com:safe',
      'microsoft.com:safe',
      'youtube.com:safe',
      'cloudflare.com:warn',
      'amazon.com:warn',
      'netflix.com:warn',
      'github.com:danger',
      'cambridge.org:danger',
    ]
  );
  assert.deepEqual(QUICK_DOMAINS, [
    'google.com',
    'microsoft.com',
    'youtube.com',
    'cloudflare.com',
    'amazon.com',
    'netflix.com',
    'github.com',
    'cambridge.org',
  ]);
  for (const proto of ['https', 'dot', 'doq', 'smtp-starttls', 'smtps', 'imap-starttls', 'imaps', 'pop3s']) {
    assert.ok((PROTOCOL_EXAMPLE_SITES[proto]?.length || 0) >= 2, `missing badged examples for ${proto}`);
  }
});

test('computeOverallScanTone classifies safe, warn, and danger deterministically', () => {
  assert.equal(computeOverallScanTone({ hasPqc: true, chrome2027Status: 'not_affected_verified' }), 'safe');
  assert.equal(computeOverallScanTone({ hasPqc: true, chrome2027Status: 'unknown' }), 'warn');
  assert.equal(computeOverallScanTone({ hasPqc: true, chrome2027Status: 'constrained_verified' }), 'warn');
  assert.equal(computeOverallScanTone({ hasPqc: true, chrome2027Status: 'observed_p256_ca' }), 'warn');
  assert.equal(computeOverallScanTone({ hasPqc: false, chrome2027Status: 'not_affected_verified' }), 'warn');
  assert.equal(computeOverallScanTone({ hasPqc: true, chrome2027Status: 'affected_all_paths' }), 'warn');
  assert.equal(computeOverallScanTone({ hasPqc: false, chrome2027Status: 'affected_all_paths' }), 'danger');
  assert.equal(computeOverallScanTone({ hasPqc: false, chrome2027Status: 'observed_p256_ca' }), 'danger');
  assert.equal(computeOverallScanTone({ hasPqc: false, chrome2027Status: 'affected_partial_paths' }), 'danger');
  assert.equal(
    computeOverallScanTone({ hasPqc: true, chrome2027Status: 'not_affected_verified', pqcMiddleboxIntolerance: true }),
    'danger'
  );
});

test('computeChrome2027Tone, computeLifecycleTone, and computeBrowserTlsTone enforce page priorities', () => {
  assert.equal(computeChrome2027Tone('not_affected_verified', false, 'policy'), 'safe');
  assert.equal(computeChrome2027Tone('affected_all_paths', true, 'policy'), 'danger');
  assert.equal(computeChrome2027Tone('observed_p256_ca', true, 'policy'), 'danger');
  assert.equal(computeChrome2027Tone('affected_all_paths', true, 'march'), 'warn');
  assert.equal(computeChrome2027Tone('observed_p256_ca', true, 'march'), 'warn');
  assert.equal(computeChrome2027Tone('affected_all_paths', false, 'march'), 'danger');
  assert.equal(computeChrome2027Tone('unknown', false, 'policy'), 'warn');

  assert.equal(computeLifecycleTone('ready_100d', 'not_affected_verified'), 'safe');
  assert.equal(computeLifecycleTone('ready_100d', 'affected_all_paths'), 'danger');
  assert.equal(computeLifecycleTone('ready_100d', 'observed_p256_ca'), 'danger');
  assert.equal(computeLifecycleTone('ready_200d', 'not_affected_verified'), 'warn');
  assert.equal(computeLifecycleTone('legacy_pre_2026_03_15', 'not_affected_verified'), 'warn');
  assert.equal(computeLifecycleTone('expired', 'not_affected_verified'), 'danger');
  assert.equal(computeLifecycleTone('not_yet_valid', 'not_affected_verified'), 'danger');
  assert.equal(computeLifecycleTone('invalid_validity', 'not_affected_verified'), 'danger');

  assert.equal(computeBrowserTlsTone('verified_edge_header', true), 'safe');
  assert.equal(computeBrowserTlsTone('verified_edge_header', false), 'danger');
  assert.equal(computeBrowserTlsTone('unverified_proxy_missing', false), 'warn');
});
