import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyObservatorySampleTone,
  formatCategoryLabel,
  formatChrome2027Label,
  formatTlcpLabel,
  isTlcpServerHelloObserved,
} from '../src/lib/observatoryTone.ts';
import cnObservatoryData from '../data/observatory-cn-latest.json' with { type: 'json' };

test('classifyObservatorySampleTone enforces exhaustive 3-tone + unknown truth table', () => {
  // Green: hybrid PQC + verified clear
  assert.equal(
    classifyObservatorySampleTone({
      isHybridMlKem: true,
      negotiatedGroup: 'X25519MLKEM768',
      chrome2027Status: 'not_affected_verified',
    }).tone,
    'safe'
  );
  // Orange: classical KEX + verified clear
  assert.equal(
    classifyObservatorySampleTone({
      isHybridMlKem: false,
      negotiatedGroup: 'X25519',
      chrome2027Status: 'not_affected_verified',
    }).tone,
    'warn'
  );
  // Red: Chrome 2027 affected (all paths, partial paths, or observed P-256 CA) regardless of PQC
  assert.equal(
    classifyObservatorySampleTone({
      isHybridMlKem: false,
      negotiatedGroup: 'X25519',
      chrome2027Status: 'affected_all_paths',
    }).tone,
    'danger'
  );
  assert.equal(
    classifyObservatorySampleTone({
      isHybridMlKem: true,
      negotiatedGroup: 'X25519MLKEM768',
      chrome2027Status: 'affected_partial_paths',
    }).tone,
    'danger'
  );
  assert.equal(
    classifyObservatorySampleTone({
      isHybridMlKem: false,
      negotiatedGroup: 'secp256r1',
      chrome2027Status: 'observed_p256_ca',
    }).tone,
    'danger'
  );
  // Unknown: never promoted to green or orange when Chrome 2027 is unknown
  assert.equal(
    classifyObservatorySampleTone({
      isHybridMlKem: true,
      negotiatedGroup: 'X25519MLKEM768',
      chrome2027Status: 'unknown',
    }).tone,
    'unknown'
  );
  assert.equal(
    classifyObservatorySampleTone({
      isHybridMlKem: false,
      negotiatedGroup: 'X25519',
      chrome2027Status: 'unknown',
    }).tone,
    'unknown'
  );
});

test('observatory label helpers localize Chrome 2027, category, and TLCP honestly', () => {
  assert.equal(formatChrome2027Label('not_affected_verified', true).text, '未受影响');
  assert.equal(formatChrome2027Label('affected_partial_paths', false).tone, 'danger');
  assert.equal(formatCategoryLabel('finance', true), '银行与金融支付');
  assert.equal(formatTlcpLabel('observed_server_hello', true).tone, 'safe');
  assert.equal(formatTlcpLabel('rejected_or_closed', false).tone, 'unknown');
});

test('isTlcpServerHelloObserved matches real CN dataset ok and total observations', () => {
  const okObserved = cnObservatoryData.samples.filter(
    (s) => s.status === 'ok' && isTlcpServerHelloObserved(s.tlcpStatus)
  ).length;
  const totalObserved = cnObservatoryData.samples.filter((s) =>
    isTlcpServerHelloObserved(s.tlcpStatus)
  ).length;
  assert.equal(okObserved, cnObservatoryData.summary.tlcpServerHelloObserved.num);
  assert.ok(okObserved > 0, 'expected non-zero ok TLCP observations');
  assert.ok(totalObserved >= okObserved, 'total observed must be >= ok observed');
});
