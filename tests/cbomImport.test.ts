import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parseAndValidateReport } from '../src/lib/cbomImport.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) => readFileSync(path.join(__dirname, 'fixtures', 'cbom', name), 'utf8');

test('Shared Trivy 1.7 fixture: certificateProperties, P-256 CA Chrome 2027 alert, S/MIME exclusion, incomplete ext & occurrences', () => {
  const rep = parseAndValidateReport(fixture('trivy-1.7.json'));
  assert.equal(rep.hostname, 'registry.example/app:v1');
  assert.equal(rep.findings.length, 5);

  const tlsCa = rep.findings.find((f) => f.id === 'cert-p256-ca');
  assert.ok(tlsCa, 'TLS CA cert should be imported');
  assert.equal(tlsCa.chrome2027Status, 'observed_p256_ca');
  assert.equal(tlsCa.source, 'etc/ssl/certs/internal-subca.pem');
  assert.equal(tlsCa.evidenceState, 'classical_only');

  const smimeCa = rep.findings.find((f) => f.id === 'cert-smime-ca');
  assert.ok(smimeCa, 'S/MIME CA cert should be imported');
  assert.equal(smimeCa.chrome2027Status, undefined, 'S/MIME-only P-256 CA must NOT trigger Chrome 2027 TLS alert');

  const incompleteCert = rep.findings.find((f) => f.id === 'cert-incomplete-ext');
  assert.ok(incompleteCert);
  assert.equal(incompleteCert.chrome2027Status, undefined, 'Missing extensions must NOT trigger Chrome 2027 alert');
  assert.match(incompleteCert.evidenceLabel, /Role Unknown/, 'Missing basicConstraints must report Role Unknown, not Leaf');

  const keyMat = rep.findings.find((f) => f.id === 'key-ca-p256');
  assert.ok(keyMat);
  assert.equal(keyMat.evidenceState, 'classical_only');
  assert.match(keyMat.evidenceDetail, /etc\/ssl\/certs\/internal-subca\.pem/);
});

test('Shared CBOMkit 1.6 fixture: ECDH, SHA1, EC-secp521r1, ML-KEM OID, and source occurrences', () => {
  const rep = parseAndValidateReport(fixture('cbomkit-1.6.json'));
  assert.equal(rep.hostname, 'github.com/keycloak/keycloak');
  assert.equal(rep.coverage.classicalOnly, 3, 'ECDH, SHA1, and EC-secp521r1 must classify as classical_only');
  assert.equal(rep.coverage.capable, 1, 'ML-KEM-768 OID must classify as capable');
  assert.equal(rep.coverage.unknown, 0);

  const ecdh = rep.findings.find((f) => f.id === 'ref-ecdh');
  assert.equal(ecdh?.source, 'crypto/default/src/main/java/BCEcdhEsAlgorithmProvider.java:208');
  assert.match(ecdh?.evidenceDetail || '', /javax\.crypto\.KeyAgreement#getInstance/);
});
