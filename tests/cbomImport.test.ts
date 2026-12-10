import test from 'node:test';
import assert from 'node:assert/strict';
import { parseAndValidateReport } from '../src/lib/cbomImport.ts';

test('Trivy CycloneDX 1.7 CBOM: certificateProperties, P-256 CA Chrome 2027 alert, S/MIME exclusion, relatedCryptoMaterial & occurrences', () => {
  const trivyCBOM = {
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    metadata: {
      timestamp: '2026-12-10T01:00:00Z',
      tools: { components: [{ type: 'application', group: 'aquasecurity', name: 'trivy', version: '0.77.0' }] },
      component: { type: 'container', name: 'registry.example/app:v1', version: 'sha256:abcd' },
    },
    components: [
      {
        type: 'cryptographic-asset',
        'bom-ref': 'alg-ecdsa-p256',
        name: 'ECDSA',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '1.2.840.10045.2.1',
          algorithmProperties: { primitive: 'signature', ellipticCurve: 'nist/P-256' },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'key-ca-p256',
        name: 'CA Public Key',
        evidence: { occurrences: [{ location: 'etc/ssl/certs/internal-subca.pem' }] },
        cryptoProperties: {
          assetType: 'related-crypto-material',
          relatedCryptoMaterialProperties: { type: 'public-key', size: 256, algorithmRef: 'alg-ecdsa-p256' },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'cert-p256-ca',
        name: 'CN=Internal TLS SubCA',
        evidence: { occurrences: [{ location: 'etc/ssl/certs/internal-subca.pem' }] },
        cryptoProperties: {
          assetType: 'certificate',
          certificateProperties: {
            subjectName: 'CN=Internal TLS SubCA',
            issuerName: 'CN=Root CA',
            notValidAfter: '2029-01-01T00:00:00Z',
            certificateFormat: 'X.509',
            fingerprint: { alg: 'SHA-256', content: 'deadbeef' },
            certificateExtensions: [
              { common: { name: 'basicConstraints', value: 'CA:TRUE, pathlen:0' } },
              { common: { name: 'extendedKeyUsage', value: 'TLS Web Server Authentication' } },
            ],
            relatedCryptographicAssets: [{ type: 'public-key', ref: 'key-ca-p256' }],
          },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'cert-smime-ca',
        name: 'CN=Internal SMIME SubCA',
        evidence: { occurrences: [{ location: 'etc/ssl/certs/smime-ca.pem' }] },
        cryptoProperties: {
          assetType: 'certificate',
          certificateProperties: {
            subjectName: 'CN=Internal SMIME SubCA',
            issuerName: 'CN=Root CA',
            notValidAfter: '2029-01-01T00:00:00Z',
            certificateExtensions: [
              { common: { name: 'basicConstraints', value: 'CA:TRUE' } },
              { common: { name: 'extendedKeyUsage', value: 'E-mail Protection' } },
            ],
            relatedCryptographicAssets: [{ type: 'public-key', ref: 'key-ca-p256' }],
          },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'cert-incomplete-ext',
        name: 'CN=Incomplete Export Cert',
        cryptoProperties: {
          assetType: 'certificate',
          certificateProperties: {
            subjectName: 'CN=Incomplete Export Cert',
            relatedCryptographicAssets: [{ type: 'public-key', ref: 'key-ca-p256' }],
          },
        },
      },
    ],
  };

  const rep = parseAndValidateReport(JSON.stringify(trivyCBOM));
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

test('CBOMkit Keycloak CycloneDX 1.6 CBOM: ECDH, SHA1, EC-secp521r1, ML-KEM OID, and source occurrences', () => {
  const cbomkit = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    metadata: {
      timestamp: '2025-02-26T09:01:57Z',
      properties: [
        { name: 'gitUrl', value: 'https://github.com/keycloak/keycloak' },
        { name: 'commit', value: 'c5b391d' },
      ],
    },
    components: [
      {
        type: 'cryptographic-asset',
        'bom-ref': 'ref-ecdh',
        name: 'ECDH',
        evidence: {
          occurrences: [
            {
              location: 'crypto/default/src/main/java/BCEcdhEsAlgorithmProvider.java',
              line: 208,
              additionalContext: 'javax.crypto.KeyAgreement#getInstance',
            },
          ],
        },
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '1.3.132.1.12',
          algorithmProperties: { primitive: 'key-agree' },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'ref-sha1',
        name: 'SHA1',
        evidence: {
          occurrences: [{ location: 'server-spi-private/ArtifactBindingUtils.java', line: 45 }],
        },
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '1.3.14.3.2.26',
          algorithmProperties: { primitive: 'hash', parameterSetIdentifier: '160', cryptoFunctions: ['digest'] },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'ref-ec521',
        name: 'EC-secp521r1',
        evidence: {
          occurrences: [{ location: 'testsuite/TestingOIDC.java', line: 152 }],
        },
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '1.2.840.10045.2.1',
          algorithmProperties: { primitive: 'pke', curve: 'secp521r1', cryptoFunctions: ['keygen'] },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'ref-mlkem-oid',
        name: 'KEM-FIPS203',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.4.2',
          algorithmProperties: { primitive: 'kem' },
        },
      },
    ],
  };

  const rep = parseAndValidateReport(JSON.stringify(cbomkit));
  assert.equal(rep.hostname, 'github.com/keycloak/keycloak');
  assert.equal(rep.coverage.classicalOnly, 3, 'ECDH, SHA1, and EC-secp521r1 must classify as classical_only');
  assert.equal(rep.coverage.capable, 1, 'ML-KEM-768 OID must classify as capable');
  assert.equal(rep.coverage.unknown, 0);

  const ecdh = rep.findings.find((f) => f.id === 'ref-ecdh');
  assert.equal(ecdh?.source, 'crypto/default/src/main/java/BCEcdhEsAlgorithmProvider.java:208');
  assert.match(ecdh?.evidenceDetail || '', /javax\.crypto\.KeyAgreement#getInstance/);
});
