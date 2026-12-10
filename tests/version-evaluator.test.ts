import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { evaluateVersion } from '../src/lib/versionEvaluator.ts';
import { analyzeProjectManifest } from '../src/lib/projectDepAudit.ts';

const fixturePath = path.resolve(
  path.dirname(new URL(import.meta.url).pathname),
  'fixtures/version-ranges/cases.json'
);
const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));

test(`Shared cross-language version-ranges parity corpus (${fixture.cases.length} cases)`, () => {
  assert.ok(fixture.cases.length >= 30, `expected >= 30 parity cases, got ${fixture.cases.length}`);

  for (const tc of fixture.cases) {
    const got = evaluateVersion({
      product: tc.product,
      version: tc.version,
      distro: tc.distro,
      ecosystem: tc.ecosystem,
    });

    assert.equal(got.activationStatus, 'unknown', `${tc.name}: activationStatus must always be unknown`);
    assert.equal(got.matched, tc.expect.matched, `${tc.name}: matched mismatch`);
    if (tc.expect.productFamily) {
      assert.equal(got.productFamily, tc.expect.productFamily, `${tc.name}: productFamily mismatch`);
    }
    if (tc.expect.matrixSlug) {
      assert.equal(got.matrixSlug, tc.expect.matrixSlug, `${tc.name}: matrixSlug mismatch`);
    }
    if (tc.expect.normalizedVersion) {
      assert.equal(got.normalizedVersion, tc.expect.normalizedVersion, `${tc.name}: normalizedVersion mismatch`);
    }
    if (tc.expect.state) {
      assert.equal(got.state, tc.expect.state, `${tc.name}: state mismatch (got ${JSON.stringify(got)})`);
    }
    if (tc.expect.evidenceState) {
      assert.equal(got.evidenceState, tc.expect.evidenceState, `${tc.name}: evidenceState mismatch`);
    }
    if (tc.expect.matchedRuleId) {
      assert.equal(got.matchedRuleId, tc.expect.matchedRuleId, `${tc.name}: matchedRuleId mismatch`);
    }
    if (tc.expect.parseConfidence) {
      assert.equal(got.parseConfidence, tc.expect.parseConfidence, `${tc.name}: parseConfidence mismatch`);
    }
    if (tc.expect.hasRequires) {
      assert.ok(got.requires && got.requires.length > 0, `${tc.name}: expected non-empty requires`);
    }
  }
});

test('Project manifest audit: JDK 24 primitives-only vs JDK 25 SunJSSE TLS and Go prerelease preservation', () => {
  const pom24 = '<project><properties><java.version>24</java.version></properties></project>';
  const res24 = analyzeProjectManifest('pom.xml', pom24);
  const jdk24 = res24.findings.find((f) => f.id === 'java-version');
  assert.ok(jdk24, 'expected java-version finding');
  assert.equal(jdk24.status, 'runtime_dependent');
  assert.match(jdk24.statusLabel, /JDK 24 JCE Primitives Only/);

  const pom25 = '<project><properties><java.version>25</java.version></properties></project>';
  const res25 = analyzeProjectManifest('pom.xml', pom25);
  const jdk25 = res25.findings.find((f) => f.id === 'java-version');
  assert.ok(jdk25);
  assert.equal(jdk25.status, 'pqc_ready');

  const goRc27 = 'module example.com/app\n\ngo 1.24\ntoolchain go1.27rc1\n';
  const resGo27 = analyzeProjectManifest('go.mod', goRc27);
  const go27 = resGo27.findings.find((f) => f.id === 'go-toolchain');
  assert.ok(go27);
  assert.equal(go27.version, '1.27rc1');
  assert.doesNotMatch(go27.statusLabel, /Go 1\.27 \(ML-KEM \+ ML-DSA\)/);

  const goRc24 = 'module example.com/app\n\ngo 1.24rc1\n';
  const resGo24 = analyzeProjectManifest('go.mod', goRc24);
  const go24 = resGo24.findings.find((f) => f.id === 'go-toolchain');
  assert.ok(go24);
  assert.equal(go24.status, 'upgrade_needed');
});
