import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  OS_PROFILES,
  POLICY_PROFILES,
  RecipeValidationError,
  SERVICE_TEMPLATES,
  TOPOLOGY_DEFS,
  renderRecipeStrict,
} from '../src/lib/recipeEngine.ts';

test('Declarative recipe engine: all 10,080 combinations (24 OS x 10 services x 7 policies x 3 topologies x 2 langs) satisfy semantic & security invariants', () => {
  assert.equal(OS_PROFILES.length, 24);
  assert.equal(SERVICE_TEMPLATES.length, 10);
  assert.equal(POLICY_PROFILES.length, 7);
  assert.equal(TOPOLOGY_DEFS.length, 3);

  let count = 0;
  for (const os of OS_PROFILES) {
    for (const svc of SERVICE_TEMPLATES) {
      for (const pol of POLICY_PROFILES) {
        for (const topo of TOPOLOGY_DEFS) {
          for (const lang of ['en', 'zh'] as const) {
            count++;
            const res = renderRecipeStrict({ os: os.id, service: svc.id, policy: pol.id, topology: topo.id, lang });
            assert.ok(res.verdictTitle.length > 0);
            assert.ok(res.verdictSummary.length > 0);
            if (res.actionable) {
              assert.ok(res.artifact && res.artifact.content.length > 0);
              assert.match(res.artifactHash, /^sha256:[0-9a-f]{64}$/);
            } else {
              assert.equal(res.artifact, null);
              assert.equal(res.artifactHash, '');
              if (pol.track === 'gm') {
                assert.equal(res.verdict, 'workaround-available');
              } else {
                assert.equal(res.verdict, 'crash-risk-upgrade-needed');
              }
            }
            if (pol.id === 'gm-rfc8998' && res.artifact) {
              assert.doesNotMatch(res.artifact.content, /curveSM2MLKEM768/);
            }
            if (pol.id === 'pqc-required' && res.artifact) {
              assert.doesNotMatch(res.artifact.content, /TLSv1\.2|VersionTLS12|TLSv1_2|tls1\.2|prime256v1|secp384r1|P-256|curve25519-sha256/);
            }
          }
        }
      }
    }
  }
  assert.equal(count, 10080);
});

test('Declarative recipe engine: fail-closed validation on invalid inputs', () => {
  const cases: Array<[Parameters<typeof renderRecipeStrict>[0], string]> = [
    [{ os: '', service: 'nginx' }, 'missing_os'],
    [{ os: 'debian-13', service: '' }, 'missing_service'],
    [{ os: 'windows-95', service: 'nginx' }, 'unknown_os'],
    [{ os: 'debian-13', service: 'iis' }, 'unknown_service'],
    [{ os: 'debian-13', service: 'nginx', policy: 'legacy' }, 'unknown_policy'],
    [{ os: 'debian-13', service: 'nginx', topology: 'sat' }, 'unknown_topology'],
    [{ os: 'debian-13', service: 'nginx', lang: 'fr' }, 'unknown_lang'],
  ];
  for (const [req, expectedCode] of cases) {
    assert.throws(
      () => renderRecipeStrict(req),
      (err: unknown) => err instanceof RecipeValidationError && err.code === expectedCode,
      `Expected RecipeValidationError(${expectedCode}) for ${JSON.stringify(req)}`
    );
  }
});

test('Exhaustive Go <-> TS structural canonical parity across ALL 10,080 combinations', (t) => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
  const binPath = process.env.UPDATETLS_BIN || path.join(root, 'bin', 'updatetls');
  if (!fs.existsSync(binPath)) {
    if (process.env.REQUIRE_GO_PARITY === '1') {
      assert.fail(`REQUIRE_GO_PARITY=1 set but Go CLI binary not found at ${binPath}`);
    }
    t.skip(`Go binary not built at ${binPath} (set REQUIRE_GO_PARITY=1 in CI parity job)`);
    return;
  }

  const rawGo = execFileSync(binPath, ['recipe', '--dump-all'], {
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
  });
  const goMap = JSON.parse(rawGo) as Record<string, unknown>;
  const keys = Object.keys(goMap);
  assert.equal(keys.length, 10080, `Expected 10080 Go entries, got ${keys.length}`);

  let checked = 0;
  for (const os of OS_PROFILES) {
    for (const svc of SERVICE_TEMPLATES) {
      for (const pol of POLICY_PROFILES) {
        for (const topo of TOPOLOGY_DEFS) {
          for (const lang of ['en', 'zh'] as const) {
            const key = `${os.id}|${svc.id}|${pol.id}|${topo.id}|${lang}`;
            const tsRes = renderRecipeStrict({ os: os.id, service: svc.id, policy: pol.id, topology: topo.id, lang });
            // Canonical JSON normalization ensures identical key/value equality across Go and TS
            const tsCanon = JSON.parse(JSON.stringify(tsRes));
            assert.deepStrictEqual(tsCanon, goMap[key], `Go <-> TS parity mismatch on ${key}`);
            checked++;
          }
        }
      }
    }
  }
  assert.equal(checked, 10080);
});
