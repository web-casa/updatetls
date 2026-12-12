import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { csvBoolean, csvNumber, csvText, safeFilenameToken } from '../src/lib/csv.ts';

const root = process.cwd();

test('data/benchmarks-latest.json has valid schema, canonical groups, and positive verified latencies', () => {
  const raw = JSON.parse(fs.readFileSync(path.join(root, 'data/benchmarks-latest.json'), 'utf8'));
  assert.equal(raw.schema, 'updatetls.benchmarks.v1');
  assert.ok(raw.metadata.stacksTested >= 5);
  assert.ok(Array.isArray(raw.wireSizes) && raw.wireSizes.length >= 4);
  assert.ok(Array.isArray(raw.results) && raw.results.length >= 20);

  const okRows = raw.results.filter((r: { status: string }) => r.status === 'ok');
  assert.equal(okRows.length, raw.metadata.totalMeasuredCases);
  for (const r of okRows) {
    assert.ok(r.p50Ms > 0 && r.p95Ms >= r.p50Ms && r.p99Ms >= r.p95Ms, `ordered percentiles for ${r.stack} ${r.groupName}`);
    assert.ok(r.clientHelloRecordBytes > 0 && r.serverHelloRecordBytes > 0);
  }
});

test('CSV helpers neutralize formula injection on text while preserving negative numeric deltas', () => {
  assert.equal(csvText('=CMD|calc'), "'=CMD|calc");
  assert.equal(csvText('  +1+1'), "'  +1+1");
  assert.equal(csvText('-evil'), "'-evil");
  assert.equal(csvText('a,b"c'), '"a,b""c"');
  // Negative numbers MUST stay raw numeric literals, never prefixed with single quote
  assert.equal(csvNumber(-18.6), '-18.6');
  assert.equal(csvNumber(0.63), '0.63');
  assert.equal(csvNumber(Number.NaN), '');
  assert.equal(csvBoolean(true), 'true');
  assert.equal(csvBoolean(false), 'false');
  assert.equal(safeFilenameToken('2026-12-12/../../x'), '2026-12-12....x');
});
