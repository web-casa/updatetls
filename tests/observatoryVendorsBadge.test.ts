import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  formatObservedDate,
  isObservationStale,
  renderStatusBadgeSvg,
} from '../src/lib/badgeSvg.ts';
import { STATIC_SITEMAP_PATHS } from '../src/lib/seoSitemap.ts';

const ROOT = path.resolve(import.meta.dirname, '..');

test('data/vendors.json has 10 valid vendors, https sources, and byte-identical Go embed copy', () => {
  const rootBuf = fs.readFileSync(path.join(ROOT, 'data/vendors.json'));
  const embBuf = fs.readFileSync(path.join(ROOT, 'engine/pkg/catalog/data/vendors.json'));
  assert.ok(rootBuf.equals(embBuf), 'engine/pkg/catalog/data/vendors.json must match data/vendors.json');

  const doc = JSON.parse(rootBuf.toString('utf8')) as {
    schema: string;
    vendors: Array<{
      slug: string;
      officialSources: Array<{ url: string; publishedAt: string }>;
      observedEndpoint: { host: string; scannedAt: string; negotiatedGroup: string };
    }>;
  };
  assert.equal(doc.schema, 'updatetls.vendors.v1');
  assert.equal(doc.vendors.length, 10);

  const slugs = new Set<string>();
  const sitemapSet = new Set<string>(STATIC_SITEMAP_PATHS);
  for (const v of doc.vendors) {
    assert.ok(!slugs.has(v.slug), `duplicate vendor slug ${v.slug}`);
    slugs.add(v.slug);
    assert.ok(sitemapSet.has(`vendors/${v.slug}`), `vendor ${v.slug} missing from STATIC_SITEMAP_PATHS`);
    assert.ok(v.officialSources.length >= 1, `vendor ${v.slug} missing officialSources`);
    for (const s of v.officialSources) {
      assert.ok(s.url.startsWith('https://'), `non-https official source on ${v.slug}: ${s.url}`);
      assert.match(s.publishedAt, /^\d{4}-\d{2}-\d{2}$/);
    }
    assert.ok(v.observedEndpoint.host.includes('.'));
    assert.ok(v.observedEndpoint.negotiatedGroup.length > 0);
  }
});

test('data/observatory-latest.json is internally consistent and reproducible from full samples', () => {
  const doc = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/observatory-latest.json'), 'utf8')) as {
    metadata: {
      schema: string;
      trancoListId: string;
      targetCount: number;
      evaluatedCount: number;
      budgetExhaustedCount: number;
      failedCount: number;
    };
    summary: { pqcHybrid: { num: number; den: number } };
    samples: Array<{ status: string; isHybridMlKem?: boolean }>;
  };

  assert.equal(doc.metadata.schema, 'updatetls.observatory.v1');
  assert.ok(doc.metadata.trancoListId.length >= 4);
  assert.equal(doc.samples.length, doc.metadata.targetCount);
  assert.equal(
    doc.metadata.evaluatedCount + doc.metadata.budgetExhaustedCount + doc.metadata.failedCount,
    doc.metadata.targetCount
  );

  const recomputedHybrid = doc.samples.filter((s) => s.status === 'ok' && s.isHybridMlKem).length;
  assert.equal(recomputedHybrid, doc.summary.pqcHybrid.num);
  assert.equal(doc.metadata.evaluatedCount, doc.summary.pqcHybrid.den);
});

test('data/observatory-cn-latest.json is internally consistent and matches data/cn-500-sources.csv', () => {
  const csvLines = fs
    .readFileSync(path.join(ROOT, 'data/cn-500-sources.csv'), 'utf8')
    .trim()
    .split(/\r?\n/);
  assert.equal(csvLines.length, 501, 'cn-500-sources.csv must have header + 500 domains');

  const doc = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/observatory-cn-latest.json'), 'utf8')) as {
    metadata: {
      schema: string;
      trancoListId: string;
      targetCount: number;
      evaluatedCount: number;
      budgetExhaustedCount: number;
      failedCount: number;
    };
    summary: {
      pqcHybrid: { num: number; den: number };
      tlcpServerHelloObserved?: { num: number; den: number };
    };
    samples: Array<{ status: string; isHybridMlKem?: boolean; tlcpStatus?: string; category?: string }>;
  };

  assert.equal(doc.metadata.schema, 'updatetls.observatory.v1');
  assert.equal(doc.metadata.targetCount, 500);
  assert.equal(doc.samples.length, 500);
  assert.equal(
    doc.metadata.evaluatedCount + doc.metadata.budgetExhaustedCount + doc.metadata.failedCount,
    doc.metadata.targetCount
  );

  const recomputedHybrid = doc.samples.filter((s) => s.status === 'ok' && s.isHybridMlKem).length;
  assert.equal(recomputedHybrid, doc.summary.pqcHybrid.num);
  assert.equal(doc.metadata.evaluatedCount, doc.summary.pqcHybrid.den);

  assert.ok(doc.summary.tlcpServerHelloObserved, 'CN observatory must include tlcpServerHelloObserved summary');
  const recomputedTlcp = doc.samples.filter((s) => s.status === 'ok' && s.tlcpStatus === 'observed_server_hello').length;
  assert.equal(recomputedTlcp, doc.summary.tlcpServerHelloObserved.num);
});

test('SVG badge renderer neutralizes XSS payloads and enforces 30-day stale threshold', () => {
  const evil = renderStatusBadgeSvg('<script>alert(1)</script>', '"><image href=javascript:alert(1) onload=x>', 'ok');
  assert.ok(evil.startsWith('<svg '));
  assert.ok(!evil.toLowerCase().includes('<script'));
  assert.ok(!evil.toLowerCase().includes('onload='));
  assert.ok(!evil.toLowerCase().includes('javascript:'));
  assert.ok(!evil.includes('<!'));
  assert.ok(!evil.includes('<?'));

  const now = Date.parse('2026-12-12T00:00:00Z');
  assert.equal(isObservationStale('2026-12-11T19:00:00Z', now, 30), false);
  assert.equal(isObservationStale('2026-11-01T00:00:00Z', now, 30), true);
  assert.equal(formatObservedDate('2026-12-11T19:48:42Z'), '2026-12-11');
});
