import path from 'node:path';
import { expect, test } from '@playwright/test';

const FIXTURES = path.resolve(process.cwd(), 'tests/e2e/fixtures');

test.describe('UpdateTLS Core Routes, Privacy & Zero External Fonts', () => {
  const routes = ['/en/', '/zh/', '/en/audit/', '/zh/audit/', '/en/generator/', '/zh/matrix/', '/en/chrome-2027/'];

  for (const route of routes) {
    test(`renders ${route} cleanly with zero Google Fonts requests and zero page errors`, async ({ page }) => {
      const pageErrors: string[] = [];
      const forbiddenRequests: string[] = [];

      page.on('pageerror', (err) => pageErrors.push(err.message));
      page.on('request', (req) => {
        const url = req.url();
        if (/fonts\.googleapis\.com|fonts\.gstatic\.com/i.test(url)) {
          forbiddenRequests.push(url);
        }
      });

      const resp = await page.goto(route, { waitUntil: 'networkidle' });
      expect(resp?.status()).toBe(200);
      expect(forbiddenRequests).toEqual([]);
      expect(pageErrors).toEqual([]);
    });
  }
});

test.describe('UpdateTLS Lab Badges, Matrix Dual Timestamps & CQRP MTC', () => {
  test('generator shows honest Container Image Lab, Distro Systemd, and Crash Guard verified badges', async ({ page }) => {
    await page.goto('/en/generator/', { waitUntil: 'networkidle' });

    // Debian 13 + OpenSSH -> verified on real OVH PVE systemd container
    await page.locator('[data-svc-opt="openssh"]').click();
    await expect(page.locator('#gen-lab-pill')).toContainText('DISTRO SYSTEMD VERIFIED');
    await expect(page.locator('#gen-lab-meta')).toContainText('ovh-pve-systemd');

    // Alpine 3.24 + Nginx -> verified on real nginx:1.28-alpine container with rollback
    await page.locator('[data-os-opt="alpine-3-24"]').click();
    await page.locator('[data-svc-opt="nginx"]').click();
    await expect(page.locator('#gen-lab-pill')).toContainText('CONTAINER IMAGE LAB VERIFIED');
    await expect(page.locator('#gen-lab-meta')).toContainText('nginx:1.28-alpine');

    // Debian 12 + Nginx -> negative crash guard verified on nginx:1.28-bookworm
    await page.locator('[data-os-opt="debian-12"]').click();
    await expect(page.locator('#gen-lab-pill')).toContainText('LAB VERIFIED CRASH GUARD');
  });

  test('matrix displays Silastron dual timestamps, OpenSSL 4.0/4.1, and multi-dimensional distro pills', async ({ page }) => {
    await page.goto('/zh/matrix/', { waitUntil: 'networkidle' });
    await expect(page.locator('body')).toContainText('人工核验：2026-12-10');
    await expect(page.locator('body')).toContainText('上游版本同步：2026-12-10');
    await expect(page.locator('body')).toContainText('OpenSSL 4.0 / 4.1');
    await expect(page.locator('body')).toContainText('Go/Rust Static:');
  });

  test('chrome-2027 page surfaces live CQRP MTC Cosigners snapshot', async ({ page }) => {
    await page.goto('/en/chrome-2027/', { waitUntil: 'networkidle' });
    await expect(page.locator('#cqrp-mtc')).toContainText('CQRP Policy 1.0.0');
    await expect(page.locator('#cqrp-mtc')).toContainText('DigiCert');
    await expect(page.locator('#cqrp-mtc')).toContainText('TrustAsia');
  });
});

test.describe('Browser Offline Audit Workbench — Zero Upload, IndexedDB, Semantic Diff & CBOM Interop', () => {
  test('persists local report.json in IndexedDB, rejects cross-host diff, and distinguishes IMPROVED vs EVIDENCE STRENGTHENED', async ({ page }) => {
    const uploadRequests: string[] = [];
    page.on('request', (req) => {
      if (req.method() !== 'GET' && req.method() !== 'HEAD') {
        uploadRequests.push(`${req.method()} ${req.url()}`);
      }
    });

    await page.goto('/en/audit/', { waitUntil: 'networkidle' });

    // 1. Load Before report locally (zero upload)
    await page.locator('#file-before').setInputFiles(path.join(FIXTURES, 'host-a-before.json'));
    await expect(page.locator('#audit-source-tag')).toContainText('0B UPLOADED');
    expect(uploadRequests).toEqual([]);

    // 2. Reload page and verify IndexedDB persistence restores the real local snapshot!
    await page.reload({ waitUntil: 'networkidle' });
    await expect(page.locator('#audit-source-tag')).toContainText('0B UPLOADED');
    await expect(page.locator('#audit-rows')).toContainText('Nginx HTTPS 443');

    // 3. Load DIFFERENT redacted host into After slot -> MUST block as INCOMPARABLE
    await page.locator('#file-after').setInputFiles(path.join(FIXTURES, 'host-b-different.json'));
    await expect(page.locator('#diff-headline')).toContainText('INCOMPARABLE: different hosts detected');

    // 4. Load SAME host After report -> MUST show both IMPROVED and EVIDENCE STRENGTHENED
    await page.locator('#file-after').setInputFiles(path.join(FIXTURES, 'host-a-after.json'));
    await expect(page.locator('#diff-headline')).toContainText('Improved: 1');
    await expect(page.locator('#diff-headline')).toContainText('Evidence+: 1');
    await expect(page.locator('#diff-rows')).toContainText('IMPROVED');
    await expect(page.locator('#diff-rows')).toContainText('EVIDENCE STRENGTHENED');

    // 5. Clear local IndexedDB cleanly
    await page.locator('#btn-clear-idb').click();
    await expect(page.locator('#audit-source-tag')).toContainText('DEMO SAMPLE');
    expect(uploadRequests).toEqual([]);
  });

  test('imports external Trivy v0.77 and CBOMkit 2.5 CycloneDX CBOMs offline', async ({ page }) => {
    await page.goto('/en/audit/', { waitUntil: 'networkidle' });

    await page.locator('#file-before').setInputFiles(path.join(FIXTURES, 'trivy-v077-cbom.json'));
    await expect(page.locator('#audit-rows')).toContainText('ML-KEM-768');
    await expect(page.locator('#audit-rows')).toContainText('RSA-2048');

    await page.locator('#file-before').setInputFiles(path.join(FIXTURES, 'cbomkit-250-cbom.json'));
    await expect(page.locator('#audit-rows')).toContainText('ECDSA-P256');
  });
});
