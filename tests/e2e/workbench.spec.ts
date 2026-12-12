import path from 'node:path';
import { expect, test } from '@playwright/test';

const FIXTURES = path.resolve(process.cwd(), 'tests/e2e/fixtures');

test.describe('UpdateTLS Core Routes, Privacy & Zero External Fonts', () => {
  const routes = [
    '/en/',
    '/zh/',
    '/en/audit/',
    '/zh/audit/',
    '/en/generator/',
    '/zh/matrix/',
    '/en/chrome-2027/',
    '/en/docs/',
    '/zh/docs/',
    '/en/docs/libraries/openssl-3-5/',
    '/zh/docs/libraries/openssl-3-5/',
    '/en/docs/glossary/',
    '/zh/docs/glossary/',
    '/en/docs/graph/',
    '/zh/docs/graph/',
    '/en/docs/methodology/',
  ];

  for (const route of routes) {
    test(`renders ${route} cleanly with zero Google Fonts requests and zero page errors`, async ({ page }) => {
      const pageErrors: string[] = [];
      const cspErrors: string[] = [];
      const forbiddenRequests: string[] = [];

      page.on('pageerror', (err) => pageErrors.push(err.message));
      page.on('console', (msg) => {
        if (msg.type() === 'error' && /Content Security Policy/i.test(msg.text())) {
          cspErrors.push(msg.text());
        }
      });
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
      expect(cspErrors).toEqual([]);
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
    await expect(page.locator('body')).toContainText(/人工核验：\d{4}-\d{2}-\d{2}/);
    await expect(page.locator('body')).toContainText(/上游版本同步：\d{4}-\d{2}-\d{2}/);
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

test.describe('Bilingual Starlight Wiki Knowledge Base, 301 Redirects & Version Range API', () => {
  test('legacy /matrix/<slug>/ redirects via single-hop 301 to canonical /docs/<topic>/<slug>/', async ({ request }) => {
    const enRes = await request.get('/en/matrix/openssl-3-5/', { maxRedirects: 0 });
    expect(enRes.status()).toBe(301);
    expect(enRes.headers()['location']).toBe('/en/docs/libraries/openssl-3-5/');

    const zhRes = await request.get('/zh/matrix/debian-13/', { maxRedirects: 0 });
    expect(zhRes.status()).toBe(301);
    expect(zhRes.headers()['location']).toBe('/zh/docs/distros/debian-13/');

    const missRes = await request.get('/en/matrix/does-not-exist/', { maxRedirects: 0 });
    expect(missRes.status()).toBe(404);
  });

  test('/api/v1/check-version enforces validation, returns deterministic verdicts, and sets Cache-Control: no-store', async ({ request }) => {
    const ok = await request.get('/api/v1/check-version?product=openssl&version=3.5.0-1deb13u1');
    expect(ok.status()).toBe(200);
    expect(ok.headers()['cache-control']).toContain('no-store');
    const body = await ok.json();
    expect(body.state).toBe('default_enabled');
    expect(body.evidenceState).toBe('capable');
    expect(body.activationStatus).toBe('unknown');

    const backport = await request.get('/api/v1/check-version?product=openssl&version=3.2.2-6.el9_6&distro=rhel-9');
    expect(backport.status()).toBe(200);
    const bpBody = await backport.json();
    expect(bpBody.state).toBe('possible_backport');
    expect(bpBody.evidenceState).toBe('unknown');

    const badParam = await request.get('/api/v1/check-version?product=openssl&version=3.5.0&bogus=1');
    expect(badParam.status()).toBe(400);

    const unknownProd = await request.get('/api/v1/check-version?product=nonexistent-crypto&version=1.0.0');
    expect(unknownProd.status()).toBe(404);
  });

  test('Wiki article renders homepage-matched header/footer, default light Axnix theme, VersionChecker, :::claim, WikiLinks, language switch, and .md twin', async ({ page, request }) => {
    await page.goto('/en/docs/libraries/openssl-3-5/', { waitUntil: 'networkidle' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await expect(page.locator('.ax-strip')).toContainText('CHROME POLICY (MAR 15, 2027)');
    await expect(page.locator('.ax-nav-pill')).toBeVisible();
    await expect(page.locator('footer.ax-footer')).toContainText('UpdateTLS');
    await expect(page.locator('aside.claim--live_tested')).toBeVisible();
    await expect(page.locator('a.wikilink').first()).toBeVisible();

    // Test interactive VersionChecker hitting same-origin /api/v1/check-version
    await page.locator('[data-vc-widget] input[name="version"]').fill('3.5.0-1deb13u1');
    await page.locator('[data-vc-submit]').click();
    await expect(page.locator('[data-vc-out]')).toContainText('default_enabled');
    await expect(page.locator('[data-vc-out]')).toContainText('activation: unknown');

    // Verify manual dark mode toggle works and persists while defaulting to light
    await page.locator('starlight-obsidian-theme-select button').first().click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await page.locator('starlight-obsidian-theme-select button').first().click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');

    // Verify homepage-style language switch points directly to Chinese twin
    const langSwitch = page.locator('[data-ax-lang-switch]').first();
    await expect(langSwitch).toBeVisible();
    await langSwitch.click();
    await page.waitForURL('**/zh/docs/libraries/openssl-3-5/');
    await expect(page.locator('h1')).toContainText('OpenSSL 3.5 LTS');
    await expect(page.locator('footer.ax-footer')).toContainText('离线探针 0 字节外发');

    // Verify plain-Markdown twin is served cleanly
    const mdRes = await request.get('/en/docs/libraries/openssl-3-5.md');
    expect(mdRes.status()).toBe(200);
    expect(await mdRes.text()).toContain('# OpenSSL 3.5 LTS');
  });

  test('Pagefind offline search finds entries in both English and Chinese', async ({ page }) => {
    await page.goto('/en/docs/', { waitUntil: 'networkidle' });
    await page.locator('site-search button[data-open-modal]').first().click();
    const enInput = page.locator('dialog[open] input[type="text"], dialog[open] input[type="search"]').first();
    await enInput.fill('OpenSSL');
    await expect(page.locator('dialog[open]')).toContainText('OpenSSL 3.5 LTS', { timeout: 10000 });

    await page.goto('/zh/docs/', { waitUntil: 'networkidle' });
    await page.locator('site-search button[data-open-modal]').first().click();
    const zhInput = page.locator('dialog[open] input[type="text"], dialog[open] input[type="search"]').first();
    await zhInput.fill('国密');
    await expect(page.locator('dialog[open]')).toContainText(/Tongsuo|GmSSL|openHiTLS/, { timeout: 10000 });
  });

  test('Knowledge Graph renders precomputed SVG nodes from /en/docs/graph.json and sitemaps contain canonical /docs/ URLs only', async ({ page, request }) => {
    await page.goto('/en/docs/graph/', { waitUntil: 'networkidle' });
    await expect(page.locator('.kg__svg a.kg-node').first()).toBeVisible({ timeout: 10000 });

    const enSitemap = await (await request.get('/sitemap-en.xml')).text();
    expect(enSitemap).toContain('/en/docs/libraries/openssl-3-5/');
    expect(enSitemap).not.toContain('/en/matrix/openssl-3-5/');

    const zhSitemap = await (await request.get('/sitemap-zh.xml')).text();
    expect(zhSitemap).toContain('/zh/docs/libraries/openssl-3-5/');
    expect(zhSitemap).not.toContain('/zh/matrix/openssl-3-5/');
  });

  test('Mobile & mid-width Wiki viewports keep Ctrl+K search modal, drawer close button, and TOC accessible', async ({ page }) => {
    // 1100px (between 64rem=1024px and 72rem=1152px): mobile TOC bar stays visible
    await page.setViewportSize({ width: 1100, height: 800 });
    await page.goto('/en/docs/libraries/openssl-3-5/', { waitUntil: 'networkidle' });
    await expect(page.locator('.ax-mobile-toc-bar mobile-starlight-toc')).toBeVisible();

    // 390px mobile viewport: Ctrl+K opens a visible Pagefind dialog even when drawer is closed
    await page.setViewportSize({ width: 390, height: 800 });
    await page.goto('/en/docs/libraries/openssl-3-5/', { waitUntil: 'networkidle' });
    await page.keyboard.press('Control+k');
    await expect(page.locator('dialog[open]')).toBeVisible();
    await page.keyboard.press('Escape');

    // Open mobile drawer and verify explicit close button works
    await page.locator('.ax-drawer-open-btn').click();
    await expect(page.locator('.ax-drawer-close-btn')).toBeVisible();
    await page.locator('.ax-drawer-close-btn').click();
  });

  test('Distro and OpenSSL sidebar subgroups collapse by default and auto-expand active family', async ({ page }) => {
    await page.goto('/en/docs/distros/almalinux-8/', { waitUntil: 'networkidle' });
    await expect(page.locator('h1')).toContainText('AlmaLinux 8 (EL8)');

    // Active AlmaLinux family subgroup is auto-expanded; sibling Rocky Linux subgroup stays collapsed
    const almaGroup = page.locator('.ax-sidebar details', { has: page.locator('> summary', { hasText: 'AlmaLinux' }) }).first();
    await expect(almaGroup).toHaveAttribute('open', '');
    await expect(almaGroup).toContainText('AlmaLinux 10 (EL10)');
    await expect(almaGroup).toContainText('AlmaLinux 9 (EL9)');
    await expect(almaGroup).toContainText('AlmaLinux 8 (EL8)');

    const rockyGroup = page.locator('.ax-sidebar details', { has: page.locator('> summary', { hasText: 'Rocky Linux' }) }).first();
    await expect(rockyGroup).not.toHaveAttribute('open', '');

    // Oracle Linux 9 & openEuler 24.03 LTS & Alpine 3.22 docs render cleanly
    await page.goto('/zh/docs/distros/oracle-linux-9/', { waitUntil: 'networkidle' });
    await expect(page.locator('h1')).toContainText('Oracle Linux 9 (EL9)');

    await page.goto('/zh/docs/distros/openeuler-24-03-lts/', { waitUntil: 'networkidle' });
    await expect(page.locator('h1')).toContainText('openEuler 24.03 LTS');

    // OpenSSL subgroup under Cryptographic Libraries collapses by default and expands on OpenSSL pages
    await page.goto('/en/docs/libraries/openssl-3-5/', { waitUntil: 'networkidle' });
    const opensslGroup = page.locator('.ax-sidebar details', { has: page.locator('> summary', { hasText: 'OpenSSL' }) }).first();
    await expect(opensslGroup).toHaveAttribute('open', '');
    await expect(opensslGroup).toContainText('OpenSSL 4.0 / 4.1');
    await expect(opensslGroup).toContainText('OpenSSL 3.5 LTS');
  });

  test('Declarative Generator renders 9 services (Traefik/Envoy), bilingual ZH copy, multi-entry Lab evidence & canonical artifact', async ({ page }) => {
    await page.goto('/zh/generator/', { waitUntil: 'networkidle' });
    // Default Debian 13 + Nginx has OVH-PVE live systemd verification badge
    await expect(page.locator('#gen-verdict-title')).toContainText('原生 Nginx');
    await expect(page.locator('#gen-artifact-hash')).toContainText('sha256:');
    await expect(page.locator('#gen-lab-pill')).toContainText('DISTRO SYSTEMD VERIFIED');

    // Switch to Alpine 3.24 + Traefik + pqc-required -> verified Lab pass with exact dynamic YAML artifact
    await page.locator('[data-os-opt="alpine-3-24"]').click();
    await page.locator('[data-svc-opt="traefik"]').click();
    await page.locator('[data-pol-opt="pqc-required"]').click();
    await expect(page.locator('#gen-artifact-content')).toContainText('minVersion: VersionTLS13');
    await expect(page.locator('#gen-artifact-content')).toContainText('X25519MLKEM768');
    await expect(page.locator('#gen-lab-pill')).toContainText('CONTAINER IMAGE LAB VERIFIED');

    // Switch to Envoy -> verified BoringSSL tls_params artifact
    await page.locator('[data-svc-opt="envoy"]').click();
    await expect(page.locator('#gen-artifact-content')).toContainText('ecdh_curves: ["X25519MLKEM768"]');
    await expect(page.locator('#gen-lab-pill')).toContainText('CONTAINER IMAGE LAB VERIFIED');

    // Switch to Debian 13 + PostgreSQL + pqc-required -> per-service capability model blocks stock PG 17!
    await page.locator('[data-os-opt="debian-13"]').click();
    await page.locator('[data-svc-opt="postgresql"]').click();
    await expect(page.locator('#gen-artifact-hash')).toContainText('策略已阻断');
  });

  test('/api/v1/recipe enforces strict parameter validation and returns canonical artifact + Lab evidence', async ({ request }) => {
    const ok = await request.get('/api/v1/recipe?os=alpine-3-24&service=traefik&policy=pqc-required&lang=zh');
    expect(ok.status()).toBe(200);
    const body = await ok.json();
    expect(body.actionable).toBe(true);
    expect(body.artifactHash).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(body.labVerified.length).toBeGreaterThanOrEqual(1);
    expect(body.labVerified[0].artifactMatches).toBe(true);

    // Unknown OS -> 400 fail-closed
    const badOs = await request.get('/api/v1/recipe?os=windows-95&service=nginx');
    expect(badOs.status()).toBe(400);
    expect((await badOs.json()).code).toBe('unknown_os');

    // Duplicate param -> 400 fail-closed
    const dup = await request.get('/api/v1/recipe?os=debian-13&os=ubuntu-2604&service=nginx');
    expect(dup.status()).toBe(400);
    expect((await dup.json()).code).toBe('duplicate_param');

    // Unknown param -> 400 fail-closed
    const unk = await request.get('/api/v1/recipe?os=debian-13&service=nginx&foo=bar');
    expect(unk.status()).toBe(400);
    expect((await unk.json()).code).toBe('unknown_param');
  });

  test('/zh/gm/ hub, GM/T generator track & /api/v1/recipe GM policies render accurately', async ({ page, request }) => {
    await page.goto('/zh/gm/', { waitUntil: 'networkidle' });
    await expect(page.locator('body')).toContainText('NET-01');
    await expect(page.locator('body')).toContainText('DEV-01');
    await expect(page.locator('body')).toContainText('linux/loong64');
    await expect(page.locator('body')).toContainText('84 个公钥候选');
    await expect(page.locator('body')).toContainText('银河麒麟');
    await expect(page.locator('body')).toContainText('UnionTech UOS Server 20');
    await expect(page.locator('body')).toContainText('OpenAnolis');

    // Deep-link into GM track on /zh/generator/
    await page.goto('/zh/generator/?policy=gm-tlcp&service=tongsuo-gateway&os=openeuler-2403-lts', { waitUntil: 'networkidle' });
    await expect(page.locator('#gen-artifact-content')).toContainText('enable_ntls on;');
    await expect(page.locator('#gen-artifact-content')).toContainText('ssl_sign_certificate');

    // Switch to strict RFC 8998 -> MUST NOT emit curveSM2MLKEM768
    await page.locator('[data-pol-opt="gm-rfc8998"]').click();
    await expect(page.locator('#gen-artifact-content')).toContainText('TLS_SM4_GCM_SM3');
    await expect(page.locator('#gen-artifact-content')).not.toContainText('curveSM2MLKEM768');

    // REST API check on gm-rfc8998 + kylin-v10-sp3 + haproxy L4 SNI passthrough
    const gmApi = await request.get('/api/v1/recipe?os=kylin-v10-sp3&service=haproxy&policy=gm-tlcp&lang=zh');
    expect(gmApi.status()).toBe(200);
    const gmBody = await gmApi.json();
    expect(gmBody.policyTrack).toBe('gm');
    expect(gmBody.actionable).toBe(true);
    expect(gmBody.artifact.content).toContain('req_ssl_sni');
  });

  test('/zh/audit/ renders local MiPing & Xinchuang read-only panel offline with zero XSS', async ({ page }) => {
    await page.goto('/zh/audit/', { waitUntil: 'networkidle' });
    const mipingFixture = {
      schema: 'updatetls.audit.v1',
      probeVersion: 'v2.12.0-e2e',
      evaluatedPolicy: 'gmt-tlcp',
      redactionMode: 'full',
      hostname: '[REDACTED-HOST]',
      os: 'openEuler 24.03 LTS',
      kernel: '6.6.0',
      arch: 'arm64',
      scannedAt: '2026-12-10T10:00:00Z',
      xinchuang: {
        provenance: 'live_host',
        cpuVendor: 'Kunpeng / HiSilicon (ARM implementer 0x48 candidate)',
        cpuFlagsGm: ['sm3', 'sm4'],
        gmKernelStatus: 'available',
        sm3Drivers: ['sm3-ce'],
        sm4Drivers: ['sm4-ce'],
      },
      miping: {
        schema: 'updatetls.miping.v1',
        standard: 'GB/T 39786-2021 & GM/T 0115-2021',
        disclaimer: '仅用于技术辅助自查，不替代正式密评报告。',
        disclaimerEn: 'Technical self-check only.',
        tracks: [{ track: 'gm-commercial', status: 'evidence_partial', detail: 'TLCP server verified' }],
        controls: [
          {
            controlId: 'NET-01',
            layer: '网络和通信安全',
            title: '通信双方身份鉴别',
            titleEn: 'Peer Identity',
            status: 'evidence_partial',
            summary: '服务端 SM2 验签通过，双向鉴别须人工复核。',
          },
          {
            controlId: 'DEV-01',
            layer: '设备和计算安全',
            title: '密码模块与硬件支撑',
            titleEn: 'Host Crypto Modules',
            status: 'manual_review_required',
            summary: '已采集内核 SM3/SM4 与鲲鹏只读元数据。<img src=x onerror=alert(1)>',
          },
        ],
      },
      findings: [
        {
          id: 'live-tlcp-1',
          category: 'Live Endpoint (GM/T TLCP)',
          name: 'GM/T Endpoint 127.0.0.1:443 (tlcp)',
          version: 'TLCP 1.1',
          evidenceState: 'classical_only',
          evidenceKind: 'negotiated',
          evidenceLabel: 'TLCP 1.1 Verified',
          method: 'Tongsuo 8.5.0 NTLS',
          source: '127.0.0.1:443',
          confidence: 'high',
          summary: 'Verified SM2 dual-cert handshake.',
          evidenceDetail: 'cipher=ECC-SM2-SM4-GCM-SM3',
          limitations: 'Classical SM2 only.',
          algorithmsFound: ['ECC-SM2-SM4-GCM-SM3'],
          remediation: 'Track NGCC 2027.',
        },
      ],
    };

    const fileInput = page.locator('#file-before');
    await fileInput.setInputFiles({
      name: 'miping-report.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(mipingFixture), 'utf8'),
    });

    await expect(page.locator('#miping-panel')).toBeVisible();
    await expect(page.locator('#miping-standard')).toContainText('GB/T 39786-2021');
    await expect(page.locator('#miping-controls')).toContainText('NET-01');
    await expect(page.locator('#miping-controls')).toContainText('DEV-01');
    await expect(page.locator('#xinchuang-box')).toContainText('Kunpeng');
    await expect(page.locator('#xinchuang-box')).toContainText('sm3, sm4');
    // Verify <img onerror> payload was rendered strictly as escaped text (0 injected img elements)
    await expect(page.locator('#miping-controls img')).toHaveCount(0);
  });

  test('Homepage online scanner exposes 8 protocols, rejects invalid protocol/port on /api/scan, and renders DNS/STARTTLS cards with zero XSS', async ({ page, request }) => {
    // 1. Server-side fail-closed validation on /api/scan
    const badProto = await request.post('/api/scan', {
      data: { host: 'example.com', protocol: 'ssh' },
    });
    expect(badProto.status()).toBe(400);

    const conflictPort = await request.post('/api/scan', {
      data: { host: 'example.com:443', protocol: 'doq' },
    });
    expect(conflictPort.status()).toBe(400);

    const blockedPort = await request.post('/api/scan', {
      data: { host: 'example.com:5432' },
    });
    expect(blockedPort.status()).toBe(400);

    // 2. UI protocol selector (8 on /en/, 6 on /zh/ with DoT/DoQ hidden) + security boundary notice + XSS-safe rendering
    await page.goto('/en/', { waitUntil: 'networkidle' });
    await expect(page.locator('#protocol-selector .protocol-mode-btn')).toHaveCount(8);

    await page.goto('/zh/', { waitUntil: 'networkidle' });
    await expect(page.locator('#protocol-selector .protocol-mode-btn')).toHaveCount(6);
    await expect(page.locator('#scan-boundary-note')).toContainText('updatetls probe');

    // Switch to SMTP STARTTLS (587)
    await page.locator('[data-scan-protocol="smtp-starttls"]').click();
    await expect(page.locator('#scan-protocol-prefix')).toHaveText('smtp://');

    const capturedBodies: Array<{ host?: string; protocol?: string }> = [];
    await page.route('**/api/scan', async (route) => {
      capturedBodies.push(route.request().postDataJSON() as { host?: string; protocol?: string });
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          schema: 'updatetls.scan.v1',
          probeEngine: 'UpdateTLS Unified Engine (go1.27.5)',
          scannedAt: '2026-12-10T11:00:00Z',
          host: 'mail.example.com',
          port: 587,
          protocolKind: 'smtp-starttls',
          pinnedIp: '93.184.216.34',
          allResolvedIps: ['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946'],
          tls: {
            version: 'TLSv1.3',
            cipherSuite: 'TLS_AES_128_GCM_SHA256',
            negotiatedGroup: 'X25519MLKEM768',
            isHybridMlKem: true,
            isPureMlKem: false,
            alpn: '',
            chainVerifiedSystem: true,
            handshakeMs: 42,
          },
          dimensions: {
            defaultKex: { group: 'X25519MLKEM768', tier: 'hybrid_pqc' },
            hybridPqc: { supported: true, group: 'X25519MLKEM768' },
            purePqc: { status: 'not_supported' },
            classicalFallback: { supported: true, group: 'X25519' },
            authentication: { type: 'classical_x509', leafKeyDetail: 'ECDSA P-256', chrome2027Status: 'not_affected_verified' },
          },
          handshakeWire: {
            pqc: { clientHelloRecordBytes: 1520, helloRetryObserved: false },
            classical: { clientHelloRecordBytes: 300 },
            clientHelloDeltaBytes: 1220,
            observation: 'Initial ClientHello measured 1520B.',
          },
          edgeVsOrigin: { httpProbeStatus: 'skipped', summary: 'Non-HTTPS port skipped.' },
          http3Quic: { status: 'skipped' },
          chrome2027: {
            status: 'not_affected_verified',
            statusLabel: 'Not Affected',
            summary: 'Verified against Chrome Root Store.',
            chromeRootStoreVersion: 'chrome-root-store-v45',
            verifiedPathCount: 1,
            servedChain: [],
          },
          starttls: {
            protocol: 'smtp-starttls',
            banner: '220 mail.example.com <img src=x onerror=window.__xss=1>',
            starttlsAdvertised: true,
            upgraded: true,
            unexpectedPreTlsBytesObserved: false,
          },
          legacyTls: {
            overallStatus: 'peer_rejected_version',
            tls10: { status: 'rejected', reasonCode: 'alert_protocol_version' },
            tls11: { status: 'rejected', reasonCode: 'alert_protocol_version' },
            summary: 'Peer explicitly rejected TLS 1.0 and 1.1 with alert 70.',
          },
          dualStack: {
            status: 'dual_stack_different',
            ipv4Count: 1,
            ipv6Count: 1,
            primary: { ip: '93.184.216.34', family: 'ipv4', tlsVersion: 'TLSv1.3', negotiatedGroup: 'X25519MLKEM768' },
            secondary: { ip: '2606:2800:220:1:248:1893:25c8:1946', family: 'ipv6', tlsVersion: 'TLSv1.3', negotiatedGroup: 'X25519' },
            differences: ['negotiated_group (X25519MLKEM768 vs X25519) <script>window.__xss=2</script>'],
            summary: 'Dual-stack endpoints exhibited observable differences.',
          },
          dnsSecurity: {
            status: 'ok',
            queriesUsed: 6,
            dnssec: { status: 'observed_ad_from_configured_resolver', adBitObserved: true, dsAlgorithms: [{ algorithm: 13, name: 'ECDSAP256SHA256', weak: false }], dnskeyAlgorithms: [], weakAlgorithms: [] },
            httpsSvcb: { status: 'skipped', alpns: [], records: [] },
            caa: { status: 'present', matchedDomain: 'example.com', recordsCount: 1, issue: ['letsencrypt.org <img src=x onerror=window.__xss=3>'], issueWild: [], iodef: [] },
            daneTlsa: { status: 'present', queryName: '_587._tcp.mail.example.com', records: [{ usage: 3, usageLabel: 'DANE-EE (3)', selector: 1, selectorLabel: 'SPKI (1)', matchingType: 1, matchingLabel: 'SHA-256 (1)', certDataLen: 32 }] },
            mtaSts: { status: 'present', queryName: '_mta-sts.mail.example.com', version: 'STSv1', policyId: '20261210<svg onload=window.__xss=4>' },
            summary: 'DNS security records checked.',
          },
        }),
      });
    });

    await page.locator('#scan-host-input').fill('mail.example.com');
    await page.locator('#scan-submit-btn').click();

    await expect(page.locator('#obs-advanced-grid')).toBeVisible();
    expect(capturedBodies[0]?.protocol).toBe('smtp-starttls');
    await expect(page.locator('#obs-legacy-pill')).toContainText('Alert 70');
    await expect(page.locator('#obs-ds-pill')).toContainText('Dual-Stack Differences');
    await expect(page.locator('#obs-dns-rows')).toContainText('DANE-EE (3)');
    await expect(page.locator('#obs-dns-rows')).toContainText('STSv1');
    await expect(page.locator('#card-proto-extra')).toBeVisible();
    await expect(page.locator('#obs-proto-extra-rows')).toContainText('220 mail.example.com');

    // Verify zero XSS execution or injected HTML elements
    const xssTriggered = await page.evaluate(() => (window as unknown as { __xss?: unknown }).__xss);
    expect(xssTriggered).toBeUndefined();
    await expect(page.locator('#obs-advanced-grid img, #obs-advanced-grid script, #obs-advanced-grid svg')).toHaveCount(0);
  });

  test('legacy OS custom OpenSSL 3.5+ / AWS-LC / BoringSSL / isolated repo playbook & generator tracks work end-to-end', async ({ page, request }) => {
    const errors: string[] = [];
    page.on('pageerror', (err) => errors.push(err.message));

    await page.goto('/zh/docs/guides/legacy-os-custom-openssl/', { waitUntil: 'networkidle' });
    await expect(page.locator('h1')).toContainText('旧版 Linux 免升系统启用后量子 TLS');
    await expect(page.locator('main')).toContainText('--with-openssl');
    await expect(page.locator('main')).toContainText('haproxy-awslc');
    await expect(page.locator('main')).toContainText('repo.codeit.guru');
    await expect(page.locator('main')).toContainText('-lstdc++');

    const mdRes = await request.get('/zh/docs/guides/legacy-os-custom-openssl.md');
    expect(mdRes.status()).toBe(200);
    const mdTxt = await mdRes.text();
    expect(mdTxt).toContain('--with-openssl');
    expect(mdTxt).toContain('haproxy-awslc');
    expect(mdTxt).toContain('boringssl');

    await page.goto('/zh/generator/?os=almalinux-8&service=nginx&policy=pqc-preferred', { waitUntil: 'networkidle' });
    await expect(page.locator('#gen-custom-build-card')).toBeVisible();
    await expect(page.locator('#gen-custom-build-pane')).toBeHidden();
    await expect(page.locator('#gen-artifact-content')).not.toContainText('X25519MLKEM768');

    await page.locator('#btn-toggle-custom-openssl').click();
    await expect(page.locator('#gen-custom-build-pane')).toBeVisible();
    await expect(page.locator('#gen-custom-build-script')).toContainText('--with-openssl=/usr/local/src/pqc-nginx/openssl-3.5.6');
    await expect(page.locator('#gen-custom-build-script')).toContainText('--prefix=/opt/nginx-pqc');
    await expect(page.locator('#gen-artifact-content')).toContainText('X25519MLKEM768');

    // Switch Nginx track to Google BoringSSL -> verify CMake+Ninja+-lstdc++ & BoringSSL-safe curve list (no SecP256r1MLKEM768)
    await page.locator('[data-custom-track="boringssl"]').click();
    await expect(page.locator('#gen-custom-build-script')).toContainText('google/boringssl.git');
    await expect(page.locator('#gen-custom-build-script')).toContainText('-lstdc++');
    await expect(page.locator('#gen-artifact-content')).toContainText('X25519MLKEM768:X25519:prime256v1:secp384r1');
    await expect(page.locator('#gen-artifact-content')).not.toContainText('SecP256r1MLKEM768');

    // Switch Nginx track to AWS-LC -> verify AWS-LC v5.16.0 CMake build
    await page.locator('[data-custom-track="awslc"]').click();
    await expect(page.locator('#gen-custom-build-script')).toContainText('aws-lc-5.16.0');
    await expect(page.locator('#gen-artifact-content')).toContainText('SecP256r1MLKEM768');

    // Switch Nginx track to CodeIT isolated RPM/DEB repo -> verify setup --print & dnf module stream
    await page.locator('[data-custom-track="repo-isolated"]').click();
    await expect(page.locator('#gen-custom-build-script')).toContainText('repo.codeit.guru/setup');
    await expect(page.locator('#gen-custom-build-script')).toContainText('nginx:codeit-stable');

    // Switch to Apache HTTPD -> verify static OpenSSL SONAME-safe build & isolated /opt/httpd-pqc rollback
    await page.locator('[data-svc-opt="apache-httpd"]').click();
    await page.locator('[data-custom-track="openssl35"]').click();
    await expect(page.locator('#gen-custom-build-script')).toContainText('--enable-mods-static=ssl');
    await expect(page.locator('#gen-rollback')).toContainText('/opt/httpd-pqc/conf/extra/pqc-ssl.conf');

    // Switch to HAProxy on AlmaLinux 8 -> defaults to static AWS-LC (USE_OPENSSL_AWSLC=1) into /opt/haproxy-pqc
    await page.locator('[data-svc-opt="haproxy"]').click();
    await expect(page.locator('#gen-custom-build-script')).toContainText('USE_OPENSSL_AWSLC=1');
    await expect(page.locator('#gen-custom-build-script')).toContainText('PREFIX=/opt/haproxy-pqc');
    await expect(page.locator('#gen-verify')).toContainText('/opt/haproxy-pqc/sbin/haproxy');

    // Switch OS to Ubuntu 24.04 on HAProxy -> offers official zero-compile haproxy-awslc performance repo
    await page.locator('[data-os-opt="ubuntu-2404"]').click();
    await expect(page.locator('#gen-custom-build-script')).toContainText('apt-get install -y haproxy-awslc');
    expect(errors).toEqual([]);
  });

  test('strict CSP allows externalized core UI scripts (Mega Menu, Hero CLI switcher, Ctrl+K search) and /api/v1/* rejects unknown query params', async ({ page, request }) => {
    const cspErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error' && /Content Security Policy/i.test(msg.text())) {
        cspErrors.push(msg.text());
      }
    });

    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/en/', { waitUntil: 'networkidle' });
    expect(cspErrors).toEqual([]);

    // Hero Public Domain <-> Linux Host Offline CLI switcher works under strict CSP
    await page.locator('[data-hero-mode-btn="cli"]').click();
    await expect(page.locator('[data-hero-mode-pane="cli"]')).toBeVisible();

    // Header Mega Menu opens on hover under strict CSP
    await page.locator('[data-mega-trigger]').first().hover();
    await expect(page.locator('[data-mega-item].is-open')).toHaveCount(1);

    // Global Ctrl+K search modal opens under strict CSP
    await page.keyboard.press('Control+k');
    await expect(page.locator('#ax-global-search-dialog')).toBeVisible();

    // /api/v1/policies and /api/v1/browser-tls reject unknown query params with 400 + no-store
    for (const badPath of ['/api/v1/policies?foo=bar', '/api/v1/browser-tls?foo=bar']) {
      const res = await request.get(badPath);
      expect(res.status()).toBe(400);
      expect(res.headers()['cache-control']).toContain('no-store');
    }
  });

  test('Homepage 8 example badges (green/orange/red), default cloudflare.com, multi-protocol badged examples, two-line verdict & Hero bloom sync', async ({ page }) => {
    await page.goto('/zh/', { waitUntil: 'networkidle' });

    // Default input is cloudflare.com and initial Hero bloom reflects warn tone (PQC active + Chrome 2027 CA risk)
    await expect(page.locator('#scan-host-input')).toHaveValue('cloudflare.com');
    await expect(page.locator('#hero-command-stage')).toHaveAttribute('data-scan-tone', 'warn');
    await expect(page.locator('[data-sc-verdict-banner]')).toHaveAttribute('data-tone', 'warn');
    await expect(page.locator('[data-sc-quick-list] [data-example-tone="safe"]')).toHaveCount(3);
    await expect(page.locator('[data-sc-quick-list] [data-example-tone="warn"]')).toHaveCount(3);
    await expect(page.locator('[data-sc-quick-list] [data-example-tone="danger"]')).toHaveCount(2);

    // Switching to SMTP renders unified badged SMTP examples, and switching back to HTTPS restores all 8 badged sites
    await page.locator('[data-scan-protocol="smtp-starttls"]').click();
    await expect(page.locator('[data-sc-quick-list] [data-example-tone]')).toHaveCount(4);
    await expect(page.locator('[data-sc-quick-list]')).toContainText('STARTTLS 587');
    await page.locator('[data-scan-protocol="https"]').click();
    await expect(page.locator('[data-sc-quick-list] [data-example-tone="safe"]')).toHaveCount(3);
    await expect(page.locator('[data-sc-quick-list] [data-example-tone="warn"]')).toHaveCount(3);
    await expect(page.locator('[data-sc-quick-list] [data-example-tone="danger"]')).toHaveCount(2);

    // Intercept /api/scan to verify safe (green) -> warn (orange) -> danger (red) Hero bloom & two-line verdict sync
    let nextPayload: Record<string, unknown> = {};
    await page.route('**/api/scan', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(nextPayload),
      });
    });

    // 1) Green (safe): PQC active + Chrome 2027 clear
    nextPayload = {
      schema: 'updatetls.scan.v1',
      host: 'google.com',
      port: 443,
      protocolKind: 'https',
      tls: { version: 'TLSv1.3', negotiatedGroup: 'X25519MLKEM768', isHybridMlKem: true, isPureMlKem: false, handshakeMs: 42 },
      chrome2027: { status: 'not_affected_verified' },
    };
    await page.locator('[data-sc-quick="google.com"]').click();
    await expect(page.locator('#hero-command-stage')).toHaveAttribute('data-scan-tone', 'safe');
    await expect(page.locator('[data-sc-verdict-banner]')).toHaveAttribute('data-tone', 'safe');

    // 2) Orange (warn): No PQC + Chrome 2027 clear
    nextPayload = {
      schema: 'updatetls.scan.v1',
      host: 'amazon.com',
      port: 443,
      protocolKind: 'https',
      tls: { version: 'TLSv1.3', negotiatedGroup: 'X25519', isHybridMlKem: false, isPureMlKem: false, handshakeMs: 55 },
      chrome2027: { status: 'not_affected_verified' },
    };
    await page.locator('[data-sc-quick="amazon.com"]').click();
    await expect(page.locator('#hero-command-stage')).toHaveAttribute('data-scan-tone', 'warn');
    await expect(page.locator('[data-sc-verdict-banner]')).toHaveAttribute('data-tone', 'warn');
    await expect(page.locator('[data-sc-verdict-title]')).toContainText('未启用后量子加密');
    await expect(page.locator('[data-sc-verdict-sub]')).toContainText('截获解密风险');

    // 3) Red (danger): No PQC + Chrome 2027 affected (two-line headline)
    nextPayload = {
      schema: 'updatetls.scan.v1',
      host: 'github.com',
      port: 443,
      protocolKind: 'https',
      tls: { version: 'TLSv1.3', negotiatedGroup: 'X25519', isHybridMlKem: false, isPureMlKem: false, handshakeMs: 63 },
      chrome2027: { status: 'affected_all_paths' },
    };
    await page.locator('[data-sc-quick="github.com"]').click();
    await expect(page.locator('#hero-command-stage')).toHaveAttribute('data-scan-tone', 'danger');
    await expect(page.locator('[data-sc-verdict-banner]')).toHaveAttribute('data-tone', 'danger');
    await expect(page.locator('[data-sc-verdict-title]')).toContainText('双重高危：未启用后量子加密（X25519）');
    await expect(page.locator('[data-sc-verdict-sub]')).toContainText('且受 Chrome 2027 停信影响');
  });
});
