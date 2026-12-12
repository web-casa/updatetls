/**
 * Contextual next-step action links for Wiki entity pages.
 * Whitelists OS IDs directly from data/tls-policies.json and Service IDs from
 * data/recipe-templates.json so every generated link matches generator.astro.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getPkgsWorkLinks } from './external-links.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');

let cachedWhitelist = null;

function loadWhitelist() {
	if (cachedWhitelist) return cachedWhitelist;
	const tlsPolicies = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'data/tls-policies.json'), 'utf8'));
	const recipeTemplates = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'data/recipe-templates.json'), 'utf8'));
	const osMap = new Map((tlsPolicies.osProfiles || []).map((o) => [o.id, o]));
	const serviceSet = new Set((recipeTemplates.services || []).map((s) => s.id));
	cachedWhitelist = { osMap, serviceSet };
	return cachedWhitelist;
}

const SERVICE_SLUG_TO_ID = {
	nginx: 'nginx',
	'apache-httpd': 'apache',
	caddy: 'caddy',
	haproxy: 'haproxy',
	envoy: 'envoy',
	traefik: 'traefik',
	openlitespeed: 'openlitespeed',
	openssh: 'openssh',
	postgresql: 'postgresql',
	'go-1-27': 'go',
};

const GM_IDS = new Set([
	'tongsuo',
	'openhitls',
	'gmssl',
	'openeuler-24-03-lts',
	'openeuler-25-03',
	'openanolis-8',
	'openanolis-23',
	'kylin-v10-sp3',
	'kylin-v11',
	'uos-server-20',
]);

const LEGACY_LTS_IDS = new Set([
	'debian-11',
	'debian-12',
	'ubuntu-20-04',
	'ubuntu-22-04',
	'ubuntu-24-04',
	'rhel-8',
	'rhel-9',
	'rocky-linux-8',
	'rocky-linux-9',
	'almalinux-8',
	'almalinux-9',
	'oracle-linux-8',
	'oracle-linux-9',
]);

/** Normalize a wiki distro id to its canonical tls-policies osProfile id for exact-match detection. */
function normalizeOsSlug(id) {
	return String(id || '')
		.replace(/^ubuntu-(\d+)-(\d+)$/, 'ubuntu-$1$2')
		.replace(/^openeuler-(\d+)-(\d+)(.*)$/, 'openeuler-$1$2$3');
}

/**
 * Build up to 3 high-signal, verified next-step actions for a wiki entry.
 * @param {Record<string, any>} entry
 * @param {'en' | 'zh'} locale
 * @param {{ includePkgsWork?: boolean }} [opts]
 */
export function buildActionLinks(entry, locale, opts = {}) {
	if (!entry || !entry.id || entry.kind === 'about' || entry.kind === 'guide') return [];
	const { osMap, serviceSet } = loadWhitelist();
	const isZh = locale === 'zh';
	const actions = [];

	// 1. Primary generator preset (strictly validated against tls-policies + recipe-templates)
	const preset = entry.generatorPreset;
	if (preset && typeof preset.os === 'string' && typeof preset.service === 'string') {
		const osObj = osMap.get(preset.os);
		const svcOk = serviceSet.has(preset.service);
		if (osObj && svcOk) {
			const isFallbackOs =
				entry.topic === 'distros' && normalizeOsSlug(entry.id) !== preset.os;
			const label = isFallbackOs
				? (isZh ? `生成推荐迁移配置（${osObj.name}）` : `Upgrade Config (${osObj.name} preset)`)
				: (isZh ? '生成适用升级配置' : 'Generate Upgrade Config');
			actions.push({
				href: `/${locale}/generator/?os=${encodeURIComponent(preset.os)}&service=${encodeURIComponent(preset.service)}`,
				label,
				primary: true,
				external: false,
				isFallbackOs,
			});
		}
	} else if (SERVICE_SLUG_TO_ID[entry.id] && serviceSet.has(SERVICE_SLUG_TO_ID[entry.id])) {
		const svc = SERVICE_SLUG_TO_ID[entry.id];
		actions.push({
			href: `/${locale}/generator/?service=${encodeURIComponent(svc)}`,
			label: isZh ? `生成 ${entry.title} 配置` : `Generate ${entry.title} Config`,
			primary: true,
			external: false,
			isFallbackOs: false,
		});
	}

	// 2. Contextual specialist guide / workbench
	if (entry.id === 'nginx') {
		actions.push({
			href: `/${locale}/docs/guides/nginx-pqc-troubleshooting/`,
			label: isZh ? 'Nginx 后量子排错指南' : 'Nginx PQC Troubleshooting',
			primary: false,
			external: false,
		});
	} else if (entry.id === 'cloudflare-edge' || entry.id === 'aws-cloudfront') {
		actions.push({
			href: `/${locale}/docs/guides/cloud-cdn-pqc-edge-to-origin/`,
			label: isZh ? '边缘→源站后量子实战' : 'Edge-to-Origin PQC Guide',
			primary: !actions.length,
			external: false,
		});
		actions.push({
			href: `/${locale}/`,
			label: isZh ? '在线实测公网域名' : 'Test Live Domain',
			primary: false,
			external: false,
		});
	} else if (GM_IDS.has(entry.id)) {
		actions.push({
			href: `/${locale}/docs/guides/gm-tlcp-dual-cert-troubleshooting/`,
			label: isZh ? 'TLCP 双证书排错指南' : 'TLCP Dual-Cert Guide',
			primary: !actions.length,
			external: false,
		});
		if (actions.length < 2) {
			actions.push({
				href: `/${locale}/gm/`,
				label: isZh ? '国密与密评工作台' : 'GM/TLCP Hub',
				primary: false,
				external: false,
			});
		}
	} else if (LEGACY_LTS_IDS.has(entry.id)) {
		actions.push({
			href: `/${locale}/docs/guides/legacy-os-custom-openssl/`,
			label: isZh ? '旧系统隔离构建指南' : 'Legacy OS Custom OpenSSL',
			primary: !actions.length,
			external: false,
		});
	}

	// 3. Offline host verification (universal real-evidence closure)
	if (actions.length < 3 && entry.topic !== 'edge-clients') {
		actions.push({
			href: `/${locale}/audit/`,
			label: isZh ? '离线主机探针核验' : 'Verify with Offline CLI',
			primary: !actions.length,
			external: false,
		});
	}

	// 4. Optional Pkgs.Work package link (when page does NOT already render FamilyCompareCard)
	if (opts.includePkgsWork) {
		const pkgsLinks = getPkgsWorkLinks(entry.id, locale);
		if (pkgsLinks.length > 0) {
			actions.push({
				href: pkgsLinks[0].url,
				label: pkgsLinks[0].label,
				primary: false,
				external: true,
			});
		}
	}

	return actions.slice(0, 4);
}
