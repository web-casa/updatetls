/**
 * Builds high-intent, CTR-focused SERP titles for Wiki entity pages while
 * keeping sidebar labels and matrix names concise.
 */

const ALREADY_INTENT_RICH_RE = /post-quantum|\bpqc\b|ml-kem|后量子|证书|续签|排错|troubleshooting|benchmark|methodology|方法论/i;

function normalizeBaseTitle(rawTitle, locale) {
	let t = String(rawTitle || '').trim();
	// Avoid redundant "(TLS)" when appending "Post-Quantum TLS ..."
	t = t.replace(/\s*\(TLS\)\s*$/i, '').trim();
	// In ZH, normalize noisy space around Chinese/English if needed
	if (locale === 'zh') {
		t = t.replace(/\s*\(Google\)\s*$/i, '').trim();
	}
	return t || String(rawTitle || '').trim();
}

export function buildWikiSeoTitle({ id = '', title, topic, kind, locale }) {
	const raw = String(title || '').trim();
	const isZh = locale === 'zh';
	const brand = 'UpdateTLS';

	if (!raw) {
		return { headline: brand, fullTitle: brand };
	}

	// Non-TLS protocols in ssh-proxies must never be mislabeled as "TLS" (ZCode P1-4)
	if (id === 'openssh') {
		const headline = isZh
			? 'OpenSSH 后量子密钥交换（ML-KEM）与安全升级指南'
			: 'OpenSSH Post-Quantum KEX (ML-KEM) Upgrade Guide';
		return { headline, fullTitle: `${headline} | ${brand}` };
	}
	if (id === 'strongswan') {
		const headline = isZh
			? 'strongSwan (IPsec IKEv2) 后量子密钥交换升级指南'
			: 'strongSwan IPsec IKEv2 Post-Quantum KEX Guide';
		return { headline, fullTitle: `${headline} | ${brand}` };
	}

	// Guides, methodology/about pages, or titles that already carry PQC/upgrade intent
	if (kind === 'guide' || kind === 'about' || ALREADY_INTENT_RICH_RE.test(raw)) {
		return {
			headline: raw,
			fullTitle: `${raw} | ${brand}`,
		};
	}

	const base = normalizeBaseTitle(raw, locale);
	const isLong = isZh ? base.length >= 16 : base.length >= 24;

	let headline;
	if (isZh) {
		switch (topic) {
			case 'webservers':
				headline = isLong
					? `${base} 后量子 TLS 升级指南`
					: `${base} 后量子 TLS / SSL 配置与升级指南`;
				break;
			case 'distros':
				headline = isLong
					? `${base} 后量子 TLS 升级指南`
					: `${base} 后量子 TLS 与 OpenSSL 升级指南`;
				break;
			case 'libraries':
				headline = isLong
					? `${base} 后量子 TLS 支持指南`
					: `${base} 后量子密码（ML-KEM）与 TLS 支持指南`;
				break;
			case 'runtimes-dbs':
				headline = isLong
					? `${base} 后量子 TLS 升级指南`
					: `${base} 后量子 TLS 1.3 与加密升级指南`;
				break;
			case 'ssh-proxies':
				headline = isLong
					? `${base} 后量子 TLS 与升级排查`
					: `${base} 后量子 TLS 支持与安全升级指南`;
				break;
			case 'edge-clients':
				headline = isLong
					? `${base} 后量子 TLS 兼容指南`
					: `${base} 后量子 TLS 与 2027 证书兼容`;
				break;
			default:
				headline = `${base} 后量子 TLS 安全与升级指南`;
		}
	} else {
		switch (topic) {
			case 'webservers':
				headline = isLong
					? `${base}: PQC TLS Config & Upgrade`
					: `${base} Post-Quantum TLS (ML-KEM) Config & Upgrade`;
				break;
			case 'distros':
				headline = isLong
					? `${base}: PQC TLS & OpenSSL Upgrade`
					: `${base}: PQC TLS & OpenSSL Upgrade Guide`;
				break;
			case 'libraries':
				headline = isLong
					? `${base}: PQC TLS & ML-KEM Support`
					: `${base} Post-Quantum TLS (ML-KEM) Support`;
				break;
			case 'runtimes-dbs':
				headline = isLong
					? `${base}: PQC TLS 1.3 Upgrade Guide`
					: `${base} Post-Quantum TLS 1.3 & Upgrade Guide`;
				break;
			case 'ssh-proxies':
				headline = isLong
					? `${base}: PQC TLS Support & Audit`
					: `${base} Post-Quantum TLS Support & Audit`;
				break;
			case 'edge-clients':
				headline = isLong
					? `${base}: PQC TLS & Chrome 2027`
					: `${base} PQC TLS & Chrome 2027 Readiness`;
				break;
			default:
				headline = `${base} Post-Quantum TLS Upgrade Guide`;
		}
	}

	return {
		headline,
		fullTitle: `${headline} | ${brand}`,
	};
}
