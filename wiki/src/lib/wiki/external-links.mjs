/**
 * Centralized, verified external companion links to Pkgs.Work (https://pkgs.work).
 * UpdateTLS focuses on PQC/TLS cryptographic evidence & live handshakes;
 * Pkgs.Work provides full DEB/RPM repository package versions, dependency trees,
 * and cross-release package diff tables — zero duplicate effort.
 *
 * Every URL below was live-verified HTTP 200 on 2026-12-12.
 */

export const PKGS_WORK_VERIFIED_AT = '2026-12-12';

export const PKGS_WORK_ALLOWED_PREFIXES = [
	'https://pkgs.work/packages/',
	'https://pkgs.work/distros/',
	'https://pkgs.work/compare/',
	'https://pkgs.work/install/',
	'https://pkgs.work/upgrade/',
	'https://pkgs.work/troubleshoot/',
	'https://pkgs.work/containers/',
];

/** @type {Record<string, Array<{ url: string; en: string; zh: string; kind: 'package' | 'distro' | 'compare' }>>} */
const ENTRY_LINKS = {
	// Core package dossiers
	'openssl-3-5': [{ url: 'https://pkgs.work/packages/openssl', en: 'OpenSSL distro packages on Pkgs.Work', zh: '在 Pkgs.Work 查看各发行版 OpenSSL 包版本', kind: 'package' }],
	'openssl-4-1': [{ url: 'https://pkgs.work/packages/openssl', en: 'OpenSSL distro packages on Pkgs.Work', zh: '在 Pkgs.Work 查看各发行版 OpenSSL 包版本', kind: 'package' }],
	nginx: [
		{ url: 'https://pkgs.work/packages/nginx', en: 'Nginx packages across distros (Pkgs.Work)', zh: '在 Pkgs.Work 对比各发行版 Nginx 仓库包', kind: 'package' },
		{ url: 'https://pkgs.work/install/nginx', en: 'Nginx install handbook (Pkgs.Work)', zh: 'Nginx 跨发行版安装手册 (Pkgs.Work)', kind: 'package' },
	],
	openssh: [{ url: 'https://pkgs.work/packages/openssh', en: 'OpenSSH distro packages on Pkgs.Work', zh: '在 Pkgs.Work 查看各发行版 OpenSSH 包版本', kind: 'package' }],
	python: [{ url: 'https://pkgs.work/packages/python3', en: 'Python 3 distro packages on Pkgs.Work', zh: '在 Pkgs.Work 查看各发行版 Python 3 仓库包', kind: 'package' }],
	postgresql: [{ url: 'https://pkgs.work/install/postgresql', en: 'PostgreSQL install handbook (Pkgs.Work)', zh: 'PostgreSQL 跨发行版安装手册 (Pkgs.Work)', kind: 'package' }],

	// Distribution repository handbooks & major-release comparisons
	'debian-11': [
		{ url: 'https://pkgs.work/distros/debian', en: 'Debian repo handbook (Pkgs.Work)', zh: 'Debian 仓库包手册 (Pkgs.Work)', kind: 'distro' },
		{ url: 'https://pkgs.work/compare/debian-13-vs-12', en: 'Compare Debian 13 vs 12 packages', zh: 'Debian 13 vs 12 仓库包清单对比', kind: 'compare' },
	],
	'debian-12': [
		{ url: 'https://pkgs.work/compare/debian-13-vs-12', en: 'Compare Debian 13 vs 12 packages (Pkgs.Work)', zh: 'Debian 13 vs 12 仓库包清单对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/debian', en: 'Debian repo handbook', zh: 'Debian 仓库包手册', kind: 'distro' },
	],
	'debian-13': [
		{ url: 'https://pkgs.work/compare/debian-13-vs-12', en: 'Compare Debian 13 vs 12 packages (Pkgs.Work)', zh: 'Debian 13 vs 12 仓库包清单对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/debian', en: 'Debian repo handbook', zh: 'Debian 仓库包手册', kind: 'distro' },
	],
	'ubuntu-20-04': [
		{ url: 'https://pkgs.work/distros/ubuntu', en: 'Ubuntu repo handbook (Pkgs.Work)', zh: 'Ubuntu 仓库包手册 (Pkgs.Work)', kind: 'distro' },
		{ url: 'https://pkgs.work/compare/ubuntu-26-04-vs-24-04', en: 'Compare Ubuntu 26.04 vs 24.04 packages', zh: 'Ubuntu 26.04 vs 24.04 仓库包对比', kind: 'compare' },
	],
	'ubuntu-22-04': [
		{ url: 'https://pkgs.work/distros/ubuntu', en: 'Ubuntu repo handbook (Pkgs.Work)', zh: 'Ubuntu 仓库包手册 (Pkgs.Work)', kind: 'distro' },
		{ url: 'https://pkgs.work/compare/ubuntu-26-04-vs-24-04', en: 'Compare Ubuntu 26.04 vs 24.04 packages', zh: 'Ubuntu 26.04 vs 24.04 仓库包对比', kind: 'compare' },
	],
	'ubuntu-24-04': [
		{ url: 'https://pkgs.work/compare/ubuntu-26-04-vs-24-04', en: 'Compare Ubuntu 26.04 vs 24.04 packages (Pkgs.Work)', zh: 'Ubuntu 26.04 vs 24.04 仓库包对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/ubuntu', en: 'Ubuntu repo handbook', zh: 'Ubuntu 仓库包手册', kind: 'distro' },
	],
	'ubuntu-26-04': [
		{ url: 'https://pkgs.work/compare/ubuntu-26-04-vs-24-04', en: 'Compare Ubuntu 26.04 vs 24.04 packages (Pkgs.Work)', zh: 'Ubuntu 26.04 vs 24.04 仓库包对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/ubuntu', en: 'Ubuntu repo handbook', zh: 'Ubuntu 仓库包手册', kind: 'distro' },
	],
	'rhel-8': [
		{ url: 'https://pkgs.work/distros/rhel', en: 'RHEL repo handbook (Pkgs.Work)', zh: 'RHEL 仓库包手册 (Pkgs.Work)', kind: 'distro' },
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages', zh: 'EL 10 vs EL 9 仓库包对比', kind: 'compare' },
	],
	'rhel-9': [
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages (Pkgs.Work)', zh: 'EL 10 vs EL 9 仓库包对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/rhel', en: 'RHEL repo handbook', zh: 'RHEL 仓库包手册', kind: 'distro' },
	],
	'rhel-10': [
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages (Pkgs.Work)', zh: 'EL 10 vs EL 9 仓库包对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/rhel', en: 'RHEL repo handbook', zh: 'RHEL 仓库包手册', kind: 'distro' },
	],
	'rocky-linux-8': [
		{ url: 'https://pkgs.work/distros/rocky', en: 'Rocky Linux repo handbook (Pkgs.Work)', zh: 'Rocky Linux 仓库包手册 (Pkgs.Work)', kind: 'distro' },
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages', zh: 'EL 10 vs EL 9 仓库包对比', kind: 'compare' },
	],
	'rocky-linux-9': [
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages (Pkgs.Work)', zh: 'EL 10 vs EL 9 仓库包对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/rocky', en: 'Rocky Linux repo handbook', zh: 'Rocky Linux 仓库包手册', kind: 'distro' },
	],
	'rocky-linux-10': [
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages (Pkgs.Work)', zh: 'EL 10 vs EL 9 仓库包对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/rocky', en: 'Rocky Linux repo handbook', zh: 'Rocky Linux 仓库包手册', kind: 'distro' },
	],
	'almalinux-8': [
		{ url: 'https://pkgs.work/distros/alma', en: 'AlmaLinux repo handbook (Pkgs.Work)', zh: 'AlmaLinux 仓库包手册 (Pkgs.Work)', kind: 'distro' },
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages', zh: 'EL 10 vs EL 9 仓库包对比', kind: 'compare' },
	],
	'almalinux-9': [
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages (Pkgs.Work)', zh: 'EL 10 vs EL 9 仓库包对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/alma', en: 'AlmaLinux repo handbook', zh: 'AlmaLinux 仓库包手册', kind: 'distro' },
	],
	'almalinux-10': [
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages (Pkgs.Work)', zh: 'EL 10 vs EL 9 仓库包对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/alma', en: 'AlmaLinux repo handbook', zh: 'AlmaLinux 仓库包手册', kind: 'distro' },
	],
	'fedora-43': [{ url: 'https://pkgs.work/distros/fedora', en: 'Fedora repo handbook (Pkgs.Work)', zh: 'Fedora 仓库包手册 (Pkgs.Work)', kind: 'distro' }],
	'fedora-44': [{ url: 'https://pkgs.work/distros/fedora', en: 'Fedora repo handbook (Pkgs.Work)', zh: 'Fedora 仓库包手册 (Pkgs.Work)', kind: 'distro' }],
	'centos-stream-9': [
		{ url: 'https://pkgs.work/distros/centos-stream', en: 'CentOS Stream repo handbook (Pkgs.Work)', zh: 'CentOS Stream 仓库包手册 (Pkgs.Work)', kind: 'distro' },
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages', zh: 'EL 10 vs EL 9 仓库包对比', kind: 'compare' },
	],
	'centos-stream-10': [
		{ url: 'https://pkgs.work/compare/el-10-vs-9', en: 'Compare EL 10 vs EL 9 packages (Pkgs.Work)', zh: 'EL 10 vs EL 9 仓库包对比 (Pkgs.Work)', kind: 'compare' },
		{ url: 'https://pkgs.work/distros/centos-stream', en: 'CentOS Stream repo handbook', zh: 'CentOS Stream 仓库包手册', kind: 'distro' },
	],
};

/**
 * Return localized Pkgs.Work companion links for a given wiki entry id.
 * @param {string} entryId
 * @param {'en' | 'zh'} locale
 */
export function getPkgsWorkLinks(entryId, locale) {
	const raw = ENTRY_LINKS[entryId];
	if (!raw) return [];
	return raw.map((item) => ({
		url: item.url,
		label: locale === 'zh' ? item.zh : item.en,
		kind: item.kind,
	}));
}

export function getAllPkgsWorkEntries() {
	return ENTRY_LINKS;
}
