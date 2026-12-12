/**
 * Single source of truth for multi-version product/distro families.
 * Consumed by both wiki/astro.config.mjs (sidebar grouping) and FamilyCompareCard.astro.
 */

export const TOPIC_FAMILIES = {
	distros: [
		{ id: 'almalinux', label: 'AlmaLinux', zh: 'AlmaLinux', ids: ['almalinux-10', 'almalinux-9', 'almalinux-8'] },
		{ id: 'rocky', label: 'Rocky Linux', zh: 'Rocky Linux', ids: ['rocky-linux-10', 'rocky-linux-9', 'rocky-linux-8'] },
		{ id: 'rhel', label: 'Red Hat Enterprise Linux', zh: 'Red Hat Enterprise Linux (RHEL)', ids: ['rhel-10', 'rhel-9', 'rhel-8'] },
		{ id: 'oracle-linux', label: 'Oracle Linux', zh: 'Oracle Linux', ids: ['oracle-linux-9', 'oracle-linux-8'] },
		{ id: 'debian', label: 'Debian', zh: 'Debian', ids: ['debian-13', 'debian-12', 'debian-11'] },
		{ id: 'ubuntu', label: 'Ubuntu', zh: 'Ubuntu', ids: ['ubuntu-26-04', 'ubuntu-24-04', 'ubuntu-22-04', 'ubuntu-20-04'] },
		{ id: 'alpine', label: 'Alpine Linux', zh: 'Alpine Linux', ids: ['alpine-3-24', 'alpine-3-22'] },
		{ id: 'openeuler', label: 'openEuler', zh: 'openEuler (欧拉)', ids: ['openeuler-25-03', 'openeuler-24-03-lts'] },
		{ id: 'openanolis', label: 'OpenAnolis', zh: 'OpenAnolis (龙蜥)', ids: ['openanolis-23', 'openanolis-8'] },
		{ id: 'kylin', label: 'Kylin', zh: 'Kylin (银河麒麟)', ids: ['kylin-v11', 'kylin-v10-sp3'] },
		{ id: 'uos', label: 'UOS Server', zh: '统信 UOS Server', ids: ['uos-server-20'] },
	],
	libraries: [
		{ id: 'openssl', label: 'OpenSSL', zh: 'OpenSSL', ids: ['openssl-4-1', 'openssl-3-5'] },
	],
};

/**
 * Find the multi-version family (>= 2 members) that contains a given entry id.
 * @param {string} topic
 * @param {string} entryId
 */
export function findFamilyForEntry(topic, entryId) {
	const groups = TOPIC_FAMILIES[topic];
	if (!Array.isArray(groups)) return null;
	const found = groups.find((g) => g.ids.length >= 2 && g.ids.includes(entryId));
	return found ?? null;
}
