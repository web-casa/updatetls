import rawPolicies from '../../data/tls-policies.json';
import rawVerifiedRecipes from '../../data/verified-recipes.json';

export type PolicyId = 'pqc-preferred' | 'pqc-required' | 'modern' | 'compatible';

export interface VerifiedLabEntry {
  key: string;
  os: string;
  service: string;
  policy: string;
  outcome: 'verified_pass' | 'verified_crash_guard';
  scope?: 'container_image' | 'distro_systemd';
  runner: 'testcontainers-go' | 'ovh-pve-systemd';
  imageRef?: string;
  imageDigest?: string;
  softwareVersion: string;
  opensslVersion?: string;
  negotiatedGroup?: string;
  checks: {
    syntaxCheck: boolean;
    serviceStart: boolean;
    pqcHandshake: boolean;
    classicalFallback: boolean;
    classicalRejected?: boolean;
    rollbackVerified: boolean;
  };
  notes: string;
  testedAt: string;
  gitCommit: string;
}

export const LAB_VERIFIED_ENTRIES: VerifiedLabEntry[] = (rawVerifiedRecipes.entries ?? []) as VerifiedLabEntry[];

export function findVerifiedLabEntries(osId: string, serviceId: string, policyId: string): VerifiedLabEntry[] {
  const key = `${osId}|${serviceId}|${policyId}`;
  return LAB_VERIFIED_ENTRIES.filter((e) => e.key === key);
}

export interface PolicyProfile {
  id: PolicyId;
  label: { en: string; zh: string };
  badge: string;
  tlsVersions: string[];
  nginxProtocols: string;
  apacheProtocols: string;
  haproxyMinVer: string;
  openssl35Groups: string;
  openssl30Groups: string;
  sshKexModern: string;
  sshKexInterim: string;
  pg18Groups: string;
  summary: { en: string; zh: string };
}

export interface OSProfile {
  id: string;
  label: string;
  openssl: string;
  pqcNative: boolean;
  sshService: string;
  nginxConfigPath: string;
  apacheConfigPath: string;
  pgConfigPath: string;
  pgVersionNote: string;
  evidenceBadge: string;
  evidenceUrl: string;
}

export interface ConfigRecipeResult {
  verdict: 'safe-config-only' | 'crash-risk-upgrade-needed' | 'workaround-available';
  verdictTitle: string;
  verdictSummary: string;
  crashWarning?: string;
  policyBadge: string;
  policySummaryEn: string;
  policySummaryZh: string;
  evidenceBadge: string;
  evidenceUrl: string;
  osNote: string;
  preflightCmd: string;
  configPath: string;
  configDiff: Array<{ type: 'ctx' | 'del' | 'add'; text: string }>;
  cdnNote: string;
  verifyCmd: string;
  rollbackCmd: string;
  labVerified?: VerifiedLabEntry[];
}

export const TLS_RULES_VERSION: string = rawPolicies.rulesVersion;
export const GENERATOR_POLICY_OPTIONS: PolicyProfile[] = rawPolicies.policies as PolicyProfile[];
export const GENERATOR_OS_OPTIONS: OSProfile[] = rawPolicies.osProfiles as OSProfile[];

export const GENERATOR_SERVICE_OPTIONS = [
  { id: 'nginx', label: 'Nginx (HTTPS)' },
  { id: 'caddy', label: 'Caddy 2.10+ (Go 1.24+)' },
  { id: 'apache-httpd', label: 'Apache HTTPD (mod_ssl)' },
  { id: 'openssh', label: 'OpenSSH Server (sshd)' },
  { id: 'postgresql', label: 'PostgreSQL 18+ (TLS)' },
  { id: 'haproxy', label: 'HAProxy 3.x' },
  { id: 'openlitespeed', label: 'OpenLiteSpeed' },
] as const;

export const GENERATOR_TOPOLOGY_OPTIONS = [
  { id: 'direct', label: 'Direct Public Origin (No CDN)' },
  { id: 'cloudflare', label: 'Behind Cloudflare CDN (Edge + Origin)' },
  { id: 'aws-alb', label: 'Behind AWS ALB / CloudFront' },
] as const;

export function buildConfigRecipe(
  osId: string,
  serviceId: string,
  topologyId: string,
  policyId: string = 'pqc-preferred'
): ConfigRecipeResult {
  const osInfo = GENERATOR_OS_OPTIONS.find((o) => o.id === osId) ?? GENERATOR_OS_OPTIONS[0];
  const pol = GENERATOR_POLICY_OPTIONS.find((p) => p.id === policyId) ?? GENERATOR_POLICY_OPTIONS[0];
  const isNative = osInfo.pqcNative;
  const isStrictPQ = pol.id === 'pqc-required';

  const baseMeta = {
    policyBadge: pol.badge,
    policySummaryEn: pol.summary.en,
    policySummaryZh: pol.summary.zh,
    evidenceBadge: osInfo.evidenceBadge,
    evidenceUrl: osInfo.evidenceUrl,
    osNote: osInfo.pgVersionNote,
    labVerified: findVerifiedLabEntries(osInfo.id, serviceId, pol.id),
  };

  const cdnNoteMap: Record<string, string> = {
    direct:
      'Direct origin traffic: Clients connect straight to your server. Unless using "PQC Required" on controlled internal traffic, keep classical fallback (X25519:secp384r1) after X25519MLKEM768 so legacy bots and MTU-1500 middleboxes degrade cleanly.',
    cloudflare:
      'Cloudflare Edge-to-Origin Split: Cloudflare negotiates X25519MLKEM768 at the edge, hiding non-PQC origins from public scans. Set SSL/TLS mode to "Full (Strict)" and audit your origin directly with `updatetls probe`.',
    'aws-alb':
      'AWS ALB / CloudFront: Select a post-quantum ALB listener policy (ELBSecurityPolicy-TLS13-1-2-PQ-2025+) AND configure backend origin TLS if NIST IR 8547 end-to-end VPC encryption is required.',
  };
  const cdnNote = cdnNoteMap[topologyId] ?? cdnNoteMap.direct;

  // 1. Caddy (Go 1.24+ / 1.27 static binary — independent of OS OpenSSL)
  if (serviceId === 'caddy') {
    if (isStrictPQ) {
      return {
        ...baseMeta,
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Policy Unsupported: Caddy Caddyfile Cannot Enforce Strict ML-KEM-Only`,
        verdictSummary: `Caddy 2.10+ (Go 1.24+) prefers X25519MLKEM768 by default, but its Caddyfile "tls { curves ... }" directive does not allow restricting TLS 1.3 exclusively to hybrid ML-KEM groups (classical X25519 remains accepted).`,
        crashWarning: `DO NOT deploy Caddy under a "PQC Required" compliance mandate expecting classical clients to be rejected. Either switch policy to "PQC Preferred" / "Modern", or terminate strict ML-KEM-only internal listeners with Nginx/HAProxy on OpenSSL 3.5+.`,
        preflightCmd: `caddy version\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-caddy-pre`,
        configPath: '/etc/caddy/Caddyfile (no strict ML-KEM-only directive)',
        configDiff: [
          { type: 'ctx', text: '# POLICY BLOCKED: "PQC Required" cannot be enforced via Caddyfile alone.' },
          { type: 'ctx', text: '# Option A: Switch policy above to "PQC Preferred" or "Modern TLS 1.3".' },
          { type: 'ctx', text: '# Option B: Use Nginx or HAProxy on OpenSSL 3.5+ (Debian 13 / Ubuntu 26.04 / RHEL 10).' },
        ],
        cdnNote,
        verifyCmd: `updatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-caddy-verify`,
        rollbackCmd: `# No configuration changes were emitted for unsupported strict policy.`,
      };
    }
    const caddyProtocols = pol.tlsVersions.includes('TLSv1.2') ? 'tls1.2 tls1.3' : 'tls1.3';
    return {
      ...baseMeta,
      verdict: 'safe-config-only',
      verdictTitle: `Zero-OS-Upgrade PQC Ready on ${osInfo.label} (Go 1.24+ Caddy)`,
      verdictSummary: `Caddy ignores ${osInfo.label}'s system OpenSSL (${osInfo.openssl}) and uses Go's native crypto/tls. Live-verified on Fedora 44 (CT 258): Caddy negotiates X25519MLKEM768 even if OS crypto-policies are set to LEGACY.`,
      preflightCmd: `# 1. Verify Caddy is built with Go >= 1.24\ncaddy version\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-caddy-pre`,
      configPath: '/etc/caddy/Caddyfile',
      configDiff: [
        { type: 'ctx', text: 'example.com {' },
        { type: 'del', text: '    tls {' },
        { type: 'del', text: '        curves x25519 secp384r1   # <-- Legacy pinning strips X25519MLKEM768!' },
        { type: 'del', text: '    }' },
        { type: 'add', text: '    tls {' },
        { type: 'add', text: `        protocols ${caddyProtocols}  # Policy: ${pol.badge} (Go 1.24+ auto-prefers X25519MLKEM768)` },
        { type: 'add', text: '    }' },
        { type: 'ctx', text: '    reverse_proxy 127.0.0.1:8080' },
        { type: 'ctx', text: '}' },
      ],
      cdnNote,
      verifyCmd: `caddy validate --config /etc/caddy/Caddyfile\nsudo systemctl reload caddy\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-caddy-post`,
      rollbackCmd: `sudo cp /etc/caddy/Caddyfile.bak /etc/caddy/Caddyfile && sudo systemctl reload caddy`,
    };
  }

  // 2. OpenSSH Server
  if (serviceId === 'openssh') {
    const sshCfgPath =
      osInfo.id === 'opensuse-16'
        ? '/etc/ssh/sshd_config.d/00-pqc-mlkem.conf  # (overrides usr-merge /usr/etc/ssh/sshd_config)'
        : '/etc/ssh/sshd_config.d/00-pqc-mlkem.conf';
    if (!isNative) {
      if (isStrictPQ) {
        return {
          ...baseMeta,
          verdict: 'crash-risk-upgrade-needed',
          verdictTitle: `Policy Blocked: ${osInfo.label} OpenSSH Cannot Enforce "PQC Required"`,
          verdictSummary: `Stock OpenSSH on ${osInfo.label} does not support mlkem768x25519-sha256 enforcement. No sshd_config snippet is emitted because classical KEX cannot satisfy "PQC Required".`,
          crashWarning: `Upgrade to OpenSSH 9.9+/10.x (Debian 13 / Ubuntu 26.04 / Fedora 44 / RHEL 10) to enforce mlkem768x25519-sha256, or switch policy to "PQC Preferred" to inspect interim sntrup761 options.`,
          preflightCmd: `ssh -V\nssh -Q kex | grep -E "mlkem|sntrup"`,
          configPath: sshCfgPath,
          configDiff: [
            { type: 'ctx', text: `# POLICY BLOCKED: "PQC Required" cannot be enforced on ${osInfo.label} stock OpenSSH.` },
            { type: 'ctx', text: '# Upgrade OS/OpenSSH to >= 9.9 or select a non-strict policy above.' },
          ],
          cdnNote: 'Do not apply a classical-only KexAlgorithms line under a PQC Required mandate.',
          verifyCmd: `updatetls probe --target "ssh://127.0.0.1:22" --out /tmp/ut-ssh-verify`,
          rollbackCmd: `# No sshd_config changes emitted.`,
        };
      }
      return {
        ...baseMeta,
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Crash Guard: ${osInfo.label} OpenSSH Lacks NIST ML-KEM-768`,
        verdictSummary: `Stock OpenSSH on ${osInfo.label} lacks enabled mlkem768x25519-sha256 by default. Use interim sntrup761x25519-sha512@openssh.com safely until upgrading to OpenSSH 10.x (Debian 13 / Ubuntu 26.04 / Fedora 44 / RHEL 10).`,
        crashWarning: `DO NOT write mlkem768x25519-sha256 on ${osInfo.label} without verifying "ssh -Q kex | grep mlkem" AND "sudo sshd -t" first! Always keep an open root SSH session while reloading ${osInfo.sshService}.`,
        preflightCmd: `# Confirm supported KEX algorithms BEFORE editing sshd_config\nssh -V\nssh -Q kex | grep -E "mlkem|sntrup"\nsudo sshd -T | grep -i "^kexalgorithms"`,
        configPath: sshCfgPath,
        configDiff: [
          { type: 'ctx', text: `# Safe interim PQC hybrid KEX (Policy: ${pol.badge}; remember OpenSSH first-match-wins!)` },
          { type: 'del', text: 'KexAlgorithms curve25519-sha256,diffie-hellman-group16-sha512' },
          { type: 'add', text: `KexAlgorithms ${pol.sshKexInterim}` },
        ],
        cdnNote: 'SSH does not traverse standard HTTP CDNs. Remember OpenSSH evaluates KexAlgorithms with first-match-wins: place this drop-in at 00-pqc-mlkem.conf so it precedes later drop-ins.',
        verifyCmd: `sudo sshd -t && sudo systemctl reload ${osInfo.sshService}\nupdatetls probe --target "ssh://127.0.0.1:22" --out /tmp/ut-ssh-verify`,
        rollbackCmd: `sudo rm -f /etc/ssh/sshd_config.d/00-pqc-mlkem.conf && sudo sshd -t && sudo systemctl reload ${osInfo.sshService}`,
      };
    }

    return {
      ...baseMeta,
      verdict: 'safe-config-only',
      verdictTitle: `Native OpenSSH ML-KEM-768 Ready on ${osInfo.label} (${pol.badge})`,
      verdictSummary: `${osInfo.label} ships OpenSSH with native mlkem768x25519-sha256. Placing the override in 00-pqc-mlkem.conf ensures OpenSSH first-match-wins precedence over legacy CIS/Ansible drop-ins.`,
      preflightCmd: `ssh -Q kex | grep mlkem\nsudo sshd -T | grep -i "^kexalgorithms"`,
      configPath: sshCfgPath,
      configDiff: [
        { type: 'ctx', text: `# Policy: ${pol.badge} (OpenSSH first-match-wins: 00-*.conf wins over 99-*.conf)` },
        { type: 'del', text: 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256' },
        { type: 'add', text: `KexAlgorithms ${pol.sshKexModern}` },
      ],
      cdnNote: isStrictPQ
        ? 'WARNING (PQC Required): Clients running OpenSSH < 9.9 (e.g., Debian 12 / Ubuntu 24.04 laptops) will be REJECTED when KexAlgorithms contains only mlkem768x25519-sha256. Keep a fallback terminal open!'
        : 'Hybrid OpenSSH ML-KEM protects interactive and git/SFTP traffic against Harvest-Now-Decrypt-Later today while keeping clean fallback for older SSH clients.',
      verifyCmd: `sudo sshd -t && sudo systemctl reload ${osInfo.sshService}\nupdatetls probe --target "ssh://127.0.0.1:22" --out /tmp/ut-ssh-verify`,
      rollbackCmd: `sudo rm -f /etc/ssh/sshd_config.d/00-pqc-mlkem.conf && sudo sshd -t && sudo systemctl reload ${osInfo.sshService}`,
    };
  }

  // 3. Apache HTTPD (mod_ssl)
  if (serviceId === 'apache-httpd') {
    const apacheBin = osInfo.sshService === 'ssh' ? 'apache2ctl' : 'httpd';
    const apacheSvc = osInfo.sshService === 'ssh' ? 'apache2' : 'httpd';
    if (!isNative) {
      if (isStrictPQ) {
        return {
          ...baseMeta,
          verdict: 'crash-risk-upgrade-needed',
          verdictTitle: `Policy Blocked: Apache on ${osInfo.label} (OpenSSL ${osInfo.openssl}) Cannot Enforce "PQC Required"`,
          verdictSummary: `OpenSSL ${osInfo.openssl} cannot restrict handshakes to hybrid ML-KEM. No Apache configuration is emitted for "PQC Required" on this OS.`,
          crashWarning: `Upgrade to an OpenSSL 3.5+ distro (Debian 13 / Ubuntu 26.04 / Fedora 44 / RHEL 10) to enforce "PQC Required", or select "PQC Preferred" / "Modern" for classical preparation.`,
          preflightCmd: `${apacheBin} -V | head -n 4\nopenssl version`,
          configPath: osInfo.apacheConfigPath,
          configDiff: [
            { type: 'ctx', text: `# POLICY BLOCKED: "PQC Required" cannot be enforced on OpenSSL ${osInfo.openssl}.` },
            { type: 'ctx', text: '# Upgrade OS to OpenSSL 3.5+ or select a weaker policy above.' },
          ],
          cdnNote,
          verifyCmd: `updatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-apache`,
          rollbackCmd: `# No Apache configuration changes emitted.`,
        };
      }
      return {
        ...baseMeta,
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Blocked: Apache mod_ssl on ${osInfo.label} Links OpenSSL ${osInfo.openssl}`,
        verdictSummary: `Setting "SSLOpenSSLConfCmd Groups X25519MLKEM768" on ${osInfo.label} (OpenSSL ${osInfo.openssl}) will fail "${apacheBin} -t". Prepare TLS 1.3 now or front Apache with Caddy 2.10+.`,
        crashWarning: `Live-verified on Ubuntu 24.04 (CT 256): Apache 2.4 linked to OpenSSL 3.0 cannot negotiate ML-KEM. Remove legacy "SSLProtocol -all +TLSv1.2" downgrades first, then upgrade OS or front with Caddy.`,
        preflightCmd: `${apacheBin} -V | head -n 4\nopenssl version`,
        configPath: osInfo.apacheConfigPath,
        configDiff: [
          { type: 'del', text: 'SSLProtocol -all +TLSv1.2   # <-- Disables TLS 1.3 completely!' },
          { type: 'add', text: `SSLProtocol ${pol.apacheProtocols}` },
          { type: 'add', text: `SSLOpenSSLConfCmd Curves ${pol.openssl30Groups}` },
        ],
        cdnNote,
        verifyCmd: `sudo ${apacheBin} -t && sudo systemctl reload ${apacheSvc}\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-apache`,
        rollbackCmd: `sudo cp ${osInfo.apacheConfigPath}.bak ${osInfo.apacheConfigPath} && sudo ${apacheBin} -t && sudo systemctl reload ${apacheSvc}`,
      };
    }

    return {
      ...baseMeta,
      verdict: 'safe-config-only',
      verdictTitle: `Native Apache mod_ssl PQC Ready on ${osInfo.label} (${pol.badge})`,
      verdictSummary: `${osInfo.label} links Apache mod_ssl against OpenSSL ${osInfo.openssl}. Configure SSLOpenSSLConfCmd Groups to enforce ${pol.badge} cleanly without legacy curve locks.`,
      preflightCmd: `sudo cp ${osInfo.apacheConfigPath} ${osInfo.apacheConfigPath}.bak\nopenssl list -kem-algorithms | grep -i ML-KEM`,
      configPath: osInfo.apacheConfigPath,
      configDiff: [
        { type: 'del', text: 'SSLProtocol -all +TLSv1.2' },
        { type: 'del', text: 'SSLOpenSSLConfCmd Curves X25519:prime256v1' },
        { type: 'add', text: `SSLProtocol ${pol.apacheProtocols}` },
        { type: 'add', text: `SSLOpenSSLConfCmd Groups ${pol.openssl35Groups}` },
      ],
      cdnNote,
      verifyCmd: `sudo ${apacheBin} -t && sudo systemctl reload ${apacheSvc}\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-apache`,
      rollbackCmd: `sudo cp ${osInfo.apacheConfigPath}.bak ${osInfo.apacheConfigPath} && sudo ${apacheBin} -t && sudo systemctl reload ${apacheSvc}`,
    };
  }

  // 4. OpenLiteSpeed
  if (serviceId === 'openlitespeed') {
    if (isStrictPQ) {
      return {
        ...baseMeta,
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Policy Unsupported: OpenLiteSpeed Does Not Expose ML-KEM-Only Group Enforcement`,
        verdictSummary: `OpenLiteSpeed bundles BoringSSL (supporting X25519MLKEM768 opportunistically on OLS 1.8.4+), but its listener sslProtocol setting does not reject classical TLS 1.3 X25519 clients.`,
        crashWarning: `DO NOT rely on OpenLiteSpeed listener flags to enforce "PQC Required". Switch policy to "PQC Preferred" / "Modern" or use Nginx/HAProxy on OpenSSL 3.5+ for strict internal ML-KEM-only listeners.`,
        preflightCmd: `/usr/local/lsws/bin/openlitespeed -v\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-ols-pre`,
        configPath: '/usr/local/lsws/conf/httpd_config.conf (no ML-KEM-only lock)',
        configDiff: [
          { type: 'ctx', text: '# POLICY BLOCKED: OpenLiteSpeed cannot reject classical TLS 1.3 X25519 clients.' },
          { type: 'ctx', text: '# Switch policy to "PQC Preferred" or use OpenSSL 3.5+ Nginx/HAProxy.' },
        ],
        cdnNote,
        verifyCmd: `updatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-ols-verify`,
        rollbackCmd: `# No OpenLiteSpeed changes emitted.`,
      };
    }
    return {
      ...baseMeta,
      verdict: 'workaround-available',
      verdictTitle: `Bundled BoringSSL Stack on ${osInfo.label}`,
      verdictSummary: `OpenLiteSpeed ignores ${osInfo.label}'s system OpenSSL (${osInfo.openssl}) because it statically bundles BoringSSL. Upgrade OLS to >= 1.8.4 and ensure TLS 1.3 (bit 16) is enabled.`,
      preflightCmd: `/usr/local/lsws/bin/openlitespeed -v\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-ols-pre`,
      configPath: '/usr/local/lsws/conf/httpd_config.conf',
      configDiff: [
        { type: 'ctx', text: 'listener SSL {' },
        { type: 'ctx', text: '  address                 *:443' },
        { type: 'ctx', text: '  secure                  1' },
        { type: 'del', text: '  sslProtocol             8    # TLS 1.2 only (no TLS 1.3 / no ML-KEM)' },
        { type: 'add', text: `  sslProtocol             ${pol.tlsVersions.includes('TLSv1.2') ? '24   # TLS 1.2 + TLS 1.3' : '16   # TLS 1.3 only (' + pol.badge + ')'}` },
        { type: 'add', text: '  enableQuic              1    # Optional HTTP/3 QUIC with BoringSSL PQC' },
        { type: 'ctx', text: '}' },
      ],
      cdnNote,
      verifyCmd: `sudo /usr/local/lsws/bin/lswsctrl restart\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-ols-post`,
      rollbackCmd: `sudo cp /usr/local/lsws/conf/httpd_config.conf.bak /usr/local/lsws/conf/httpd_config.conf && sudo /usr/local/lsws/bin/lswsctrl restart`,
    };
  }

  // 5. PostgreSQL 18+
  if (serviceId === 'postgresql') {
    if (!isNative) {
      return {
        ...baseMeta,
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Blocked: PostgreSQL on ${osInfo.label} Links OpenSSL ${osInfo.openssl}`,
        verdictSummary: `Setting ssl_groups = 'X25519MLKEM768' fails on ${osInfo.label} because OpenSSL ${osInfo.openssl} lacks ML-KEM AND PostgreSQL < 18 lacks the ssl_groups directive (PG 17 locks ssl_ecdh_curve via OBJ_sn2nid).`,
        crashWarning: `DO NOT set ssl_groups or X25519MLKEM768 until running PostgreSQL 18+ on OpenSSL 3.5+ (live-verified on Ubuntu 26.04 CT 257 & Arch CT 260).`,
        preflightCmd: `psql --version\nopenssl version\nldd "$(which postgres 2>/dev/null || find /usr/lib/postgresql -name postgres | head -n 1)" | grep -E "ssl|crypto"`,
        configPath: osInfo.pgConfigPath,
        configDiff:
          policyId === 'pqc-required'
            ? [
                { type: 'ctx', text: '# BLOCKED: PQC Required policy cannot be satisfied on PostgreSQL < 18 or OpenSSL < 3.5.' },
                { type: 'ctx', text: '# Refusing to emit a classical TLS 1.3 fallback configuration under strict PQC Required policy.' },
                { type: 'ctx', text: '# Required prerequisite: Upgrade to PostgreSQL 18+ on OpenSSL 3.5+ (e.g. Ubuntu 26.04 / Debian 13 + PG 18) before applying ssl_groups.' },
              ]
            : [
                { type: 'ctx', text: '# Safe preparation on OpenSSL 3.0 / PG < 18 (enforce TLS 1.3 first)' },
                { type: 'del', text: "ssl_min_protocol_version = 'TLSv1.2'" },
                { type: 'add', text: "ssl_min_protocol_version = 'TLSv1.3'" },
                { type: 'add', text: "# Upgrade to PG 18+ & OpenSSL 3.5+ before adding: ssl_groups = 'X25519MLKEM768:X25519'" },
              ],
        cdnNote: 'Database TLS is east-west traffic. Verify both server AND client driver (libpq / Go pgx) support ML-KEM, and test both sslrequest & direct ALPN modes.',
        verifyCmd: `updatetls probe --target "postgres://127.0.0.1:5432?mode=sslrequest" --out /tmp/ut-pg`,
        rollbackCmd: `sudo cp ${osInfo.pgConfigPath}.bak ${osInfo.pgConfigPath} && sudo systemctl reload postgresql`,
      };
    }

    return {
      ...baseMeta,
      verdict: 'safe-config-only',
      verdictTitle: `PostgreSQL 18+ Native ssl_groups Ready on ${osInfo.label} (${pol.badge})`,
      verdictSummary: `Live-verified on Ubuntu 26.04 PG 18.7 (CT 257): PG 18 defaults ssl_groups to classical X25519:prime256v1 until explicitly configured. Setting ssl_groups enables X25519MLKEM768 on BOTH sslrequest and PG 17+ direct ALPN ("postgresql"). Note: PG 17 and earlier still lock P-256 via ssl_ecdh_curve.`,
      preflightCmd: `# Confirm PostgreSQL >= 18 and OpenSSL 3.5+\npsql --version\nsu - postgres -c "psql -tAc 'SHOW ssl_groups;'"\nopenssl list -kem-algorithms | grep -i ML-KEM`,
      configPath: osInfo.pgConfigPath,
      configDiff: [
        { type: 'ctx', text: `# PostgreSQL 18+ TLS (${pol.badge}) — or apply via ALTER SYSTEM SET ssl_groups = '...'` },
        { type: 'ctx', text: 'ssl = on' },
        { type: 'del', text: "ssl_min_protocol_version = 'TLSv1.2'" },
        { type: 'add', text: "ssl_min_protocol_version = 'TLSv1.3'" },
        { type: 'add', text: `ssl_groups = '${pol.pg18Groups}'` },
      ],
      cdnNote: `Note: ${osInfo.pgVersionNote} UpdateTLS v2.0.3+ automatically reads both postgresql.conf and split data_directory/postgresql.auto.conf.`,
      verifyCmd: `sudo systemctl reload postgresql\nupdatetls probe --target "postgres://127.0.0.1:5432?mode=sslrequest" --target "postgres://127.0.0.1:5432?mode=direct" --out /tmp/ut-pg18`,
      rollbackCmd: `sudo -u postgres psql -c "ALTER SYSTEM RESET ssl_groups;" && sudo systemctl reload postgresql`,
    };
  }

  // 6. HAProxy
  if (serviceId === 'haproxy') {
    if (!isNative) {
      if (isStrictPQ) {
        return {
          ...baseMeta,
          verdict: 'crash-risk-upgrade-needed',
          verdictTitle: `Policy Blocked: HAProxy on ${osInfo.label} (OpenSSL ${osInfo.openssl}) Cannot Enforce "PQC Required"`,
          verdictSummary: `OpenSSL ${osInfo.openssl} cannot enforce ML-KEM-only TLS handshakes. No classical fallback config is emitted under "PQC Required".`,
          crashWarning: `Upgrade to an OpenSSL 3.5+ host (or AWS-LC HAProxy build) to enforce "PQC Required", or select "PQC Preferred" / "Modern".`,
          preflightCmd: `haproxy -vv | grep -iE "OpenSSL|AWS-LC|TLS"`,
          configPath: '/etc/haproxy/haproxy.cfg',
          configDiff: [
            { type: 'ctx', text: `# POLICY BLOCKED: "PQC Required" cannot be enforced on OpenSSL ${osInfo.openssl}.` },
            { type: 'ctx', text: '# Upgrade HAProxy/OpenSSL to 3.5+ or choose a non-strict policy above.' },
          ],
          cdnNote,
          verifyCmd: `updatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-haproxy`,
          rollbackCmd: `# No HAProxy changes emitted.`,
        };
      }
      return {
        ...baseMeta,
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Blocked: HAProxy on ${osInfo.label} Links OpenSSL ${osInfo.openssl}`,
        verdictSummary: `Live-verified on Ubuntu 24.04 (CT 256): HAProxy linked to OpenSSL ${osInfo.openssl} fails "haproxy -c" if curves includes X25519MLKEM768.`,
        crashWarning: `Do NOT pass "curves X25519MLKEM768" until "haproxy -vv" reports OpenSSL 3.5+ or AWS-LC!`,
        preflightCmd: `haproxy -vv | grep -iE "OpenSSL|AWS-LC|TLS"`,
        configPath: '/etc/haproxy/haproxy.cfg',
        configDiff: [
          { type: 'ctx', text: 'global' },
          { type: 'add', text: `    ssl-default-bind-options ssl-min-ver ${pol.haproxyMinVer} no-tls-tickets` },
          { type: 'add', text: `    ssl-default-bind-curves ${pol.openssl30Groups}` },
        ],
        cdnNote,
        verifyCmd: `sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-haproxy`,
        rollbackCmd: `sudo cp /etc/haproxy/haproxy.cfg.bak /etc/haproxy/haproxy.cfg && sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy`,
      };
    }

    return {
      ...baseMeta,
      verdict: 'safe-config-only',
      verdictTitle: `Native HAProxy ML-KEM Ready on ${osInfo.label} (${pol.badge})`,
      verdictSummary: `HAProxy linked to OpenSSL ${osInfo.openssl} on ${osInfo.label} supports X25519MLKEM768 via ssl-default-bind-curves.`,
      preflightCmd: `sudo cp /etc/haproxy/haproxy.cfg /etc/haproxy/haproxy.cfg.bak\nhaproxy -vv | grep -iE "OpenSSL|TLS"`,
      configPath: '/etc/haproxy/haproxy.cfg',
      configDiff: [
        { type: 'ctx', text: 'global' },
        { type: 'del', text: '    ssl-default-bind-curves X25519:prime256v1' },
        { type: 'add', text: `    ssl-default-bind-options ssl-min-ver ${pol.haproxyMinVer} no-tls-tickets` },
        { type: 'add', text: `    ssl-default-bind-curves ${pol.openssl35Groups}` },
      ],
      cdnNote,
      verifyCmd: `sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-haproxy`,
      rollbackCmd: `sudo cp /etc/haproxy/haproxy.cfg.bak /etc/haproxy/haproxy.cfg && sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy`,
    };
  }

  // 7. Default: Nginx (HTTPS)
  if (!isNative) {
    if (isStrictPQ) {
      return {
        ...baseMeta,
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Policy Blocked: Nginx on ${osInfo.label} (OpenSSL ${osInfo.openssl}) Cannot Enforce "PQC Required"`,
        verdictSummary: `Stock Nginx on ${osInfo.label} links OpenSSL ${osInfo.openssl} which lacks FIPS 203 ML-KEM. No classical config is emitted under "PQC Required" so you cannot accidentally deploy a classical listener thinking PQC is enforced.`,
        crashWarning: `Upgrade to Debian 13 / Ubuntu 26.04 / Fedora 44 / RHEL 10 (OpenSSL 3.5+) to enforce "PQC Required", or select "PQC Preferred" / "Modern" for classical preparation.`,
        preflightCmd: `nginx -V 2>&1 | grep -i openssl\nopenssl version`,
        configPath: osInfo.nginxConfigPath,
        configDiff: [
          { type: 'ctx', text: `# POLICY BLOCKED: "PQC Required" cannot be enforced on OpenSSL ${osInfo.openssl}.` },
          { type: 'ctx', text: '# Upgrade OS to OpenSSL 3.5+ or choose a non-strict policy above.' },
        ],
        cdnNote,
        verifyCmd: `updatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-nginx`,
        rollbackCmd: `# No Nginx configuration changes emitted.`,
      };
    }
    return {
      ...baseMeta,
      verdict: 'crash-risk-upgrade-needed',
      verdictTitle: `Crash Guard: ${osInfo.label} Stock Nginx Links OpenSSL ${osInfo.openssl}`,
      verdictSummary: `Adding "ssl_ecdh_curve X25519MLKEM768;" to stock Nginx on ${osInfo.label} immediately FAILS "nginx -t" (unknown curve name). Keep classical TLS 1.3 clean today and front with Caddy 2.10+ or upgrade OS.`,
      crashWarning: `DO NOT put X25519MLKEM768 in nginx.conf on ${osInfo.label} (OpenSSL ${osInfo.openssl}). Use Caddy 2.10+ for zero-OS-upgrade PQC or upgrade to Debian 13 / Ubuntu 26.04 / RHEL 10.`,
      preflightCmd: `nginx -V 2>&1 | grep -i openssl\nopenssl version`,
      configPath: osInfo.nginxConfigPath,
      configDiff: [
        { type: 'ctx', text: `# Safe classical TLS preparation on OpenSSL ${osInfo.openssl} (${pol.badge})` },
        { type: 'del', text: 'ssl_protocols TLSv1.2;' },
        { type: 'add', text: `ssl_protocols ${pol.nginxProtocols};` },
        { type: 'add', text: `ssl_ecdh_curve ${pol.openssl30Groups};` },
      ],
      cdnNote,
      verifyCmd: `sudo nginx -t && sudo systemctl reload nginx\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-nginx`,
      rollbackCmd: `sudo cp ${osInfo.nginxConfigPath}.bak ${osInfo.nginxConfigPath} && sudo nginx -t && sudo systemctl reload nginx`,
    };
  }

  return {
    ...baseMeta,
    verdict: 'safe-config-only',
    verdictTitle: `Native Nginx + OpenSSL ${osInfo.openssl} PQC Ready on ${osInfo.label} (${pol.badge})`,
    verdictSummary: `Live-verified on OVH-PVE: ${osInfo.label} links Nginx to OpenSSL ${osInfo.openssl}. Beware of multi-vhost split-brain (default_server SSL_CTX curves can affect sibling vhosts on the same IP:443) and openSUSE DEFAULT crypto-policy overrides.`,
    preflightCmd: `sudo cp ${osInfo.nginxConfigPath} ${osInfo.nginxConfigPath}.bak 2>/dev/null || true\nnginx -V 2>&1 | grep -i openssl\nopenssl list -kem-algorithms | grep -i ML-KEM`,
    configPath: osInfo.nginxConfigPath,
    configDiff: [
      { type: 'ctx', text: `# Policy: ${pol.badge} (apply in http {} or default_server to avoid vhost curve split-brain)` },
      { type: 'del', text: 'ssl_ecdh_curve X25519:prime256v1;' },
      { type: 'add', text: `ssl_protocols ${pol.nginxProtocols};` },
      { type: 'add', text: `ssl_ecdh_curve ${pol.openssl35Groups};` },
    ],
    cdnNote: isStrictPQ
      ? 'WARNING (PQC Required): Classical-only browsers/bots/health-checks will FAIL handshake with this strict curve list. Use only on controlled internal listeners!'
      : cdnNote,
    verifyCmd: `sudo nginx -t && sudo systemctl reload nginx\nupdatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-nginx-after`,
    rollbackCmd: `sudo cp ${osInfo.nginxConfigPath}.bak ${osInfo.nginxConfigPath} && sudo nginx -t && sudo systemctl reload nginx`,
  };
}
