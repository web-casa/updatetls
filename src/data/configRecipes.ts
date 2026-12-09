export interface ConfigRecipeResult {
  verdict: 'safe-config-only' | 'crash-risk-upgrade-needed' | 'workaround-available';
  verdictTitle: string;
  verdictSummary: string;
  crashWarning?: string;
  preflightCmd: string;
  configPath: string;
  configDiff: Array<{ type: 'ctx' | 'del' | 'add'; text: string }>;
  cdnNote: string;
  verifyCmd: string;
  rollbackCmd: string;
}

export const GENERATOR_OS_OPTIONS = [
  { id: 'debian-13', label: 'Debian 13 (Trixie)', openssl: '3.5.x', pqcNative: true },
  { id: 'ubuntu-2604', label: 'Ubuntu 26.04 LTS', openssl: '3.5.x', pqcNative: true },
  { id: 'rhel-10', label: 'RHEL 10 / Alma 10 / Rocky 10', openssl: '3.5.x', pqcNative: true },
  { id: 'ubuntu-2404', label: 'Ubuntu 24.04 LTS (Stock)', openssl: '3.0.13', pqcNative: false },
  { id: 'debian-12', label: 'Debian 12 (Bookworm)', openssl: '3.0.15', pqcNative: false },
  { id: 'rhel-9', label: 'RHEL 9 / Rocky 9', openssl: '3.2.2', pqcNative: false },
] as const;

export const GENERATOR_SERVICE_OPTIONS = [
  { id: 'nginx', label: 'Nginx (HTTPS)' },
  { id: 'caddy', label: 'Caddy 2.10+ (Go 1.24)' },
  { id: 'openssh', label: 'OpenSSH Server (sshd)' },
  { id: 'openlitespeed', label: 'OpenLiteSpeed' },
  { id: 'postgresql', label: 'PostgreSQL 18+ (TLS)' },
  { id: 'haproxy', label: 'HAProxy 3.x' },
] as const;

export const GENERATOR_TOPOLOGY_OPTIONS = [
  { id: 'direct', label: 'Direct Public Origin (No CDN)' },
  { id: 'cloudflare', label: 'Behind Cloudflare CDN (Edge + Origin)' },
  { id: 'aws-alb', label: 'Behind AWS ALB / CloudFront' },
] as const;

export function buildConfigRecipe(osId: string, serviceId: string, topologyId: string): ConfigRecipeResult {
  const osInfo = GENERATOR_OS_OPTIONS.find((o) => o.id === osId) ?? GENERATOR_OS_OPTIONS[0];
  const isNative = osInfo.pqcNative;

  const cdnNoteMap: Record<string, string> = {
    direct:
      'Direct origin traffic: Clients connect straight to your server. Keep classical fallback (X25519:secp384r1) after X25519MLKEM768 so legacy bots and strict corporate middleboxes (MTU 1500) degrade cleanly instead of timing out.',
    cloudflare:
      'Cloudflare Edge-to-Origin Split: Cloudflare already negotiates X25519MLKEM768 with ~70%+ browsers at the edge, which hides non-PQC origins. Set SSL/TLS mode to "Full (Strict)" and enable TLS 1.3 Origin Pull so the Cloudflare → Origin leg also negotiates ML-KEM.',
    'aws-alb':
      'AWS ALB / CloudFront: Ensure your ALB listener uses a post-quantum security policy (e.g. ELBSecurityPolicy-TLS13-1-2-PQ-2025+) AND upgrade your backend target group TLS stack if end-to-end encryption in VPC is required by NIST IR 8547.',
  };
  const cdnNote = cdnNoteMap[topologyId] ?? cdnNoteMap.direct;

  if (serviceId === 'caddy') {
    return {
      verdict: 'safe-config-only',
      verdictTitle: 'Zero-OS-Upgrade PQC Ready (Go 1.24+ Static Binary)',
      verdictSummary: `Caddy does not depend on ${osInfo.label}'s system OpenSSL (${osInfo.openssl}). Installing Caddy 2.10+ (built with Go 1.24+) immediately enables X25519MLKEM768 even on older LTS distros.`,
      preflightCmd: `# 1. Verify Caddy is compiled with Go >= 1.24\ncaddy version\ngo version -m "$(which caddy)" 2>/dev/null | head -n 3 || strings "$(which caddy)" | grep -E "go1\\.2[4-9]" | head -n 1`,
      configPath: '/etc/caddy/Caddyfile',
      configDiff: [
        { type: 'ctx', text: 'example.com {' },
        { type: 'del', text: '    tls {' },
        { type: 'del', text: '        curves x25519 secp384r1   # <-- Legacy pinning strips X25519MLKEM768!' },
        { type: 'del', text: '    }' },
        { type: 'add', text: '    tls {' },
        { type: 'add', text: '        protocols tls1.3          # Go 1.24+ auto-prefers X25519MLKEM768' },
        { type: 'add', text: '    }' },
        { type: 'ctx', text: '    reverse_proxy 127.0.0.1:8080' },
        { type: 'ctx', text: '}' },
      ],
      cdnNote,
      verifyCmd: `# Validate Caddyfile & confirm live X25519MLKEM768 negotiation\ncaddy validate --config /etc/caddy/Caddyfile\nsudo systemctl reload caddy\nopenssl s_client -connect 127.0.0.1:443 -servername example.com -groups X25519MLKEM768 -brief </dev/null`,
      rollbackCmd: `sudo cp /etc/caddy/Caddyfile.bak /etc/caddy/Caddyfile && sudo systemctl reload caddy`,
    };
  }

  if (serviceId === 'openssh') {
    if (!isNative) {
      return {
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Crash Guard: ${osInfo.label} OpenSSH Lacks NIST ML-KEM-768`,
        verdictSummary: `Stock OpenSSH on ${osInfo.label} is < 9.9. Adding mlkem768x25519-sha256 directly to sshd_config will cause "sshd -t" to FAIL and can lock you out of remote SSH.`,
        crashWarning: `DO NOT add mlkem768x25519-sha256 on ${osInfo.label} stock sshd — it fails validation ("Unsupported KEX algorithm"). Use sntrup761x25519-sha512@openssh.com as an interim hybrid KEX until upgrading to OpenSSH 10.0+.`,
        preflightCmd: `# Confirm supported KEX algorithms BEFORE editing sshd_config\nssh -V\nssh -Q kex | grep -E "mlkem|sntrup"`,
        configPath: '/etc/ssh/sshd_config.d/99-pqc-interim.conf',
        configDiff: [
          { type: 'ctx', text: '# Safe interim PQC hybrid KEX for OpenSSH 9.0–9.8 (no ML-KEM yet)' },
          { type: 'del', text: 'KexAlgorithms curve25519-sha256,diffie-hellman-group16-sha512' },
          { type: 'add', text: 'KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org' },
        ],
        cdnNote: 'SSH does not traverse standard HTTP CDNs (unless using Cloudflare Spectrum / Tunnel). Ensure bastion hosts and client laptops also run OpenSSH 9.9+ to complete the PQC handshake.',
        verifyCmd: `# Always test config in a separate check before reloading!\nsudo sshd -t && sudo systemctl reload ssh\nssh -vv -o BatchMode=yes -o ConnectTimeout=5 localhost 2>&1 | grep "kex: algorithm:"`,
        rollbackCmd: `sudo rm -f /etc/ssh/sshd_config.d/99-pqc-interim.conf && sudo sshd -t && sudo systemctl reload ssh`,
      };
    }

    return {
      verdict: 'safe-config-only',
      verdictTitle: `Native OpenSSH 9.9/10.x ML-KEM-768 Supported on ${osInfo.label}`,
      verdictSummary: `${osInfo.label} ships OpenSSH with native mlkem768x25519-sha256. The main pitfall is legacy CIS/Ansible hardening rules pinning classical KexAlgorithms.`,
      preflightCmd: `# Verify sshd supports mlkem768x25519-sha256 and inspect effective runtime KEX\nssh -Q kex | grep mlkem\nsudo sshd -T | grep -i "^kexalgorithms"`,
      configPath: '/etc/ssh/sshd_config.d/99-pqc-mlkem.conf',
      configDiff: [
        { type: 'ctx', text: '# Prioritize NIST FIPS 203 hybrid KEX while retaining clean classical fallback' },
        { type: 'del', text: 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256' },
        { type: 'add', text: 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256' },
      ],
      cdnNote: 'OpenSSH PQC protects session confidentiality against Harvest-Now-Decrypt-Later (HNDL) today. Keep an open root/admin SSH terminal while reloading sshd.',
      verifyCmd: `sudo sshd -t && sudo systemctl reload ssh\nssh -vv -o KexAlgorithms=mlkem768x25519-sha256 -o BatchMode=yes 127.0.0.1 2>&1 | grep -E "kex: algorithm:|SSH-2.0"`,
      rollbackCmd: `sudo rm -f /etc/ssh/sshd_config.d/99-pqc-mlkem.conf && sudo sshd -t && sudo systemctl reload ssh`,
    };
  }

  if (serviceId === 'openlitespeed') {
    return {
      verdict: 'workaround-available',
      verdictTitle: 'Independent Bundled BoringSSL Stack Detected',
      verdictSummary: `OpenLiteSpeed ignores ${osInfo.label}'s system OpenSSL (${osInfo.openssl}) because it statically bundles BoringSSL. Upgrade OLS to >= 1.8.4 rather than recompiling OS OpenSSL.`,
      preflightCmd: `# Check OpenLiteSpeed version and live TLS group support\n/usr/local/lsws/bin/openlitespeed -v\nopenssl s_client -connect 127.0.0.1:443 -groups X25519MLKEM768 -brief </dev/null`,
      configPath: '/usr/local/lsws/conf/httpd_config.conf',
      configDiff: [
        { type: 'ctx', text: 'listener SSL {' },
        { type: 'ctx', text: '  address                 *:443' },
        { type: 'ctx', text: '  secure                  1' },
        { type: 'del', text: '  sslProtocol             24   # TLS 1.2 + 1.3 (check if TLS 1.3 disabled)' },
        { type: 'add', text: '  sslProtocol             24   # Ensure TLSv1.3 (bit 16) is enabled' },
        { type: 'add', text: '  enableQuic              1    # Optional HTTP/3 QUIC with BoringSSL PQC' },
        { type: 'ctx', text: '}' },
      ],
      cdnNote,
      verifyCmd: `# Upgrade OpenLiteSpeed if needed, restart gracefully, and probe live\nsudo apt-get update && sudo apt-get install --only-upgrade openlitespeed\nsudo /usr/local/lsws/bin/lswsctrl restart\nopenssl s_client -connect 127.0.0.1:443 -groups X25519MLKEM768 -brief </dev/null`,
      rollbackCmd: `sudo /usr/local/lsws/bin/lswsctrl restart # Restore previous httpd_config.conf backup if needed`,
    };
  }

  if (serviceId === 'postgresql') {
    if (!isNative) {
      return {
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Blocked: ${osInfo.label} Links PostgreSQL Against OpenSSL ${osInfo.openssl}`,
        verdictSummary: `Setting X25519MLKEM768 in postgresql.conf on ${osInfo.label} will prevent PostgreSQL from starting. In addition, the ssl_groups directive was introduced in PostgreSQL 18 (PostgreSQL 17 only accepts ssl_ecdh_curve).`,
        crashWarning: `PostgreSQL links dynamically to system libcrypto (${osInfo.openssl}), and ssl_groups requires PostgreSQL 18+. Do NOT set X25519MLKEM768 or ssl_groups until running PostgreSQL 18+ on OpenSSL 3.5 (Debian 13 / Ubuntu 26.04 / RHEL 10), or front PostgreSQL with a PQC TLS proxy.`,
        preflightCmd: `# Verify PostgreSQL major version (>= 18 for ssl_groups) and linked libcrypto\npsql --version\nldd "$(which postgres 2>/dev/null || find /usr/lib/postgresql -name postgres | head -n 1)" | grep -E "ssl|crypto"\nopenssl version`,
        configPath: '/etc/postgresql/<pg-major>/main/postgresql.conf',
        configDiff: [
          { type: 'ctx', text: '# Safe preparation on OpenSSL 3.0/3.2 (enforce TLS 1.3 first)' },
          { type: 'del', text: "ssl_min_protocol_version = 'TLSv1.2'" },
          { type: 'add', text: "ssl_min_protocol_version = 'TLSv1.3'" },
          { type: 'add', text: "# Only on PostgreSQL 18+ AND OpenSSL 3.5+: ssl_groups = 'X25519MLKEM768:X25519:prime256v1'" },
        ],
        cdnNote: 'Database connections are typically east-west VPC traffic. Remember both server AND client (libpq / Go pgx / Rust tokio-postgres) must support X25519MLKEM768.',
        verifyCmd: `psql "host=127.0.0.1 sslmode=require" -c "SELECT version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid();"`,
        rollbackCmd: `sudo cp /etc/postgresql/<pg-major>/main/postgresql.conf.bak /etc/postgresql/<pg-major>/main/postgresql.conf && sudo systemctl reload postgresql`,
      };
    }

    return {
      verdict: 'safe-config-only',
      verdictTitle: `PostgreSQL 18+ & OpenSSL 3.5 Ready on ${osInfo.label}`,
      verdictSummary: `${osInfo.label} provides OpenSSL 3.5 to both PostgreSQL server and libpq clients. Important verified trap: PostgreSQL 17 hardcodes ssl_ecdh_curve = 'prime256v1' via OBJ_sn2nid() and rejects X25519MLKEM768 — PostgreSQL 18+ (ssl_groups) is required for native ML-KEM, or front PG 17 with a PQC TLS proxy.`,
      preflightCmd: `# 1. Back up postgresql.conf and confirm PostgreSQL >= 18 + OpenSSL 3.5\nsudo cp /etc/postgresql/18/main/postgresql.conf /etc/postgresql/18/main/postgresql.conf.bak\npsql --version\nopenssl version && openssl list -kem-algorithms | grep -i ML-KEM`,
      configPath: '/etc/postgresql/18/main/postgresql.conf',
      configDiff: [
        { type: 'ctx', text: '# Requires PostgreSQL 18+ (verified on Debian 13: PG 17 ssl_ecdh_curve rejects X25519MLKEM768 via OBJ_sn2nid)' },
        { type: 'ctx', text: 'ssl = on' },
        { type: 'del', text: "#ssl_ecdh_curve = 'prime256v1'" },
        { type: 'add', text: "ssl_min_protocol_version = 'TLSv1.3'" },
        { type: 'add', text: "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'" },
      ],
      cdnNote: 'Audit application container base images too — an app running inside `python:3.12-bookworm` (OpenSSL 3.0) will silently fall back to classical X25519 when connecting to this database.',
      verifyCmd: `sudo systemctl reload postgresql\nopenssl s_client -starttls postgres -connect 127.0.0.1:5432 -groups X25519MLKEM768 -brief </dev/null`,
      rollbackCmd: `sudo cp /etc/postgresql/18/main/postgresql.conf.bak /etc/postgresql/18/main/postgresql.conf && sudo systemctl reload postgresql`,
    };
  }

  if (serviceId === 'haproxy') {
    if (!isNative) {
      return {
        verdict: 'crash-risk-upgrade-needed',
        verdictTitle: `Crash Guard: Stock HAProxy on ${osInfo.label} Uses OpenSSL ${osInfo.openssl}`,
        verdictSummary: `Adding X25519MLKEM768 to HAProxy curves on ${osInfo.label} will cause "haproxy -c" to abort with unknown group error.`,
        crashWarning: `System OpenSSL is ${osInfo.openssl}. Either upgrade the proxy node to Debian 13 / Ubuntu 26.04, or run HAProxy 3.2 built against AWS-LC / OpenSSL 3.5 in a container.`,
        preflightCmd: `haproxy -vv | grep -E "OpenSSL|AWS-LC|TLS"`,
        configPath: '/etc/haproxy/haproxy.cfg',
        configDiff: [
          { type: 'ctx', text: 'global' },
          { type: 'add', text: '    # Wait until haproxy -vv reports OpenSSL 3.5+ or AWS-LC 1.38+' },
          { type: 'ctx', text: '    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets' },
        ],
        cdnNote,
        verifyCmd: `haproxy -c -f /etc/haproxy/haproxy.cfg`,
        rollbackCmd: `sudo cp /etc/haproxy/haproxy.cfg.bak /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy`,
      };
    }

    return {
      verdict: 'safe-config-only',
      verdictTitle: `HAProxy + OpenSSL 3.5 Ready on ${osInfo.label}`,
      verdictSummary: `${osInfo.label}'s HAProxy links OpenSSL 3.5. Configure explicit curve ordering with classical fallback and enable TLS 1.3 on frontend binds.`,
      preflightCmd: `haproxy -vv | grep -E "Built with OpenSSL|Running on OpenSSL"`,
      configPath: '/etc/haproxy/haproxy.cfg',
      configDiff: [
        { type: 'ctx', text: 'global' },
        { type: 'del', text: '    ssl-default-bind-curves X25519:P-256' },
        { type: 'add', text: '    ssl-default-bind-curves X25519MLKEM768:X25519:secp384r1' },
        { type: 'add', text: '    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets' },
      ],
      cdnNote,
      verifyCmd: `haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy\nopenssl s_client -connect 127.0.0.1:443 -groups X25519MLKEM768 -brief </dev/null`,
      rollbackCmd: `sudo cp /etc/haproxy/haproxy.cfg.bak /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy`,
    };
  }

  // Default: Nginx
  if (!isNative) {
    return {
      verdict: 'crash-risk-upgrade-needed',
      verdictTitle: `Crash Guard: Do NOT Add X25519MLKEM768 to Stock Nginx on ${osInfo.label}`,
      verdictSummary: `${osInfo.label} links stock Nginx against OpenSSL ${osInfo.openssl}, which has no native ML-KEM support. Editing ssl_ecdh_curve directly will break "nginx -t".`,
      crashWarning: `Pasting "ssl_ecdh_curve X25519MLKEM768;" on ${osInfo.label} triggers: nginx: [emerg] SSL_CTX_set1_curves_list("X25519MLKEM768") failed. Choose one of two safe paths: (A) upgrade host to Debian 13 / Ubuntu 26.04, or (B) front Nginx with Caddy 2.10+ / OpenSSL 3.5 edge container.`,
      preflightCmd: `# 1. Confirm why stock Nginx cannot negotiate ML-KEM yet\nnginx -V 2>&1 | grep -oE "OpenSSL [0-9.a-z-]+" \nopenssl list -kem-algorithms 2>/dev/null | grep -i ML-KEM || echo "NO_NATIVE_MLKEM_IN_OPENSSL"`,
      configPath: '/etc/nginx/conf.d/pqc-audit-prep.conf',
      configDiff: [
        { type: 'ctx', text: '# Safe preparation step on OpenSSL 3.0/3.2 (will NOT crash nginx -t)' },
        { type: 'add', text: 'log_format tls_pqc_audit \'$remote_addr "$request" $status proto=$ssl_protocol curve=$ssl_curve\';' },
        { type: 'add', text: 'access_log /var/log/nginx/tls_pqc_audit.log tls_pqc_audit;' },
        { type: 'ctx', text: '# Ensure TLSv1.3 is active before migrating OpenSSL:' },
        { type: 'add', text: 'ssl_protocols TLSv1.2 TLSv1.3;' },
      ],
      cdnNote,
      verifyCmd: `# Validate prep config safely\nsudo nginx -t && sudo systemctl reload nginx\n# Recommended fast-path without OS reinstall: front port 443 with Caddy 2.10+ (select Caddy on left)`,
      rollbackCmd: `sudo rm -f /etc/nginx/conf.d/pqc-audit-prep.conf && sudo nginx -t && sudo systemctl reload nginx`,
    };
  }

  return {
    verdict: 'safe-config-only',
    verdictTitle: `Safe Config Patch: Nginx + OpenSSL 3.5 Ready on ${osInfo.label}`,
    verdictSummary: `${osInfo.label} links Nginx against OpenSSL 3.5. Remove legacy ssl_ecdh_curve locks (or put X25519MLKEM768 first) and enable $ssl_curve logging to prove live negotiation.`,
    preflightCmd: `# 1. Confirm Nginx runtime actually links OpenSSL >= 3.5.0\nnginx -V 2>&1 | grep -oE "OpenSSL [0-9.a-z-]+"\nldd "$(which nginx)" | grep libcrypto\n# 2. Find any legacy ssl_ecdh_curve directives silently blocking ML-KEM\ngrep -rn "ssl_ecdh_curve" /etc/nginx/`,
    configPath: '/etc/nginx/conf.d/tls-pqc.conf',
    configDiff: [
      { type: 'ctx', text: '# Modern hybrid PQC TLS 1.3 profile (safe fallback for older clients & middleboxes)' },
      { type: 'del', text: 'ssl_protocols TLSv1.2;' },
      { type: 'del', text: 'ssl_ecdh_curve X25519:secp384r1;   # <-- Blocks OpenSSL 3.5 default X25519MLKEM768!' },
      { type: 'add', text: 'ssl_protocols TLSv1.2 TLSv1.3;' },
      { type: 'add', text: 'ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;' },
      { type: 'add', text: '' },
      { type: 'add', text: '# Audit real negotiated key-exchange groups in access logs' },
      { type: 'add', text: 'log_format pqc_verify \'$remote_addr $ssl_protocol $ssl_cipher group=$ssl_curve "$request"\';' },
      { type: 'add', text: 'access_log /var/log/nginx/pqc_verify.log pqc_verify;' },
    ],
    cdnNote,
    verifyCmd: `# Test config, reload gracefully, and verify real X25519MLKEM768 negotiation\nsudo nginx -t && sudo systemctl reload nginx\nopenssl s_client -connect 127.0.0.1:443 -servername yourdomain.com -groups X25519MLKEM768 -brief </dev/null\ntail -n 5 /var/log/nginx/pqc_verify.log`,
    rollbackCmd: `sudo cp /etc/nginx/conf.d/tls-pqc.conf.bak /etc/nginx/conf.d/tls-pqc.conf && sudo nginx -t && sudo systemctl reload nginx`,
  };
}

// Precomputed ONCE at module initialization (eliminates 108x per-request recipe rebuild in SSR; Pi P1-3)
export const ALL_CONFIG_RECIPES: Readonly<Record<string, ConfigRecipeResult>> = (() => {
  const map: Record<string, ConfigRecipeResult> = {};
  for (const os of GENERATOR_OS_OPTIONS) {
    for (const svc of GENERATOR_SERVICE_OPTIONS) {
      for (const topo of GENERATOR_TOPOLOGY_OPTIONS) {
        map[`${os.id}|${svc.id}|${topo.id}`] = buildConfigRecipe(os.id, svc.id, topo.id);
      }
    }
  }
  return map;
})();
