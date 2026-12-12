import { evaluateVersion } from './versionEvaluator.ts';

export type DepStatus = 'pqc_ready' | 'upgrade_needed' | 'runtime_dependent' | 'gm_crypto' | 'classical_only';

export interface DepFinding {
  id: string;
  ecosystem: string;
  pkg: string;
  version: string;
  status: DepStatus;
  statusLabel: string;
  summary: string;
  remediation: string;
  algorithms: string[];
}

export interface ProjectAuditResult {
  fileName: string;
  ecosystem: string;
  scannedAt: string;
  totalDependenciesScanned: number;
  findings: DepFinding[];
  counts: {
    pqcReady: number;
    upgradeNeeded: number;
    classicalOnly: number;
    runtimeDependent: number;
    gmCrypto: number;
  };
}

function semverGte(ver: string, minMajor: number, minMinor: number, minPatch = 0): boolean {
  const m = ver.replace(/^[^0-9]*/, '').match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!m) return false;
  const maj = Number(m[1] || 0);
  const min = Number(m[2] || 0);
  const pat = Number(m[3] || 0);
  if (maj !== minMajor) return maj > minMajor;
  if (min !== minMinor) return min > minMinor;
  return pat >= minPatch;
}

function parseGoMod(text: string, fileName: string): ProjectAuditResult {
  const findings: DepFinding[] = [];
  let totalDeps = 0;

  const toolchainLine = text.match(/^\s*toolchain\s+go(\d+\.\d+(?:\.\d+)?(?:(?:rc|beta|alpha)\d+)?)/m);
  const goLine = text.match(/^\s*go\s+(\d+\.\d+(?:\.\d+)?(?:(?:rc|beta|alpha)\d+)?)/m);
  if (toolchainLine || goLine) {
    const v = toolchainLine ? toolchainLine[1] : goLine![1];
    const sourceField = toolchainLine ? 'toolchain' : 'go';
    const evalRes = evaluateVersion({ product: 'go', version: v, ecosystem: 'go' });
    const hasMLDSA = evalRes.matchedRuleId === 'go-127-mlkem-mldsa';
    const hasMLKEM = evalRes.state === 'default_enabled' || evalRes.state === 'capable';
    const caveat = toolchainLine
      ? 'Declared via go.mod `toolchain` directive (verify actual compiled binary with `updatetls probe` or `go version -m`).'
      : 'Note: the `go` directive in go.mod is only a minimum language/toolchain floor, not proof of the Go compiler version used to build production binaries.';
    findings.push({
      id: 'go-toolchain',
      ecosystem: 'Go',
      pkg: `go (go.mod ${sourceField} directive)`,
      version: v,
      status: hasMLKEM ? 'pqc_ready' : 'upgrade_needed',
      statusLabel: hasMLDSA
        ? 'Minimum Toolchain >= Go 1.27 (ML-KEM + ML-DSA)'
        : hasMLKEM
          ? `Minimum Toolchain >= Go 1.24 (${evalRes.label || 'X25519MLKEM768'})`
          : `Upgrade Needed (${evalRes.label || '< Go 1.24'})`,
      summary: hasMLDSA
        ? `Go ${v} includes native TLS 1.3 X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, pure MLKEM1024, and crypto/mldsa X.509. ${caveat}`
        : hasMLKEM
          ? `Go ${v} enables X25519MLKEM768 by default in crypto/tls (Go 1.27 adds pure MLKEM1024 & ML-DSA). ${caveat}`
          : `Go ${v} does not meet Go 1.24 stable X25519MLKEM768 support in crypto/tls. ${caveat}`,
      remediation: hasMLKEM
        ? 'Confirm the production binary compiler via `go version -m <bin>` and ensure `tls.Config.CurvePreferences` does not pin classical-only curves.'
        : 'Upgrade go.mod toolchain to stable Go 1.24+ (or Go 1.27.5+ for ML-DSA & MLKEM1024) and rebuild binaries.',
      algorithms: evalRes.algorithms.length > 0 ? evalRes.algorithms : ['X25519'],
    });
  }

  const lineReqRe = /^\s*(?:require\s+)?([a-zA-Z0-9._/-]+)\s+(v[^\s/]+)/;
  for (const rawLine of text.split(/\r?\n/)) {
    if (rawLine.length > 1024) continue;
    const m = lineReqRe.exec(rawLine);
    if (!m || !m[1].includes('.')) continue;
    totalDeps++;
    const pkg = m[1];
    const ver = m[2];
    if (pkg === 'github.com/cloudflare/circl') {
      findings.push({
        id: `go-${pkg}`,
        ecosystem: 'Go',
        pkg,
        version: ver,
        status: 'pqc_ready',
        statusLabel: 'PQC Library (CIRCL)',
        summary: 'Cloudflare CIRCL provides ML-KEM, ML-DSA, and hybrid post-quantum primitives in Go.',
        remediation: 'Keep CIRCL updated to FIPS 203/204 final parameter sets (avoid legacy draft Kyber768).',
        algorithms: ['ML-KEM-768', 'ML-DSA-65'],
      });
    } else if (pkg === 'github.com/quic-go/quic-go') {
      const ok = semverGte(ver, 0, 50);
      findings.push({
        id: `go-${pkg}`,
        ecosystem: 'Go',
        pkg,
        version: ver,
        status: ok ? 'pqc_ready' : 'upgrade_needed',
        statusLabel: ok ? 'HTTP/3 QUIC PQC Ready' : 'Upgrade quic-go for Go 1.24+ PQC',
        summary: 'quic-go delegates TLS 1.3 handshake to Go stdlib crypto/tls (supports X25519MLKEM768 over UDP QUIC on Go 1.24+).',
        remediation: ok ? 'Verify UDP/443 HTTP/3 negotiation with `updatetls scan`.' : 'Upgrade quic-go to >= v0.50 on Go 1.24+.',
        algorithms: ok ? ['X25519MLKEM768'] : ['X25519'],
      });
    } else if (pkg === 'golang.org/x/crypto') {
      const ok = semverGte(ver, 0, 35);
      findings.push({
        id: `go-${pkg}`,
        ecosystem: 'Go',
        pkg,
        version: ver,
        status: ok ? 'pqc_ready' : 'upgrade_needed',
        statusLabel: ok ? 'SSH mlkem768x25519 Ready' : 'Upgrade x/crypto for SSH ML-KEM',
        summary: 'golang.org/x/crypto/ssh added mlkem768x25519-sha256 support in recent releases.',
        remediation: ok ? 'Ensure SSH Config.KeyExchanges does not restrict to classical-only KEX.' : 'Upgrade golang.org/x/crypto to latest (>= v0.35.0).',
        algorithms: ok ? ['mlkem768x25519-sha256'] : ['curve25519-sha256'],
      });
    } else if (pkg.includes('gmsm') || pkg.includes('tongsuo')) {
      findings.push({
        id: `go-${pkg}`,
        ecosystem: 'Go',
        pkg,
        version: ver,
        status: 'gm_crypto',
        statusLabel: 'GM/T Chinese Crypto Module',
        summary: 'Implements SM2/SM3/SM4/TLCP Chinese national cryptography standards.',
        remediation: 'Track NGCC post-quantum standards for future hybrid GM + PQC migration.',
        algorithms: ['SM2'],
      });
    }
  }

  return buildResult(fileName, 'Go (go.mod)', totalDeps, findings);
}

function parseCargoLock(text: string, fileName: string): ProjectAuditResult {
  const findings: DepFinding[] = [];
  const pkgBlocks = text.split(/\[\[package\]\]/).slice(1);
  const seen = new Set<string>();

  for (const blk of pkgBlocks) {
    const nameM = blk.match(/name\s*=\s*"([^"]+)"/);
    const verM = blk.match(/version\s*=\s*"([^"]+)"/);
    if (!nameM || !verM) continue;
    const pkg = nameM[1];
    const ver = verM[1];
    const key = `${pkg}@${ver}`;
    if (seen.has(key)) continue;
    seen.add(key);

    if (pkg === 'rustls') {
      const evalRes = evaluateVersion({ product: 'rustls', version: ver, ecosystem: 'cargo' });
      const defOn = evalRes.state === 'default_enabled';
      const minSup = defOn || evalRes.state === 'capable' || evalRes.state === 'conditional';
      findings.push({
        id: `cargo-${key}`,
        ecosystem: 'Rust',
        pkg,
        version: ver,
        status: defOn ? 'pqc_ready' : minSup ? 'runtime_dependent' : 'upgrade_needed',
        statusLabel: defOn ? 'PQC Default (with aws-lc-rs)' : minSup ? 'Capable (opt-in provider)' : 'Upgrade Needed (< 0.23.22)',
        summary: 'rustls supports X25519MLKEM768 starting at 0.23.22 and enabled by default in 0.23.27+ ONLY when using the aws-lc-rs CryptoProvider (NOT ring).',
        remediation: 'Use rustls >= 0.23.27 with default aws-lc-rs provider; check if ring is still forced via Cargo features.',
        algorithms: evalRes.algorithms.length > 0 ? evalRes.algorithms : defOn ? ['X25519MLKEM768'] : ['X25519'],
      });
    } else if (pkg === 'aws-lc-rs' || pkg === 'aws-lc-sys') {
      findings.push({
        id: `cargo-${key}`,
        ecosystem: 'Rust',
        pkg,
        version: ver,
        status: 'pqc_ready',
        statusLabel: 'PQC Provider (AWS-LC)',
        summary: 'AWS-LC provides FIPS-oriented ML-KEM & hybrid TLS key exchange for rustls.',
        remediation: 'Keep aws-lc-rs updated and verify rustls activates the aws-lc-rs provider at runtime.',
        algorithms: ['X25519MLKEM768', 'ML-KEM-768'],
      });
    } else if (pkg === 'ring') {
      findings.push({
        id: `cargo-${key}`,
        ecosystem: 'Rust',
        pkg,
        version: ver,
        status: 'classical_only',
        statusLabel: 'Classical Only (No ML-KEM)',
        summary: '`ring` does not implement FIPS 203 ML-KEM. If rustls is configured with the `ring` CryptoProvider, TLS 1.3 stays classical X25519.',
        remediation: 'Switch rustls CryptoProvider from `ring` to `aws-lc-rs` (default in rustls 0.23+).',
        algorithms: ['X25519'],
      });
    } else if (pkg === 'openssl' || pkg === 'native-tls') {
      findings.push({
        id: `cargo-${key}`,
        ecosystem: 'Rust',
        pkg,
        version: ver,
        status: 'runtime_dependent',
        statusLabel: 'Depends on Host OpenSSL',
        summary: 'Links host or vendored OpenSSL; PQC requires OpenSSL 3.5+ at runtime or build time.',
        remediation: 'Check `ldd` on the compiled binary or migrate TLS to rustls + aws-lc-rs for OS-independent PQC.',
        algorithms: [],
      });
    } else if (pkg === 'ml-kem' || pkg === 'fips203' || pkg === 'ml-dsa' || pkg === 'fips204' || pkg.startsWith('pqcrypto')) {
      findings.push({
        id: `cargo-${key}`,
        ecosystem: 'Rust',
        pkg,
        version: ver,
        status: 'pqc_ready',
        statusLabel: 'Direct PQC Crate',
        summary: 'Explicit Rust post-quantum cryptography crate detected in Cargo.lock.',
        remediation: 'Confirm FIPS 203/204 final parameter compliance and constant-time audit status.',
        algorithms: pkg.includes('dsa') ? ['ML-DSA-65'] : ['ML-KEM-768'],
      });
    }
  }

  return buildResult(fileName, 'Rust (Cargo.lock)', pkgBlocks.length, findings);
}

function parseNodeJson(text: string, fileName: string): ProjectAuditResult {
  const obj = JSON.parse(text) as Record<string, unknown>;
  const findings: DepFinding[] = [];
  const deps = new Map<string, string>();

  // package.json engines.node — real semver-range branch evaluation (Codex P1-3 + P2-4):
  // Every `||` branch MUST have an explicit lower bound >= 24 (so "<25" or "24 || 22" is NEVER falsely marked Node 24+).
  const engines = (obj.engines && typeof obj.engines === 'object' ? obj.engines : null) as Record<string, unknown> | null;
  if (engines && typeof engines.node === 'string') {
    const rawNode = engines.node.trim();
    const branches = rawNode.split('||').map((b) => b.trim()).filter(Boolean);
    let everyBranchRequires24Plus = branches.length > 0;
    let definitelyAllowsLegacy = false;

    for (const br of branches) {
      // Check hyphen range: "20 - 24" or "24.0.0 - 26.0.0"
      const hyp = br.match(/^(\d+)(?:\.\d+)?(?:\.\d+)?\s+-\s+(\d+)/);
      if (hyp) {
        const lo = parseInt(hyp[1], 10);
        if (lo < 24) {
          everyBranchRequires24Plus = false;
          definitelyAllowsLegacy = true;
        }
        continue;
      }
      if (br === '*' || br.toLowerCase() === 'x') {
        everyBranchRequires24Plus = false;
        definitelyAllowsLegacy = true;
        continue;
      }
      const tokens = br.split(/\s+/).filter(Boolean);
      let branchLowerBound: number | null = null;
      let branchUpperOnly = false;
      for (const tok of tokens) {
        const m = tok.match(/^(>=|>|<=|<|\^|~|=)?v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/i);
        if (!m) {
          everyBranchRequires24Plus = false;
          continue;
        }
        const op = m[1] || '=';
        const maj = parseInt(m[2], 10);
        if (op === '<' || op === '<=') {
          branchUpperOnly = true;
          if (maj <= 24) definitelyAllowsLegacy = true;
        } else if (op === '>') {
          const hasSpecificMinorOrPatch = Boolean(
            (m[3] && m[3] !== 'x' && m[3] !== '*') || (m[4] && m[4] !== 'x' && m[4] !== '*')
          );
          const effectiveLo = hasSpecificMinorOrPatch ? maj : maj + 1;
          branchLowerBound = branchLowerBound === null ? effectiveLo : Math.max(branchLowerBound, effectiveLo);
        } else {
          // >=, ^, ~, =, exact, or 24.x
          branchLowerBound = branchLowerBound === null ? maj : Math.max(branchLowerBound, maj);
        }
      }
      if (branchLowerBound === null) {
        // e.g. "<25" has no lower bound -> allows Node 22/20/18!
        everyBranchRequires24Plus = false;
        if (branchUpperOnly) definitelyAllowsLegacy = true;
      } else if (branchLowerBound < 24) {
        everyBranchRequires24Plus = false;
        definitelyAllowsLegacy = true;
      }
    }

    const status = everyBranchRequires24Plus ? 'pqc_ready' : definitelyAllowsLegacy ? 'upgrade_needed' : 'runtime_dependent';
    findings.push({
      id: 'node-engine',
      ecosystem: 'Node.js',
      pkg: 'node (engines.node)',
      version: rawNode,
      status,
      statusLabel: everyBranchRequires24Plus
        ? 'Node 24+ (OpenSSL 3.5)'
        : definitelyAllowsLegacy
          ? 'Allows Node < 24 (OpenSSL 3.0)'
          : 'Unresolved Node Range',
      summary: everyBranchRequires24Plus
        ? 'Every semver branch in engines.node requires Node.js 24 LTS+ (bundled OpenSSL 3.5 with native X25519MLKEM768).'
        : definitelyAllowsLegacy
          ? `Range "${rawNode}" permits Node.js < 24, which bundles OpenSSL 3.0 (no native ML-KEM even on OpenSSL 3.5 hosts).`
          : `Could not statically prove Node.js >= 24 from range "${rawNode}".`,
      remediation: everyBranchRequires24Plus
        ? 'Verify runtime via `node -p process.versions.openssl`.'
        : 'Tighten engines.node to >=24.0.0 and verify production runtime uses Node.js 24 LTS+.',
      algorithms: everyBranchRequires24Plus ? ['X25519MLKEM768'] : definitelyAllowsLegacy ? ['X25519'] : [],
    });
  }

  // Collect package-lock v2/v3 packages, package-lock v1 nested dependency objects (Codex P2-4), or package.json dependencies
  const packagesObj = (obj.packages && typeof obj.packages === 'object' ? obj.packages : null) as Record<string, Record<string, unknown>> | null;
  if (packagesObj) {
    for (const [k, v] of Object.entries(packagesObj)) {
      if (!k || !v || typeof v.version !== 'string') continue;
      const name = k.replace(/^.*node_modules\//, '');
      if (name && !deps.has(name)) deps.set(name, v.version);
    }
  }
  const collectDepMap = (map: unknown, depth = 0) => {
    if (!map || typeof map !== 'object' || depth > 8) return;
    for (const [k, v] of Object.entries(map as Record<string, unknown>)) {
      if (typeof v === 'string') {
        if (!deps.has(k)) deps.set(k, v);
      } else if (v && typeof v === 'object') {
        const vo = v as Record<string, unknown>;
        if (typeof vo.version === 'string' && !deps.has(k)) deps.set(k, vo.version);
        if (vo.dependencies) collectDepMap(vo.dependencies, depth + 1);
      }
    }
  };
  collectDepMap(obj.dependencies);
  collectDepMap(obj.devDependencies);

  for (const [pkg, ver] of deps.entries()) {
    if (pkg === '@noble/post-quantum') {
      findings.push({
        id: `npm-${pkg}`,
        ecosystem: 'Node.js',
        pkg,
        version: ver,
        status: 'pqc_ready',
        statusLabel: 'Pure-JS FIPS 203/204/205',
        summary: '@noble/post-quantum provides audited JS implementations of ML-KEM, ML-DSA, and SLH-DSA.',
        remediation: 'Keep updated to latest FIPS final release.',
        algorithms: ['ML-KEM-768', 'ML-DSA-65'],
      });
    } else if (pkg === 'node-forge') {
      findings.push({
        id: `npm-${pkg}`,
        ecosystem: 'Node.js',
        pkg,
        version: ver,
        status: 'classical_only',
        statusLabel: 'Classical Pure-JS Crypto',
        summary: 'node-forge implements legacy RSA/TLS 1.2 in JS with zero TLS 1.3 or PQC support.',
        remediation: 'Migrate TLS/crypto operations to Node 24+ native `node:crypto` / WebCrypto or `@noble/post-quantum`.',
        algorithms: ['RSA'],
      });
    } else if (pkg === 'jsonwebtoken' || pkg === 'jose') {
      findings.push({
        id: `npm-${pkg}`,
        ecosystem: 'Node.js',
        pkg,
        version: ver,
        status: 'classical_only',
        statusLabel: 'Classical JWT Signing (RSA/ECDSA)',
        summary: 'JWT signing relies on classical RS256/ES256/EdDSA unless migrating to future IETF PQ JOSE algorithms.',
        remediation: 'Short-lived JWT tokens carry lower HNDL risk than TLS transport; prioritize transport ML-KEM first and track IETF JOSE PQ.',
        algorithms: ['secp256r1'],
      });
    } else if (pkg === 'undici' || pkg === 'axios' || pkg === 'got') {
      findings.push({
        id: `npm-${pkg}`,
        ecosystem: 'Node.js',
        pkg,
        version: ver,
        status: 'runtime_dependent',
        statusLabel: 'Inherits Node.js OpenSSL',
        summary: 'HTTP client delegates TLS 1.3 key exchange to the host Node.js runtime OpenSSL build.',
        remediation: 'Upgrade Node.js runtime to v24 LTS+ so outbound HTTPS automatically negotiates X25519MLKEM768.',
        algorithms: [],
      });
    }
  }

  return buildResult(fileName, 'Node.js (package*.json)', deps.size, findings);
}

function parsePythonReqs(text: string, fileName: string): ProjectAuditResult {
  const findings: DepFinding[] = [];
  const lines = text.split(/\r?\n/).map((l) => l.replace(/#.*$/, '').trim()).filter(Boolean);

  for (const line of lines) {
    const m = line.match(/^([a-zA-Z0-9_.-]+)(?:\[.*?\])?\s*(?:==|>=|~=)?\s*([0-9][^\s;]*)?/);
    if (!m) continue;
    const pkg = m[1].toLowerCase();
    const ver = m[2] || 'unpinned';

    if (pkg === 'cryptography') {
      const ok = ver !== 'unpinned' && semverGte(ver, 45, 0);
      findings.push({
        id: `py-${pkg}`,
        ecosystem: 'Python',
        pkg,
        version: ver,
        status: ok ? 'pqc_ready' : 'runtime_dependent',
        statusLabel: ok ? 'Modern pyca/cryptography (OpenSSL 3.5 wheel)' : 'Check Bundled OpenSSL Version',
        summary: 'pyca/cryptography wheels bundle OpenSSL; version 45+ tracks OpenSSL 3.5+ builds.',
        remediation: 'Upgrade cryptography >= 45 and verify `openssl_backend.openssl_version_text()`.',
        algorithms: ok ? ['ML-KEM-768'] : [],
      });
    } else if (pkg === 'pyopenssl') {
      findings.push({
        id: `py-${pkg}`,
        ecosystem: 'Python',
        pkg,
        version: ver,
        status: 'runtime_dependent',
        statusLabel: 'Depends on pyca/cryptography OpenSSL',
        summary: 'pyOpenSSL wraps cryptography’s OpenSSL backend; check for hardcoded ECDH curve settings.',
        remediation: 'Prefer stdlib `ssl` on Python linked to OpenSSL 3.5+ or upgrade cryptography >= 45.',
        algorithms: [],
      });
    } else if (pkg === 'paramiko') {
      findings.push({
        id: `py-${pkg}`,
        ecosystem: 'Python',
        pkg,
        version: ver,
        status: 'classical_only',
        statusLabel: 'Classical SSH KEX Only',
        summary: 'Paramiko historically lacks mlkem768x25519-sha256 SSH KEX support.',
        remediation: 'Verify Paramiko release notes or use OpenSSH 10.x / asyncssh with PQC KEX for quantum-resistant SSH automation.',
        algorithms: ['curve25519-sha256'],
      });
    } else if (pkg === 'liboqs-python' || pkg === 'oqs') {
      findings.push({
        id: `py-${pkg}`,
        ecosystem: 'Python',
        pkg,
        version: ver,
        status: 'pqc_ready',
        statusLabel: 'OQS Post-Quantum Bindings',
        summary: 'Direct Python bindings for Open Quantum Safe (liboqs) ML-KEM & ML-DSA.',
        remediation: 'Ensure liboqs shared library uses finalized FIPS 203/204 names (ML-KEM-768, not draft Kyber).',
        algorithms: ['ML-KEM-768', 'ML-DSA-65'],
      });
    } else if (pkg === 'gmssl') {
      findings.push({
        id: `py-${pkg}`,
        ecosystem: 'Python',
        pkg,
        version: ver,
        status: 'gm_crypto',
        statusLabel: 'GM/T Chinese Crypto Module',
        summary: 'Python GM/T library implementing SM2/SM3/SM4.',
        remediation: 'Track NGCC post-quantum standards for hybrid GM migration.',
        algorithms: ['SM2'],
      });
    }
  }

  return buildResult(fileName, 'Python (requirements.txt)', lines.length, findings);
}

function parseGenericManifest(text: string, fileName: string): ProjectAuditResult {
  const findings: DepFinding[] = [];
  const low = text.toLowerCase();

  if (fileName.endsWith('.xml') || low.includes('<project')) {
    const jv = text.match(/<(?:java\.version|maven\.compiler\.release)>([^<]+)<\//i);
    if (jv) {
      const evalRes = evaluateVersion({ product: 'openjdk', version: jv[1].trim(), ecosystem: 'maven' });
      const tlsReady = evalRes.state === 'default_enabled' || evalRes.algorithms.includes('X25519MLKEM768');
      const primitivesOnly = !tlsReady && evalRes.state === 'capable';
      findings.push({
        id: 'java-version',
        ecosystem: 'Java (Maven)',
        pkg: 'JDK Target',
        version: jv[1].trim(),
        status: tlsReady ? 'pqc_ready' : primitivesOnly ? 'runtime_dependent' : 'upgrade_needed',
        statusLabel: tlsReady
          ? 'JDK 25+ SunJSSE ML-KEM TLS'
          : primitivesOnly
            ? 'JDK 24 JCE Primitives Only (No SunJSSE Hybrid TLS)'
            : 'JDK < 25 (No SunJSSE ML-KEM TLS)',
        summary: tlsReady
          ? 'OpenJDK 25 LTS+ includes hybrid X25519MLKEM768 in SunJSSE TLS 1.3 alongside ML-KEM & ML-DSA JCE APIs.'
          : primitivesOnly
            ? 'JDK 24 provides JEP 496/497 ML-KEM & ML-DSA cryptographic primitives, but hybrid TLS 1.3 X25519MLKEM768 in SunJSSE requires JDK 25+.'
            : 'JDK < 24 lacks native SunJSSE X25519MLKEM768 and JCE ML-KEM support.',
        remediation: tlsReady
          ? 'Ensure -Djdk.tls.namedGroups does not strip X25519MLKEM768.'
          : 'Plan upgrade to JDK 25 LTS+ for SunJSSE hybrid TLS, or terminate TLS at Nginx/Envoy/Caddy.',
        algorithms: evalRes.algorithms.length > 0 ? evalRes.algorithms : ['X25519'],
      });
    }
    // Parse actual <dependency> blocks for bcprov version so old bcprov 1.60 is never marked PQC-ready (Codex P1-3)
    const depBlocks = [...text.matchAll(/<dependency\b[^>]*>([\s\S]*?)<\/dependency>/gi)];
    let foundBcBlock = false;
    for (const dm of depBlocks) {
      const blk = dm[1];
      const art = blk.match(/<artifactId>([^<]+)<\/artifactId>/i)?.[1]?.trim() || '';
      if (!art.toLowerCase().includes('bcprov')) continue;
      foundBcBlock = true;
      const ver = blk.match(/<version>([^<]+)<\/version>/i)?.[1]?.trim() || '';
      const concrete = /^\d+\.\d+/.test(ver);
      const ok = concrete && semverGte(ver, 1, 79);
      findings.push({
        id: `java-${art.toLowerCase()}`,
        ecosystem: 'Java (Maven)',
        pkg: `Bouncy Castle (${art})`,
        version: ver || 'unresolved',
        status: ok ? 'pqc_ready' : concrete ? 'upgrade_needed' : 'runtime_dependent',
        statusLabel: ok
          ? 'PQC Capable (BC >= 1.79)'
          : concrete
            ? `Upgrade Needed (BC ${ver} < 1.79)`
            : 'Version Unresolved (Verify >= 1.79)',
        summary: ok
          ? `Bouncy Castle ${ver} (>= 1.79) implements FIPS 203 ML-KEM and FIPS 204 ML-DSA.`
          : concrete
            ? `Bouncy Castle ${ver} predates finalized FIPS 203/204 ML-KEM/ML-DSA support (requires >= 1.79).`
            : `Detected ${art} with unresolved/inherited Maven version "${ver || 'managed'}"; cannot prove >= 1.79 statically.`,
        remediation: ok
          ? 'Verify JSSE provider ordering and test actual ML-KEM handshake.'
          : 'Upgrade bcprov-jdk18on to >= 1.79 (or JDK 25+ SunJSSE) and re-run.',
        algorithms: ok ? ['ML-KEM-768', 'ML-DSA-65'] : [],
      });
    }
    if (!foundBcBlock && low.includes('bcprov')) {
      findings.push({
        id: 'java-bcprov',
        ecosystem: 'Java (Maven)',
        pkg: 'Bouncy Castle (bcprov)',
        version: 'unresolved',
        status: 'runtime_dependent',
        statusLabel: 'Version Unresolved (Verify >= 1.79)',
        summary: 'Detected bcprov reference without a concrete <dependency><version> block; cannot confirm >= 1.79 statically.',
        remediation: 'Confirm resolved bcprov version >= 1.79 via `mvn dependency:tree`.',
        algorithms: [],
      });
    }
    return buildResult(fileName, 'Java (pom.xml)', findings.length, findings);
  }

  if (low.includes('phpseclib') || low.includes('guzzlehttp') || fileName.includes('composer')) {
    if (low.includes('phpseclib')) {
      findings.push({
        id: 'php-phpseclib',
        ecosystem: 'PHP',
        pkg: 'phpseclib/phpseclib',
        version: 'detected',
        status: 'classical_only',
        statusLabel: 'Classical Pure-PHP Crypto',
        summary: 'phpseclib implements SSH/RSA/ECDSA in PHP without native ML-KEM.',
        remediation: 'Terminate HTTPS/SSH via OpenSSL 3.5+ Nginx/OpenSSH 10 rather than pure-PHP crypto.',
        algorithms: ['X25519'],
      });
    }
    if (low.includes('guzzlehttp')) {
      findings.push({
        id: 'php-guzzle',
        ecosystem: 'PHP',
        pkg: 'guzzlehttp/guzzle',
        version: 'detected',
        status: 'runtime_dependent',
        statusLabel: 'Depends on PHP ext-curl / OpenSSL',
        summary: 'Guzzle delegates TLS to PHP cURL/OpenSSL extensions on the host.',
        remediation: 'Run PHP on Debian 13 / Ubuntu 26.04 / RHEL 10 (OpenSSL 3.5+ libcurl).',
        algorithms: [],
      });
    }
    return buildResult(fileName, 'PHP (composer)', findings.length, findings);
  }

  return buildResult(fileName, 'Auto-detected Manifest', 0, findings);
}

function buildResult(fileName: string, ecosystem: string, totalDeps: number, findings: DepFinding[]): ProjectAuditResult {
  const counts = { pqcReady: 0, upgradeNeeded: 0, classicalOnly: 0, runtimeDependent: 0, gmCrypto: 0 };
  for (const f of findings) {
    if (f.status === 'pqc_ready') counts.pqcReady++;
    else if (f.status === 'upgrade_needed') counts.upgradeNeeded++;
    else if (f.status === 'classical_only') counts.classicalOnly++;
    else if (f.status === 'gm_crypto') counts.gmCrypto++;
    else counts.runtimeDependent++;
  }
  return {
    fileName,
    ecosystem,
    scannedAt: new Date().toISOString(),
    totalDependenciesScanned: totalDeps,
    findings,
    counts,
  };
}

function localizeProjectResultZh(res: ProjectAuditResult): ProjectAuditResult {
  const ecoMap: Record<string, string> = {
    'Go (go.mod)': 'Go 模块清单 (go.mod)',
    'Rust (Cargo.lock)': 'Rust 依赖锁文件 (Cargo.lock)',
    'Node.js (package*.json)': 'Node.js 依赖清单 (package.json)',
    'Python (requirements.txt)': 'Python 依赖清单 (requirements.txt)',
    'Java (pom.xml)': 'Java 构建清单 (pom.xml)',
    'PHP (composer)': 'PHP 依赖清单 (composer)',
    'Auto-detected Manifest': '自动识别依赖清单',
  };

  const pillMap: Record<DepStatus, string> = {
    pqc_ready: '后量子就绪',
    upgrade_needed: '建议升级',
    runtime_dependent: '依赖运行环境',
    classical_only: '仅传统算法',
    gm_crypto: '国密模块',
  };

  const findings = res.findings.map((f): DepFinding => {
    let pkg = f.pkg;
    let summary = f.summary;
    let remediation = f.remediation;

    if (f.id === 'go-toolchain') {
      const isTc = f.pkg.includes('toolchain');
      pkg = isTc ? 'Go 工具链声明 (toolchain)' : 'Go 最低版本声明 (go 指令)';
      const caveat = isTc
        ? '来自 go.mod 的 toolchain 声明，建议结合 `go version -m` 核实线上实际编译产物。'
        : '注：go.mod 中的 go 指令仅声明最低语言版本下限，不等于线上二进制实际编译所用的 Go 版本。';
      if (f.status === 'pqc_ready') {
        summary = f.algorithms.includes('ML-DSA-65') || f.statusLabel.includes('1.27')
          ? `Go ${f.version} 原生支持 TLS 1.3 X25519MLKEM768、SecP256r1MLKEM768、纯 MLKEM1024 及 ML-DSA 证书验签。${caveat}`
          : `Go ${f.version} 标准库 crypto/tls 默认启用 X25519MLKEM768 混合后量子密钥交换。${caveat}`;
        remediation = '使用 `go version -m <二进制>` 确认线上产物编译版本，并检查 `tls.Config.CurvePreferences` 未锁死传统曲线。';
      } else {
        summary = `Go ${f.version} 低于 Go 1.24 稳定版混合后量子基线，标准库 TLS 尚未原生支持 X25519MLKEM768。${caveat}`;
        remediation = '将构建工具链升级至 Go 1.24+（推荐 Go 1.27.5+ 以同时支持 ML-DSA 与纯 MLKEM1024）并重新编译发布。';
      }
    } else if (f.pkg === 'github.com/cloudflare/circl') {
      summary = 'Cloudflare CIRCL 为 Go 应用提供 ML-KEM、ML-DSA 及混合后量子密码原语实现。';
      remediation = '保持更新至符合 FIPS 203/204 正式标准的参数集版本（避免停留在早期 Kyber768 草案版）。';
    } else if (f.pkg === 'github.com/quic-go/quic-go') {
      summary = 'quic-go 复用 Go 标准库 crypto/tls 完成 TLS 1.3 握手，在 Go 1.24+ 下原生支持 HTTP/3 QUIC 后量子密钥交换。';
      remediation = f.status === 'pqc_ready' ? '可使用在线检测台选择 HTTP/3 (QUIC) 模式验证 UDP 443 实际协商情况。' : '在 Go 1.24+ 环境下将 quic-go 升级至 v0.50 及以上版本。';
    } else if (f.pkg === 'golang.org/x/crypto') {
      summary = 'golang.org/x/crypto/ssh 在新版中已加入 mlkem768x25519-sha256 SSH 混合后量子密钥交换支持。';
      remediation = f.status === 'pqc_ready' ? '确保业务代码中 SSH Config.KeyExchanges 未显式白名单限制为仅传统算法。' : '将 golang.org/x/crypto 升级至 v0.35.0 及以上版本。';
    } else if (f.status === 'gm_crypto') {
      summary = '识别到商用密码（SM2 / SM3 / SM4 / TLCP）依赖模块。';
      remediation = '遵循现行国密合规基线运行，并持续跟踪新一代商用密码后量子算法标准演进。';
    } else if (f.pkg === 'rustls') {
      summary = 'rustls 自 0.23.22 起支持 X25519MLKEM768，并在 0.23.27+ 默认启用（前提是使用默认的 aws-lc-rs Provider，而非 ring）。';
      remediation = '保持 rustls >= 0.23.27 并启用默认 aws-lc-rs 后端；检查 Cargo.toml 是否显式锁死了 ring 特性。';
    } else if (f.pkg === 'aws-lc-rs' || f.pkg === 'aws-lc-sys') {
      summary = 'AWS-LC 为 rustls 提供经验证的 FIPS 203 ML-KEM 与混合 TLS 1.3 密钥交换后端。';
      remediation = '保持 aws-lc-rs 最新版本，并在运行时确认 rustls 实际激活了 aws-lc-rs CryptoProvider。';
    } else if (f.pkg === 'ring') {
      summary = '`ring` 目前未实现 FIPS 203 ML-KEM；若 rustls 使用 `ring` 作为密码后端，TLS 1.3 将回退为传统 X25519。';
      remediation = '将 rustls 的 CryptoProvider 从 `ring` 切换至 `aws-lc-rs`（rustls 0.23+ 默认选项）。';
    } else if (f.pkg === 'openssl' || f.pkg === 'native-tls') {
      summary = '依赖宿主机或静态绑定的 OpenSSL 动态库；是否支持后量子取决于实际链接的 OpenSSL 是否达到 3.5+。';
      remediation = '使用离线探针或 `ldd` 核实编译产物实际加载的 libssl 版本，或迁移至 rustls + aws-lc-rs。';
    } else if (f.ecosystem === 'Rust' && f.status === 'pqc_ready') {
      summary = '在 Cargo.lock 中检测到显式引入的 Rust 后量子密码算法库。';
      remediation = '核实该库是否对齐 FIPS 203/204 正式标准参数集及常量时间实现审计状态。';
    } else if (f.id === 'node-engine') {
      pkg = 'Node.js 运行时约束 (engines.node)';
      if (f.status === 'pqc_ready') {
        summary = 'engines.node 所有版本分支均要求 Node.js 24 LTS 及以上（内置 OpenSSL 3.5，原生支持 X25519MLKEM768）。';
        remediation = '在线上容器或主机执行 `node -p process.versions.openssl` 二次确认运行版本。';
      } else if (f.status === 'upgrade_needed') {
        summary = `版本范围 "${f.version}" 允许运行在 Node.js 24 以下版本（内置 OpenSSL 3.0，不支持原生 ML-KEM）。`;
        remediation = '将 engines.node 收紧至 `>=24.0.0`，并将生产运行环境升级至 Node.js 24 LTS+。';
      } else {
        summary = `无法从版本表达式 "${f.version}" 静态确认生产环境必定运行在 Node.js 24+。`;
        remediation = '明确声明 `"node": ">=24.0.0"` 并核实生产容器镜像中的 Node.js 版本。';
      }
    } else if (f.pkg === '@noble/post-quantum') {
      summary = '@noble/post-quantum 提供经审计的纯 JavaScript ML-KEM、ML-DSA 与 SLH-DSA 标准算法实现。';
      remediation = '保持更新至对齐 FIPS 正式版的最新发布版本。';
    } else if (f.pkg === 'node-forge') {
      summary = 'node-forge 为纯 JS 实现的传统 RSA / TLS 1.2 库，不支持 TLS 1.3 与任何后量子算法。';
      remediation = '迁移至 Node.js 24+ 原生 `node:crypto` / WebCrypto 或 `@noble/post-quantum`。';
    } else if (f.pkg === 'jsonwebtoken' || f.pkg === 'jose') {
      summary = 'JWT 令牌签名当前基于传统 RSA / ECDSA / EdDSA 算法（短期令牌抗截获解密优先级低于传输层 TLS）。';
      remediation = '优先完成外层 HTTPS 传输层 ML-KEM 升级，后续跟踪 IETF JOSE 后量子签名标准。';
    } else if (f.pkg === 'undici' || f.pkg === 'axios' || f.pkg === 'got') {
      summary = 'HTTP 客户端的 TLS 1.3 密钥交换能力完全继承自底层 Node.js 运行时内置的 OpenSSL 版本。';
      remediation = '将生产环境 Node.js 运行时升级至 v24 LTS+，出站 HTTPS 请求即可自动协商 X25519MLKEM768。';
    } else if (f.pkg === 'cryptography') {
      summary = 'Python pyca/cryptography 官方预编译 Wheel 内置独立 OpenSSL；45.0+ 版本已跟进 OpenSSL 3.5 构建。';
      remediation = '升级 cryptography >= 45.0，并通过 `openssl_backend.openssl_version_text()` 核实底层版本。';
    } else if (f.pkg === 'pyopenssl') {
      summary = 'pyOpenSSL 封装自 cryptography 的 OpenSSL 后端，实际能力取决于所安装的 cryptography 版本与曲线配置。';
      remediation = '升级配套的 cryptography >= 45.0，或直接使用链接到 OpenSSL 3.5+ 的 Python 标准库 `ssl`。';
    } else if (f.pkg === 'paramiko') {
      summary = 'Paramiko 目前仅支持传统 SSH 密钥交换（如 curve25519-sha256），尚未内置 mlkem768x25519-sha256。';
      remediation = '对高安全远程运维通道优先调用系统 OpenSSH 10.x 客户端，并关注 Paramiko 后续版本更新。';
    } else if (f.pkg === 'liboqs-python' || f.pkg === 'oqs') {
      summary = 'Open Quantum Safe (liboqs) 官方 Python 绑定，直接提供 ML-KEM 与 ML-DSA 算法调用。';
      remediation = '确保底层 liboqs 动态库使用 FIPS 203/204 正式算法标识（如 ML-KEM-768 而非早期 Kyber）。';
    } else if (f.id === 'java-version') {
      pkg = 'Java 编译与运行目标 (JDK)';
      if (f.status === 'pqc_ready') {
        summary = 'OpenJDK 25 LTS+ 已在 SunJSSE TLS 1.3 中原生支持 X25519MLKEM768 混合密钥交换，并内置 ML-KEM / ML-DSA API。';
        remediation = '检查 JVM 启动参数 `-Djdk.tls.namedGroups` 未人为剔除 X25519MLKEM768。';
      } else if (f.status === 'runtime_dependent') {
        summary = 'JDK 24 仅在 JCE 层提供 ML-KEM / ML-DSA 密码原语（JEP 496/497），SunJSSE 原生混合 TLS 1.3 需升级至 JDK 25+。';
        remediation = '规划升级至 JDK 25 LTS+，或在应用前端通过 Nginx / Envoy / Caddy 卸载后量子 TLS。';
      } else {
        summary = 'JDK 24 以下版本缺乏原生 SunJSSE X25519MLKEM768 与标准 JCE ML-KEM 支持。';
        remediation = '升级至 JDK 25 LTS+，或由前置反向代理层统一提供后量子 TLS 接入。';
      }
    } else if (f.id.startsWith('java-bc') || f.pkg.includes('Bouncy Castle')) {
      summary =
        f.status === 'pqc_ready'
          ? `Bouncy Castle ${f.version} (>= 1.79) 已实现 FIPS 203 ML-KEM 与 FIPS 204 ML-DSA 算法。`
          : f.status === 'upgrade_needed'
            ? `Bouncy Castle ${f.version} 早于 1.79 版本，尚未包含定稿的 FIPS 203/204 标准实现。`
            : '检测到 Bouncy Castle 依赖引用，但版本号由父级 POM 托管，无法静态确认是否 >= 1.79。';
      remediation =
        f.status === 'pqc_ready'
          ? '核实 JSSE Provider 注册顺序并验证实际 TLS 握手。'
          : '将 bcprov-jdk18on 升级至 1.79+（或升级至 JDK 25+ 原生 SunJSSE），可通过 `mvn dependency:tree` 核实实际版本。';
    } else if (f.id === 'php-phpseclib') {
      summary = 'phpseclib 在纯 PHP 层实现传统 SSH / RSA / ECDSA，不包含原生 ML-KEM 支持。';
      remediation = '建议通过前置 Nginx (OpenSSL 3.5+) 或系统 OpenSSH 10 承载后量子加密连接。';
    } else if (f.id === 'php-guzzle') {
      summary = 'Guzzle 将 HTTPS TLS 握手委托给宿主机 PHP 的 ext-curl / OpenSSL 扩展。';
      remediation = '在 Debian 13 / Ubuntu 26.04 / RHEL 10（内置 OpenSSL 3.5+ libcurl）环境中运行 PHP。';
    }

    return {
      ...f,
      pkg,
      statusLabel: pillMap[f.status] || f.statusLabel,
      summary,
      remediation,
    };
  });

  return {
    ...res,
    ecosystem: ecoMap[res.ecosystem] || res.ecosystem,
    findings,
  };
}

export function analyzeProjectManifest(fileName: string, rawText: string, lang: 'en' | 'zh' = 'en'): ProjectAuditResult {
  const cleanName = fileName.trim().toLowerCase();
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error(lang === 'zh' ? '依赖清单内容不能为空。' : 'Manifest content is empty.');
  }
  let res: ProjectAuditResult;
  if (cleanName.endsWith('go.mod') || (/^\s*module\s+/m.test(trimmed) && /^\s*go\s+\d+\.\d+/m.test(trimmed))) {
    res = parseGoMod(trimmed, fileName || 'go.mod');
  } else if (cleanName.endsWith('cargo.lock') || trimmed.includes('[[package]]')) {
    res = parseCargoLock(trimmed, fileName || 'Cargo.lock');
  } else if (cleanName.includes('composer') || (trimmed.startsWith('{') && /"content-hash"|"phpseclib\/|"guzzlehttp\//i.test(trimmed))) {
    res = parseGenericManifest(trimmed, fileName || 'composer.lock');
  } else if (cleanName.endsWith('.json') || trimmed.startsWith('{')) {
    res = parseNodeJson(trimmed, fileName || 'package-lock.json');
  } else if (cleanName.endsWith('requirements.txt') || cleanName.endsWith('.txt')) {
    res = parsePythonReqs(trimmed, fileName || 'requirements.txt');
  } else if (!cleanName.endsWith('.xml') && !trimmed.startsWith('<') && /^\s*[a-zA-Z0-9_.-]+(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=)\s*[0-9]/m.test(trimmed)) {
    res = parsePythonReqs(trimmed, fileName === 'manifest' ? 'requirements.txt' : fileName);
  } else {
    res = parseGenericManifest(trimmed, fileName || 'manifest');
  }
  return lang === 'zh' ? localizeProjectResultZh(res) : res;
}
