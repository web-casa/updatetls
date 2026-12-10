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

  const reqRe = /^\s*(?:require\s+)?([a-zA-Z0-9._/-]+\.[a-zA-Z0-9._/-]+)\s+(v[^\s/]+)/gm;
  let m: RegExpExecArray | null;
  while ((m = reqRe.exec(text)) !== null) {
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
          const effectiveLo = maj + 1;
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

export function analyzeProjectManifest(fileName: string, rawText: string): ProjectAuditResult {
  const cleanName = fileName.trim().toLowerCase();
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error('Manifest content is empty.');
  }
  if (cleanName.endsWith('go.mod') || (/^\s*module\s+/m.test(trimmed) && /^\s*go\s+\d+\.\d+/m.test(trimmed))) {
    return parseGoMod(trimmed, fileName || 'go.mod');
  }
  if (cleanName.endsWith('cargo.lock') || trimmed.includes('[[package]]')) {
    return parseCargoLock(trimmed, fileName || 'Cargo.lock');
  }
  if (cleanName.includes('composer') || (trimmed.startsWith('{') && /"content-hash"|"phpseclib\/|"guzzlehttp\//i.test(trimmed))) {
    return parseGenericManifest(trimmed, fileName || 'composer.lock');
  }
  if (cleanName.endsWith('.json') || trimmed.startsWith('{')) {
    return parseNodeJson(trimmed, fileName || 'package-lock.json');
  }
  if (cleanName.endsWith('requirements.txt') || cleanName.endsWith('.txt')) {
    return parsePythonReqs(trimmed, fileName || 'requirements.txt');
  }
  // Auto-detect pasted Python requirements even when filename is default "manifest" (Codex P2-4)
  if (!cleanName.endsWith('.xml') && !trimmed.startsWith('<') && /^\s*[a-zA-Z0-9_.-]+(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=)\s*[0-9]/m.test(trimmed)) {
    return parsePythonReqs(trimmed, fileName === 'manifest' ? 'requirements.txt' : fileName);
  }
  return parseGenericManifest(trimmed, fileName || 'manifest');
}
