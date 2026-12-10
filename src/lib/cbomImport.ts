export interface ClientFinding {
  id: string;
  category: string;
  name: string;
  version: string;
  evidenceState: string;
  evidenceKind: string;
  evidenceLabel: string;
  method: string;
  source: string;
  certVerifyStatus?: string;
  chrome2027Status?: string;
  confidence: string;
  summary: string;
  evidenceDetail: string;
  limitations: string;
  algorithmsFound: string[];
  remediation: string;
}

export interface ClientAssetIdentity {
  assetId: string;
  identitySource?: string;
  redacted?: boolean;
  scanId?: string;
}

export interface ClientXinchuangInfo {
  provenance: string;
  cpuVendor?: string;
  cpuModel?: string;
  cpuFlagsGm?: string[];
  gmKernelStatus?: string;
  sm2Drivers?: string[];
  sm3Drivers?: string[];
  sm4Drivers?: string[];
  zucDrivers?: string[];
  sm4HwAccel?: string[];
  pkcs11Modules?: string[];
  sdfMiddleware?: string[];
  pciAccelerators?: string[];
  truncated?: boolean;
}

export interface ClientMiPingControl {
  controlId: string;
  layer: string;
  title: string;
  titleEn: string;
  status: string;
  evidenceIds?: string[];
  summary: string;
  gapReason?: string;
  manualNote?: string;
}

export interface ClientMiPingAssessment {
  schema: string;
  standard: string;
  disclaimer: string;
  disclaimerEn: string;
  tracks: Array<{ track: string; status: string; detail: string }>;
  controls: ClientMiPingControl[];
}

export interface ClientReport {
  schema: string;
  rulesVersion?: string;
  evaluatedPolicy?: string;
  redactionMode: string;
  assetIdentity?: ClientAssetIdentity;
  clientProfile?: string;
  hostname: string;
  os: string;
  kernel: string;
  arch: string;
  scannedAt: string;
  probeVersion: string;
  xinchuang?: ClientXinchuangInfo;
  miping?: ClientMiPingAssessment;
  coverage: {
    totalItems: number;
    observedLive: number;
    configured: number;
    capable: number;
    classicalOnly: number;
    unknown: number;
  };
  findings: ClientFinding[];
}

export const VALID_STATES = new Set(['observed_live', 'configured', 'capable', 'classical_only', 'unknown']);
export const VALID_KINDS = new Set(['negotiated', 'advertised', 'configured', 'binary_capability', 'package_db', 'unknown']);

export function clampStr(v: unknown, max = 500): string {
  if (typeof v !== 'string') return '';
  return v.slice(0, max);
}

// Well-known cryptographic OIDs emitted by Trivy, CBOMkit, cdxgen, and NIST FIPS 203/204/205
const PQ_OIDS = new Set([
  '2.16.840.1.101.3.4.4.1', // ML-KEM-512
  '2.16.840.1.101.3.4.4.2', // ML-KEM-768
  '2.16.840.1.101.3.4.4.3', // ML-KEM-1024
  '2.16.840.1.101.3.4.3.17', // ML-DSA-44
  '2.16.840.1.101.3.4.3.18', // ML-DSA-65
  '2.16.840.1.101.3.4.3.19', // ML-DSA-87
  '2.16.840.1.101.3.4.3.20', // SLH-DSA-SHA2-128s
  '2.16.840.1.101.3.4.3.21', // SLH-DSA-SHA2-128f
  '2.16.840.1.101.3.4.3.22', // SLH-DSA-SHA2-192s
  '2.16.840.1.101.3.4.3.23', // SLH-DSA-SHA2-192f
  '2.16.840.1.101.3.4.3.24', // SLH-DSA-SHA2-256s
  '2.16.840.1.101.3.4.3.25', // SLH-DSA-SHA2-256f
]);

const CLASSICAL_OID_PREFIXES = [
  '1.2.840.113549.1.1.', // RSA PKCS#1
  '1.2.840.10045.2.1', // EC Public Key (X9.62)
  '1.2.840.10045.4.', // ECDSA with SHA-*
  '1.2.840.10040.4.', // DSA
  '1.3.132.1.12', // ECDH
  '1.3.132.0.', // SECG curves (secp256r1/384r1/521r1)
  '1.3.101.110', // X25519
  '1.3.101.111', // X448
  '1.3.101.112', // Ed25519
  '1.3.101.113', // Ed448
  '1.3.14.3.2.26', // SHA-1
  '1.2.840.113549.2.5', // MD5
];

function isClassicalOID(oid: string): boolean {
  if (!oid) return false;
  return CLASSICAL_OID_PREFIXES.some((prefix) => oid === prefix || oid.startsWith(prefix));
}

function classifyAlgorithmPosture(
  name: string,
  family: string,
  curve: string,
  primitive: string,
  oid: string,
  nistLvl: number | null
): 'pq' | 'classical' | 'unknown' {
  const hay = `${name} ${family} ${curve}`.toUpperCase();
  if (
    (nistLvl !== null && nistLvl >= 1) ||
    PQ_OIDS.has(oid) ||
    hay.includes('ML-KEM') ||
    hay.includes('MLKEM') ||
    hay.includes('ML-DSA') ||
    hay.includes('MLDSA') ||
    hay.includes('SLH-DSA') ||
    hay.includes('KYBER') ||
    hay.includes('DILITHIUM') ||
    hay.includes('SNTRUP') ||
    hay.includes('FRODO') ||
    hay.includes('FALCON')
  ) {
    return 'pq';
  }
  if (
    nistLvl === 0 ||
    isClassicalOID(oid) ||
    /\b(RSA|ECDSA|ECDH|ED25519|ED448|X25519|X448|DSA|DH|SHA-?1|MD5|3DES|DES|RC4)\b/.test(hay) ||
    /SECP(192|224|256|384|521)R1|NIST\/P-(192|224|256|384|521)|\bP-(256|384|521)\b|PRIME256V1/.test(hay) ||
    (primitive === 'key-agree' || primitive === 'pke') && hay.includes('EC')
  ) {
    return 'classical';
  }
  return 'unknown';
}

function extractOccurrences(c: Record<string, unknown>): { primarySource: string; summaryList: string[] } {
  const ev = (c.evidence && typeof c.evidence === 'object' ? c.evidence : null) as Record<string, unknown> | null;
  const occs = ev && Array.isArray(ev.occurrences) ? (ev.occurrences as Array<Record<string, unknown>>) : [];
  if (occs.length === 0) return { primarySource: '', summaryList: [] };

  const formatted: string[] = [];
  for (const occ of occs.slice(0, 5)) {
    const loc = clampStr(occ?.location, 180);
    if (!loc) continue;
    const line = typeof occ?.line === 'number' ? `:${occ.line}` : '';
    const ctx = clampStr(occ?.additionalContext, 100);
    formatted.push(ctx ? `${loc}${line} (${ctx})` : `${loc}${line}`);
  }
  if (occs.length > 5) {
    formatted.push(`+${occs.length - 5} more`);
  }
  const firstLoc = clampStr(occs[0]?.location, 180);
  const firstLine = typeof occs[0]?.line === 'number' ? `:${occs[0].line}` : '';
  return { primarySource: firstLoc ? `${firstLoc}${firstLine}` : '', summaryList: formatted };
}

function isP256CurveString(s: string): boolean {
  const up = s.toUpperCase();
  return up.includes('P-256') || up.includes('SECP256R1') || up.includes('PRIME256V1');
}

function resolveLinkedAssetDesc(
  ref: string,
  byRef: Map<string, Record<string, unknown>>,
  depth = 0
): { name: string; curve: string; family: string; oid: string; nistLvl: number | null; primitive: string } | null {
  if (!ref || depth > 3) return null;
  const target = byRef.get(ref);
  if (!target) return null;
  const cp = (target.cryptoProperties && typeof target.cryptoProperties === 'object' ? target.cryptoProperties : {}) as Record<string, unknown>;
  const ap = (cp.algorithmProperties && typeof cp.algorithmProperties === 'object' ? cp.algorithmProperties : {}) as Record<string, unknown>;
  const rm = (cp.relatedCryptoMaterialProperties && typeof cp.relatedCryptoMaterialProperties === 'object'
    ? cp.relatedCryptoMaterialProperties
    : {}) as Record<string, unknown>;
  const algRef = clampStr(rm.algorithmRef, 128);
  if (algRef && !ap.algorithmFamily && !ap.ellipticCurve && !ap.curve) {
    const nested = resolveLinkedAssetDesc(algRef, byRef, depth + 1);
    if (nested) return nested;
  }
  return {
    name: clampStr(target.name, 120),
    curve: clampStr(ap.ellipticCurve || ap.curve, 64),
    family: clampStr(ap.algorithmFamily, 64),
    oid: clampStr(cp.oid, 64),
    nistLvl: typeof ap.nistQuantumSecurityLevel === 'number' ? ap.nistQuantumSecurityLevel : null,
    primitive: clampStr(ap.primitive, 48),
  };
}

// Convert external CycloneDX 1.6/1.7 CBOM (Trivy, CBOMkit, cdxgen, or UpdateTLS CBOM) into normalized ClientReport
export function parseExternalCycloneDXCBOM(obj: Record<string, unknown>): ClientReport {
  const specVer = clampStr(obj.specVersion, 16) || '1.6';
  const meta = (obj.metadata && typeof obj.metadata === 'object' ? obj.metadata : {}) as Record<string, unknown>;
  const metaComp = (meta.component && typeof meta.component === 'object' ? meta.component : {}) as Record<string, unknown>;
  const metaProps = Array.isArray(meta.properties) ? (meta.properties as Array<Record<string, unknown>>) : [];
  const rulesProp = metaProps.find((p) => clampStr(p?.name, 64) === 'updatetls:rules_version');
  const gitUrlProp = metaProps.find((p) => clampStr(p?.name, 64) === 'gitUrl');
  const commitProp = metaProps.find((p) => clampStr(p?.name, 64) === 'commit');

  const toolsObj = (meta.tools && typeof meta.tools === 'object' ? meta.tools : {}) as Record<string, unknown>;
  const toolComps = Array.isArray(toolsObj.components) ? (toolsObj.components as Array<Record<string, unknown>>) : [];
  let sourceTool = clampStr(toolComps[0]?.name, 64);
  if (!sourceTool) {
    sourceTool = gitUrlProp ? 'CBOMkit' : 'External CycloneDX CBOM';
  }

  const rawComps = Array.isArray(obj.components) ? (obj.components as Array<Record<string, unknown>>) : [];
  if (rawComps.length === 0) {
    throw new Error('CycloneDX CBOM contains zero components.');
  }

  const byRef = new Map<string, Record<string, unknown>>();
  rawComps.forEach((c) => {
    const ref = clampStr(c?.['bom-ref'], 128);
    if (ref) byRef.set(ref, c);
  });
  const depTargets = new Map<string, string[]>();
  const rawDeps = Array.isArray(obj.dependencies) ? (obj.dependencies as Array<Record<string, unknown>>) : [];
  rawDeps.forEach((d) => {
    const ref = clampStr(d?.ref, 128);
    const list = Array.isArray(d?.dependsOn) ? (d.dependsOn as unknown[]).map((x) => clampStr(x, 128)).filter(Boolean) : [];
    if (ref) depTargets.set(ref, list);
  });

  const findings: ClientFinding[] = [];
  const seenIds = new Set<string>();
  const pushUniqueId = (base: string, idx: number) => {
    let id = base.replace(/[^a-zA-Z0-9._-]+/g, '-').slice(0, 80) || `cbom-${idx}`;
    if (seenIds.has(id)) id = `${id}-${idx}`;
    seenIds.add(id);
    return id;
  };

  // Enforce total component limit across ALL component types BEFORE branching so mixed CBOMs
  // can never silently discard >500 cryptographic assets (Codex P2-6).
  const utApps = rawComps.filter(
    (c) =>
      c?.type === 'application' &&
      Array.isArray(c.properties) &&
      (c.properties as Array<Record<string, unknown>>).some((p) => clampStr(p?.name, 64) === 'updatetls:evidence_state')
  );
  const cryptoAssets = rawComps.filter((c) => c?.type === 'cryptographic-asset');

  if (utApps.length > 500 || cryptoAssets.length > 500 || rawComps.length > 1000) {
    throw new Error(
      `CycloneDX CBOM contains ${rawComps.length} total components (${utApps.length} app / ${cryptoAssets.length} crypto-asset), exceeding the browser workbench safety limit (500 per class / 1000 total; refusing silent truncation).`
    );
  }

  if (utApps.length === 0 && cryptoAssets.length === 0) {
    throw new Error(
      `CycloneDX ${specVer} file has no UpdateTLS application or cryptographic-asset components (is it an SBOM without CBOM data?).`
    );
  }

  // Import UpdateTLS application components first and track all linked cryptographic-asset refs
  const linkedCryptoRefs = new Set<string>();
  utApps.forEach((c, idx) => {
    const props = (c.properties as Array<Record<string, unknown>>) || [];
    const getP = (k: string) => clampStr(props.find((p) => clampStr(p?.name, 64) === k)?.value, 160);
    const ref = clampStr(c['bom-ref'], 128);
    const targetRefs = depTargets.get(ref) || [];
    targetRefs.forEach((tRef) => linkedCryptoRefs.add(tRef));
    const linkedAlgs = targetRefs.map((tRef) => clampStr(byRef.get(tRef)?.name, 64)).filter(Boolean);
    const state = VALID_STATES.has(getP('updatetls:evidence_state')) ? getP('updatetls:evidence_state') : 'unknown';
    const kind = VALID_KINDS.has(getP('updatetls:evidence_kind')) ? getP('updatetls:evidence_kind') : 'unknown';
    findings.push({
      id: pushUniqueId(ref.replace(/^svc-/, ''), idx),
      category: `CBOM ${specVer} (${sourceTool})`,
      name: clampStr(c.name, 140) || `Component #${idx + 1}`,
      version: clampStr(c.version, 140) || 'unknown',
      evidenceState: state,
      evidenceKind: kind,
      evidenceLabel: linkedAlgs.length > 0 ? `${state} (${linkedAlgs.join(', ')})` : state,
      method: getP('updatetls:method') || `Imported CycloneDX ${specVer} CBOM`,
      source: ref || `cbom-${specVer}`,
      certVerifyStatus: getP('updatetls:cert_verify_status') || undefined,
      confidence: getP('updatetls:confidence') || 'medium',
      summary: `Imported from CycloneDX ${specVer} CBOM (${sourceTool}).`,
      evidenceDetail: linkedAlgs.length > 0 ? `algorithms=${linkedAlgs.join(', ')}` : 'Imported component metadata',
      limitations: 'Imported from CBOM; re-run updatetls probe locally for live wire verification.',
      algorithmsFound: linkedAlgs,
      remediation: 'Verify live runtime negotiation with updatetls probe --target.',
    });
  });

  // Import external / unlinked cryptographic-asset components (Trivy / CBOMkit / cdxgen / mixed CBOMs)
  const unlinkedCryptoAssets =
    utApps.length > 0
      ? cryptoAssets.filter((c) => {
          const ref = clampStr(c['bom-ref'], 128);
          return !ref || !linkedCryptoRefs.has(ref);
        })
      : cryptoAssets;

  unlinkedCryptoAssets.forEach((c, idx) => {
    const cp = (c.cryptoProperties && typeof c.cryptoProperties === 'object' ? c.cryptoProperties : {}) as Record<string, unknown>;
    const assetType = clampStr(cp.assetType, 48) || 'cryptographic-asset';
    const oid = clampStr(cp.oid, 64);
    const name = clampStr(c.name, 140) || `Crypto Asset #${idx + 1}`;
    const occ = extractOccurrences(c);
    const sourceDisplay = occ.primarySource || clampStr(c['bom-ref'], 160) || 'cbom';

    // Branch 1: Trivy / CycloneDX Certificate Asset (certificateProperties)
    if (assetType === 'certificate' && cp.certificateProperties && typeof cp.certificateProperties === 'object') {
      const certP = cp.certificateProperties as Record<string, unknown>;
      const subject = clampStr(certP.subjectName, 180) || name;
      const issuer = clampStr(certP.issuerName, 180);
      const notAfter = clampStr(certP.notValidAfter, 48);
      const certFmt = clampStr(certP.certificateFormat, 32);
      const fpObj = (certP.fingerprint && typeof certP.fingerprint === 'object' ? certP.fingerprint : null) as Record<string, unknown> | null;
      const fpVal = fpObj ? clampStr(fpObj.content || fpObj.value, 96) : '';

      // Parse OpenSSL-style Trivy certificateExtensions with strict three-state semantics (Codex P2-7)
      // Never assume missing extensions mean Leaf (CA:FALSE) or unrestricted serverAuth.
      const exts = Array.isArray(certP.certificateExtensions) ? (certP.certificateExtensions as Array<Record<string, unknown>>) : [];
      let caState: 'true' | 'false' | 'unknown' = 'unknown';
      let serverAuthState: 'yes' | 'no' | 'unknown' = 'unknown';
      const SERVER_AUTH_EKU_TOKENS = new Set([
        'tls web server authentication',
        'serverauth',
        'id-kp-serverauth',
        'extkeyusageserverauth',
        '1.3.6.1.5.5.7.3.1',
        'anyextendedkeyusage',
        'any extended key usage',
        'extkeyusageany',
        '2.5.29.37.0',
      ]);
      for (const ext of exts) {
        const common = (ext?.common && typeof ext.common === 'object' ? ext.common : null) as Record<string, unknown> | null;
        const extName = clampStr(common?.name, 64).toLowerCase();
        const extVal = clampStr(common?.value, 200);
        if (extName === 'basicconstraints') {
          const upper = extVal.toUpperCase();
          if (upper.includes('CA:TRUE')) caState = 'true';
          else if (upper.includes('CA:FALSE')) caState = 'false';
        }
        if (extName === 'extendedkeyusage') {
          const tokens = extVal
            .split(/[,;]+/)
            .map((t) => t.trim().toLowerCase())
            .filter(Boolean);
          if (tokens.length > 0) {
            serverAuthState = tokens.some((t) => SERVER_AUTH_EKU_TOKENS.has(t)) ? 'yes' : 'no';
          }
        }
      }

      // Resolve linked public-key / signature-algorithm assets (Trivy relatedCryptographicAssets)
      const relAssets = Array.isArray(certP.relatedCryptographicAssets)
        ? (certP.relatedCryptographicAssets as Array<Record<string, unknown>>)
        : [];
      let pubKeyCurve = '';
      let pubKeyDesc = '';
      let linkedPosture: 'pq' | 'classical' | 'unknown' = 'unknown';
      const foundAlgs: string[] = [];

      for (const ra of relAssets) {
        const rType = clampStr(ra?.type, 48).toLowerCase();
        const rRef = clampStr(ra?.ref, 128);
        const resolved = resolveLinkedAssetDesc(rRef, byRef);
        if (!resolved) continue;
        if (resolved.name) foundAlgs.push(resolved.name);
        if (rType === 'public-key' || rType === 'publickey') {
          pubKeyCurve = resolved.curve || resolved.name;
          pubKeyDesc = [resolved.family || resolved.name, resolved.curve].filter(Boolean).join(' ');
          linkedPosture = classifyAlgorithmPosture(resolved.name, resolved.family, resolved.curve, resolved.primitive, resolved.oid, resolved.nistLvl);
        } else if (linkedPosture === 'unknown') {
          linkedPosture = classifyAlgorithmPosture(resolved.name, resolved.family, resolved.curve, resolved.primitive, resolved.oid, resolved.nistLvl);
        }
      }

      // Only emit observed_p256_ca when CA status, P-256 public key, AND serverAuth EKU are positively established.
      const chrome2027P256CA = caState === 'true' && serverAuthState === 'yes' && isP256CurveString(`${pubKeyCurve} ${pubKeyDesc}`);
      const roleLabel = caState === 'true' ? 'CA' : caState === 'false' ? 'Leaf' : 'Role Unknown';
      const state = linkedPosture === 'pq' ? 'capable' : linkedPosture === 'classical' || chrome2027P256CA ? 'classical_only' : 'unknown';
      const label = chrome2027P256CA
        ? '⚠ Chrome 2027 Risk: ECDSA P-256 CA Cert'
        : linkedPosture === 'pq'
          ? `CBOM PQ Certificate (${pubKeyDesc || 'ML-DSA'})`
          : `CBOM X.509 Certificate (${roleLabel}${pubKeyDesc ? ' · ' + pubKeyDesc : ''})`;

      const details = [
        `assetType=certificate`,
        `subject=${subject}`,
        issuer ? `issuer=${issuer}` : '',
        `isCA=${caState}`,
        `serverAuthEKU=${serverAuthState}`,
        pubKeyDesc ? `pubKey=${pubKeyDesc}` : '',
        notAfter ? `notAfter=${notAfter}` : '',
        certFmt ? `format=${certFmt}` : '',
        fpVal ? `sha256=${fpVal.slice(0, 16)}…` : '',
        occ.summaryList.length > 0 ? `locations=${occ.summaryList.join(' | ')}` : '',
      ].filter(Boolean);

      findings.push({
        id: pushUniqueId(clampStr(c['bom-ref'], 80) || subject, idx),
        category: `CBOM Certificate (${sourceTool})`,
        name: subject,
        version: notAfter ? `Expires ${notAfter.slice(0, 10)}` : `CDX ${specVer}`,
        evidenceState: state,
        evidenceKind: 'unknown',
        evidenceLabel: label,
        method: `Imported CycloneDX ${specVer} Certificate Asset (${sourceTool})`,
        source: sourceDisplay,
        chrome2027Status: chrome2027P256CA ? 'observed_p256_ca' : undefined,
        confidence: 'medium',
        summary: chrome2027P256CA
          ? `Static CA certificate (${subject}) uses an ECDSA P-256 key and is valid for serverAuth — matches Chrome's March 15, 2027 P-256 CA distrust rule if chained to a Chrome Root Store anchor.`
          : `Certificate asset (${subject}) imported from ${sourceTool} CycloneDX ${specVer} CBOM.`,
        evidenceDetail: details.join(' · '),
        limitations: 'Static certificate inventory from image/filesystem CBOM; verify live served TLS chain against Chrome Root Store with `updatetls scan`.',
        algorithmsFound: foundAlgs,
        remediation: chrome2027P256CA
          ? 'Verify whether this P-256 CA chains to a public Chrome Root Store anchor; rotate to a P-384 or RSA 3072+ CA before March 15, 2027.'
          : 'Confirm whether this certificate is served on live TLS endpoints using `updatetls probe --target`.',
      });
      return;
    }

    // Branch 2: Related Crypto Material (Trivy keys & CBOMkit secret/private/public keys)
    if (assetType === 'related-crypto-material' && cp.relatedCryptoMaterialProperties && typeof cp.relatedCryptoMaterialProperties === 'object') {
      const rm = cp.relatedCryptoMaterialProperties as Record<string, unknown>;
      const matType = clampStr(rm.type, 48) || 'key-material';
      const sizeBits = typeof rm.size === 'number' ? rm.size : null;
      const algRef = clampStr(rm.algorithmRef, 128);
      const resolved = resolveLinkedAssetDesc(algRef, byRef);
      const posture = resolved
        ? classifyAlgorithmPosture(resolved.name, resolved.family, resolved.curve, resolved.primitive, resolved.oid, resolved.nistLvl)
        : classifyAlgorithmPosture(name, '', '', '', oid, null);
      const state = posture === 'pq' ? 'capable' : posture === 'classical' ? 'classical_only' : 'unknown';
      const label =
        posture === 'pq'
          ? `CBOM PQ ${matType} (${resolved?.name || name})`
          : posture === 'classical'
            ? `CBOM Classical ${matType} (${resolved?.name || name})`
            : `CBOM ${matType} (Unclassified)`;

      const details = [
        `assetType=related-crypto-material`,
        `materialType=${matType}`,
        sizeBits !== null ? `size=${sizeBits}b` : '',
        resolved ? `algorithm=${[resolved.name, resolved.curve].filter(Boolean).join(' ')}` : '',
        occ.summaryList.length > 0 ? `locations=${occ.summaryList.join(' | ')}` : '',
      ].filter(Boolean);

      findings.push({
        id: pushUniqueId(clampStr(c['bom-ref'], 80) || name, idx),
        category: `CBOM Key Material (${sourceTool})`,
        name: resolved ? `${matType}: ${resolved.name}` : name,
        version: sizeBits !== null ? `${sizeBits}-bit` : `CDX ${specVer}`,
        evidenceState: state,
        evidenceKind: 'unknown',
        evidenceLabel: label,
        method: `Imported CycloneDX ${specVer} Key Material (${sourceTool})`,
        source: sourceDisplay,
        confidence: 'low',
        summary: `Cryptographic ${matType} imported from ${sourceTool} CBOM${occ.primarySource ? ` at ${occ.primarySource}` : ''}.`,
        evidenceDetail: details.join(' · '),
        limitations: 'Static key/material discovery does not prove active TLS/SSH runtime negotiation.',
        algorithmsFound: resolved?.name ? [resolved.name] : [],
        remediation: 'Audit key lifecycle, storage protection, and whether this key protects long-lived confidentiality or CA trust.',
      });
      return;
    }

    // Branch 3: Algorithm Asset (Trivy / CBOMkit / cdxgen)
    const ap = (cp.algorithmProperties && typeof cp.algorithmProperties === 'object' ? cp.algorithmProperties : {}) as Record<string, unknown>;
    const family = clampStr(ap.algorithmFamily, 64);
    const curve = clampStr(ap.ellipticCurve || ap.curve, 64);
    const primitive = clampStr(ap.primitive, 48);
    const paramSet = clampStr(ap.parameterSetIdentifier, 48);
    const nistLvl = typeof ap.nistQuantumSecurityLevel === 'number' ? ap.nistQuantumSecurityLevel : null;
    const clsBits = typeof ap.classicalSecurityLevel === 'number' ? ap.classicalSecurityLevel : null;
    const funcs = Array.isArray(ap.cryptoFunctions) ? (ap.cryptoFunctions as unknown[]).map((f) => clampStr(f, 32)).filter(Boolean) : [];

    const posture = classifyAlgorithmPosture(name, family, curve, primitive, oid, nistLvl);
    const state = posture === 'pq' ? 'capable' : posture === 'classical' ? 'classical_only' : 'unknown';
    const label =
      posture === 'pq'
        ? `CBOM Imported PQ (${family || name})`
        : posture === 'classical'
          ? `CBOM Imported Classical (${family || name})`
          : `CBOM Imported (${assetType} · Unverified)`;

    const details = [
      assetType ? `assetType=${assetType}` : '',
      primitive ? `primitive=${primitive}` : '',
      family ? `family=${family}` : '',
      curve ? `curve=${curve}` : '',
      paramSet ? `paramSet=${paramSet}` : '',
      oid ? `oid=${oid}` : '',
      funcs.length > 0 ? `functions=${funcs.join(',')}` : '',
      clsBits !== null ? `classicalBits=${clsBits}` : '',
      nistLvl !== null ? `nistPQLevel=${nistLvl}` : '',
      occ.summaryList.length > 0 ? `locations=${occ.summaryList.join(' | ')}` : '',
    ].filter(Boolean);

    findings.push({
      id: pushUniqueId(clampStr(c['bom-ref'], 80) || name, idx),
      category: `External CBOM (${sourceTool})`,
      name,
      version: clampStr(c.version, 100) || (oid ? `OID ${oid}` : `CDX ${specVer}`),
      evidenceState: state,
      evidenceKind: 'unknown',
      evidenceLabel: label,
      method: `Imported CycloneDX ${specVer} CBOM (${sourceTool})`,
      source: sourceDisplay,
      confidence: 'low',
      summary: clampStr(c.description, 320) || `Cryptographic ${assetType} (${name}) imported from ${sourceTool} CycloneDX ${specVer} CBOM.`,
      evidenceDetail: details.join(' · ') || name,
      limitations: 'Imported from external CycloneDX CBOM (static/image/source discovery). Live TLS/SSH wire negotiation was NOT verified by UpdateTLS.',
      algorithmsFound: assetType === 'algorithm' ? [name] : [],
      remediation:
        posture === 'pq'
          ? 'Confirm this post-quantum algorithm is actively negotiated on the wire with `updatetls probe --target`.'
          : 'Review source/image occurrences to determine whether this classical algorithm protects long-lived confidentiality or CA trust chains.',
    });
  });

  const cov = { totalItems: findings.length, observedLive: 0, configured: 0, capable: 0, classicalOnly: 0, unknown: 0 };
  findings.forEach((f) => {
    if (f.evidenceState === 'observed_live') cov.observedLive++;
    else if (f.evidenceState === 'configured') cov.configured++;
    else if (f.evidenceState === 'capable') cov.capable++;
    else if (f.evidenceState === 'classical_only') cov.classicalOnly++;
    else cov.unknown++;
  });

  const repoLabel = clampStr(gitUrlProp?.value, 160);
  const commitLabel = clampStr(commitProp?.value, 32);
  const fallbackHost = repoLabel ? repoLabel.replace(/^https?:\/\//, '') : `cbom-${sourceTool}`;
  const fallbackOS = commitLabel ? `${sourceTool} (${commitLabel})` : `CycloneDX ${specVer} CBOM (${sourceTool})`;

  return {
    schema: `cyclonedx.${specVer}.imported`,
    rulesVersion: clampStr(rulesProp?.value, 64) || undefined,
    redactionMode: 'none',
    hostname: clampStr(metaComp.name, 160) || fallbackHost,
    os: clampStr(metaComp.version, 140) || fallbackOS,
    kernel: 'N/A (CBOM import)',
    arch: 'portable',
    scannedAt: clampStr(meta.timestamp, 64) || new Date().toISOString(),
    probeVersion: `${sourceTool} (CDX ${specVer})`,
    coverage: cov,
    findings,
  };
}

// Strict client-side schema validation & normalization (UpdateTLS report.json OR CycloneDX 1.6/1.7 CBOM)
export function parseAndValidateReport(rawText: string): ClientReport {
  const obj = JSON.parse(rawText) as Record<string, unknown>;
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error('Root JSON must be an object.');
  }
  if (obj.bomFormat === 'CycloneDX') {
    return parseExternalCycloneDXCBOM(obj);
  }
  const schemaVer = clampStr(obj.schema, 64);
  if (schemaVer !== 'updatetls.audit.v1' && !schemaVer.startsWith('cyclonedx.')) {
    throw new Error(`Unsupported file schema "${schemaVer || 'missing'}" (expected "updatetls.audit.v1" or CycloneDX 1.6/1.7 CBOM).`);
  }
  const hostname = clampStr(obj.hostname, 180);
  if (!hostname) throw new Error('Missing valid string field: hostname.');

  const rawList = Array.isArray(obj.findings) ? obj.findings : Array.isArray(obj.components) ? obj.components : null;
  if (!rawList || rawList.length === 0 || rawList.length > 500) {
    throw new Error('Report must contain 1–500 findings.');
  }

  const seenIds = new Set<string>();
  const findings: ClientFinding[] = rawList.map((rawItem: unknown, idx: number) => {
    const item = (rawItem && typeof rawItem === 'object' ? rawItem : {}) as Record<string, unknown>;
    let state = clampStr(item.evidenceState, 32);
    if (!VALID_STATES.has(state)) {
      const lvl = clampStr(item.level, 8);
      state =
        lvl === 'L4' || lvl === 'L5'
          ? 'observed_live'
          : lvl === 'L3'
            ? 'configured'
            : lvl === 'L2'
              ? 'capable'
              : lvl === 'L1'
                ? 'classical_only'
                : 'unknown';
    }
    let kind = clampStr(item.evidenceKind, 32);
    if (!VALID_KINDS.has(kind)) kind = 'unknown';

    let id = clampStr(item.id, 80) || `item-${idx}`;
    if (seenIds.has(id)) id = `${id}-${idx}`;
    seenIds.add(id);

    return {
      id,
      category: clampStr(item.category, 60) || 'Component',
      name: clampStr(item.name, 140) || `Asset #${idx + 1}`,
      version: clampStr(item.version, 140) || 'unknown',
      evidenceState: state,
      evidenceKind: kind,
      evidenceLabel: clampStr(item.evidenceLabel || item.levelLabel, 100) || state,
      method: clampStr(item.method, 140) || 'Offline Probe',
      source: clampStr(item.source || item.configLocation, 200) || 'local',
      certVerifyStatus: clampStr(item.certVerifyStatus, 32) || undefined,
      chrome2027Status: clampStr(item.chrome2027Status, 48) || undefined,
      confidence: clampStr(item.confidence, 32) || 'medium',
      summary: clampStr(item.summary, 400),
      evidenceDetail: clampStr(item.evidenceDetail || item.liveNegotiation, 400),
      limitations: clampStr(item.limitations, 400) || 'Local offline observation only.',
      algorithmsFound: Array.isArray(item.algorithmsFound) ? item.algorithmsFound.slice(0, 32).map((a: unknown) => clampStr(a, 64)) : [],
      remediation: clampStr(item.remediation, 400),
    };
  });

  const cov = { totalItems: findings.length, observedLive: 0, configured: 0, capable: 0, classicalOnly: 0, unknown: 0 };
  findings.forEach((f) => {
    if (f.evidenceState === 'observed_live') cov.observedLive++;
    else if (f.evidenceState === 'configured') cov.configured++;
    else if (f.evidenceState === 'capable') cov.capable++;
    else if (f.evidenceState === 'classical_only') cov.classicalOnly++;
    else cov.unknown++;
  });

  const rawId = (obj.assetIdentity && typeof obj.assetIdentity === 'object' ? obj.assetIdentity : null) as Record<string, unknown> | null;
  const assetIdentity: ClientAssetIdentity | undefined =
    rawId && clampStr(rawId.assetId, 80)
      ? {
          assetId: clampStr(rawId.assetId, 80),
          identitySource: clampStr(rawId.identitySource, 48) || undefined,
          redacted: typeof rawId.redacted === 'boolean' ? rawId.redacted : undefined,
          scanId: clampStr(rawId.scanId, 64) || undefined,
        }
      : undefined;

  const clampList = (v: unknown, maxItems = 16, maxLen = 120): string[] | undefined => {
    if (!Array.isArray(v)) return undefined;
    const out = v.slice(0, maxItems).map((s) => clampStr(s, maxLen)).filter(Boolean);
    return out.length > 0 ? out : undefined;
  };

  let xinchuang: ClientXinchuangInfo | undefined;
  if (obj.xinchuang && typeof obj.xinchuang === 'object' && !Array.isArray(obj.xinchuang)) {
    const x = obj.xinchuang as Record<string, unknown>;
    xinchuang = {
      provenance: clampStr(x.provenance, 32) || 'unknown',
      cpuVendor: clampStr(x.cpuVendor, 120) || undefined,
      cpuModel: clampStr(x.cpuModel, 140) || undefined,
      cpuFlagsGm: clampList(x.cpuFlagsGm, 8, 24),
      gmKernelStatus: clampStr(x.gmKernelStatus, 32) || undefined,
      sm2Drivers: clampList(x.sm2Drivers, 8, 64),
      sm3Drivers: clampList(x.sm3Drivers, 8, 64),
      sm4Drivers: clampList(x.sm4Drivers, 8, 64),
      zucDrivers: clampList(x.zucDrivers, 8, 64),
      sm4HwAccel: clampList(x.sm4HwAccel, 8, 64),
      pkcs11Modules: clampList(x.pkcs11Modules, 16, 120),
      sdfMiddleware: clampList(x.sdfMiddleware, 16, 120),
      pciAccelerators: clampList(x.pciAccelerators, 16, 140),
      truncated: typeof x.truncated === 'boolean' ? x.truncated : undefined,
    };
  }

  let miping: ClientMiPingAssessment | undefined;
  if (obj.miping && typeof obj.miping === 'object' && !Array.isArray(obj.miping)) {
    const mp = obj.miping as Record<string, unknown>;
    const rawControls = Array.isArray(mp.controls) ? mp.controls.slice(0, 16) : [];
    const rawTracks = Array.isArray(mp.tracks) ? mp.tracks.slice(0, 4) : [];
    if (rawControls.length > 0) {
      miping = {
        schema: clampStr(mp.schema, 48) || 'updatetls.miping.v1',
        standard: clampStr(mp.standard, 80) || 'GB/T 39786-2021 & GM/T 0115-2021',
        disclaimer: clampStr(mp.disclaimer, 400),
        disclaimerEn: clampStr(mp.disclaimerEn, 400),
        tracks: rawTracks
          .filter((t): t is Record<string, unknown> => Boolean(t && typeof t === 'object'))
          .map((t) => ({
            track: clampStr(t.track, 32),
            status: clampStr(t.status, 32),
            detail: clampStr(t.detail, 300),
          })),
        controls: rawControls
          .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === 'object'))
          .map((c) => ({
            controlId: clampStr(c.controlId, 24),
            layer: clampStr(c.layer, 48),
            title: clampStr(c.title, 120),
            titleEn: clampStr(c.titleEn, 120),
            status: clampStr(c.status, 32),
            evidenceIds: clampList(c.evidenceIds, 16, 80),
            summary: clampStr(c.summary, 300),
            gapReason: clampStr(c.gapReason, 240) || undefined,
            manualNote: clampStr(c.manualNote, 240) || undefined,
          })),
      };
    }
  }

  return {
    schema: schemaVer,
    rulesVersion: clampStr(obj.rulesVersion, 64) || undefined,
    evaluatedPolicy: clampStr(obj.evaluatedPolicy, 48) || undefined,
    redactionMode: clampStr(obj.redactionMode, 32) || 'none',
    assetIdentity,
    clientProfile: clampStr(obj.clientProfile, 140) || undefined,
    hostname,
    os: clampStr(obj.os, 140) || 'Unknown OS',
    kernel: clampStr(obj.kernel, 80) || 'unknown',
    arch: clampStr(obj.arch, 40) || 'unknown',
    scannedAt: clampStr(obj.scannedAt, 64) || new Date().toISOString(),
    probeVersion: clampStr(obj.probeVersion, 64) || 'updatetls',
    xinchuang,
    miping,
    coverage: cov,
    findings,
  };
}
