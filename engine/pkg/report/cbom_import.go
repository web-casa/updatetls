package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	MaxImportCBOMFiles      = 16
	MaxImportCBOMFileBytes  = 4 * 1024 * 1024  // 4 MiB per CBOM file
	MaxImportCBOMTotalBytes = 16 * 1024 * 1024 // 16 MiB aggregate raw input
	MaxImportTotalFindings  = 500              // Matches LoadReportFile & browser workbench caps
	MaxImportRawComponents  = 1000
)

// ImportCBOMOptions configures `updatetls import-cbom`.
type ImportCBOMOptions struct {
	CBOMPaths     []string
	BaseReport    string
	OutDir        string
	Overwrite     bool
	RedactHost    bool
	RedactFull    bool
	RedactStrict  bool
	Policy        string
	CBOMSpec      string // "1.7" (default) | "1.6"
	EngineVersion string
}

var (
	pqOIDSet = map[string]bool{
		"2.16.840.1.101.3.4.4.1":  true, // ML-KEM-512
		"2.16.840.1.101.3.4.4.2":  true, // ML-KEM-768
		"2.16.840.1.101.3.4.4.3":  true, // ML-KEM-1024
		"2.16.840.1.101.3.4.3.17": true, // ML-DSA-44
		"2.16.840.1.101.3.4.3.18": true, // ML-DSA-65
		"2.16.840.1.101.3.4.3.19": true, // ML-DSA-87
		"2.16.840.1.101.3.4.3.20": true,
		"2.16.840.1.101.3.4.3.21": true,
		"2.16.840.1.101.3.4.3.22": true,
		"2.16.840.1.101.3.4.3.23": true,
		"2.16.840.1.101.3.4.3.24": true,
		"2.16.840.1.101.3.4.3.25": true,
	}
	classicalOIDPrefixes = []string{
		"1.2.840.113549.1.1.",
		"1.2.840.10045.2.1",
		"1.2.840.10045.4.",
		"1.2.840.10040.4.",
		"1.3.132.1.12",
		"1.3.132.0.",
		"1.3.101.110",
		"1.3.101.111",
		"1.3.101.112",
		"1.3.101.113",
		"1.3.14.3.2.26",
		"1.2.840.113549.2.5",
	}
	serverAuthEKUTokens = map[string]bool{
		"tls web server authentication": true,
		"serverauth":                    true,
		"id-kp-serverauth":              true,
		"extkeyusageserverauth":         true,
		"1.3.6.1.5.5.7.3.1":             true,
		"anyextendedkeyusage":           true,
		"any extended key usage":        true,
		"extkeyusageany":                true,
		"2.5.29.37.0":                   true,
	}
	classicalWordRe  = regexp.MustCompile(`\b(RSA|ECDSA|ECDH|ED25519|ED448|X25519|X448|DSA|DH|SHA-?1|MD5|3DES|DES|RC4)\b`)
	classicalCurveRe = regexp.MustCompile(`SECP(192|224|256|384|521)R1|NIST/P-(192|224|256|384|521)|\bP-(256|384|521)\b|PRIME256V1`)
)

func redactionRank(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "strict":
		return 3
	case "full":
		return 2
	case "host":
		return 1
	case "", "none":
		return 0
	default:
		return -1
	}
}

func readBoundedRegularInputFile(path string, maxBytes int64) ([]byte, os.FileInfo, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%q is not a regular file", path)
	}
	if st.Size() > maxBytes {
		return nil, nil, fmt.Errorf("%q exceeds maximum size (%d > %d bytes)", path, st.Size(), maxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, nil, fmt.Errorf("%q exceeds maximum size (%d bytes)", path, maxBytes)
	}
	return b, st, nil
}

// ImportAndMergeCBOMs imports 1..16 external CycloneDX 1.6/1.7 CBOMs (Trivy, CBOMkit, cdxgen, or UpdateTLS),
// optionally merges into a --base UpdateTLS report.json without downgrading redaction or overwriting input files,
// evaluates optional --policy, and writes normalized 0600 artifacts.
func ImportAndMergeCBOMs(opts ImportCBOMOptions) (*HostAuditReport, error) {
	if len(opts.CBOMPaths) == 0 {
		return nil, errors.New("import-cbom requires at least one --cbom <file> argument")
	}
	if len(opts.CBOMPaths) > MaxImportCBOMFiles {
		return nil, fmt.Errorf("too many --cbom files (%d > max %d)", len(opts.CBOMPaths), MaxImportCBOMFiles)
	}

	reqMode := "none"
	if opts.RedactStrict {
		reqMode = "strict"
	} else if opts.RedactFull {
		reqMode = "full"
	} else if opts.RedactHost {
		reqMode = "host"
	}

	var inputStats []os.FileInfo
	var rep *HostAuditReport
	baseMode := "none"

	if strings.TrimSpace(opts.BaseReport) != "" {
		baseBytes, baseSt, err := readBoundedRegularInputFile(opts.BaseReport, MaxReportFileBytes)
		if err != nil {
			return nil, fmt.Errorf("failed loading --base report: %w", err)
		}
		inputStats = append(inputStats, baseSt)
		var loaded HostAuditReport
		if err := json.Unmarshal(baseBytes, &loaded); err != nil {
			return nil, fmt.Errorf("failed parsing --base report JSON: %w", err)
		}
		if loaded.Schema != AuditSchemaVersion {
			return nil, fmt.Errorf("unsupported --base report schema %q (expected %q)", loaded.Schema, AuditSchemaVersion)
		}
		if redactionRank(loaded.RedactionMode) < 0 {
			return nil, fmt.Errorf("invalid redactionMode %q in --base report", loaded.RedactionMode)
		}
		baseMode = loaded.RedactionMode
		if baseMode == "" {
			baseMode = "none"
		}
		rep = &loaded
	} else {
		ver := opts.EngineVersion
		if ver == "" {
			ver = "2.10.0"
		}
		rep = &HostAuditReport{
			Schema:          AuditSchemaVersion,
			ProbeVersion:    ver,
			ClientProfile:   "updatetls-import-cbom",
			GoRuntime:       runtime.Version(),
			RedactionMode:   "none",
			Hostname:        "cbom-import",
			OS:              "External CycloneDX CBOM",
			Kernel:          "N/A (CBOM import)",
			Arch:            "portable",
			ScannedAt:       time.Now().UTC().Format(time.RFC3339),
			PrivacyBoundary: "Offline local CBOM import: zero network traffic, zero telemetry; exported cbom.cyclonedx.json is a normalized derived artifact (original CBOM files remain untouched).",
			ListenersFound:  []string{},
			Findings:        []AuditFinding{},
		}
	}

	// Enforce monotonic redaction: never downgrade a redacted --base report (Codex P1-7)
	effMode := baseMode
	if redactionRank(reqMode) > redactionRank(effMode) {
		effMode = reqMode
	}

	// Collect existing finding IDs for collision avoidance
	seenIDs := make(map[string]bool, len(rep.Findings))
	for _, f := range rep.Findings {
		seenIDs[f.ID] = true
	}

	var totalRawBytes int64
	var extraRedactTerms []string
	for idx, p := range opts.CBOMPaths {
		raw, st, err := readBoundedRegularInputFile(p, MaxImportCBOMFileBytes)
		if err != nil {
			return nil, fmt.Errorf("failed reading --cbom %q: %w", p, err)
		}
		totalRawBytes += int64(len(raw))
		if totalRawBytes > MaxImportCBOMTotalBytes {
			return nil, fmt.Errorf("aggregate --cbom input size exceeds %d-byte safety limit", MaxImportCBOMTotalBytes)
		}
		inputStats = append(inputStats, st)

		srcMeta, importedFindings, sourceTerms, err := parseExternalCycloneDXBytes(raw, idx+1, seenIDs)
		if err != nil {
			return nil, fmt.Errorf("failed importing --cbom %q: %w", p, err)
		}
		if len(rep.Findings)+len(importedFindings) > MaxImportTotalFindings {
			return nil, fmt.Errorf("merged finding count (%d) exceeds safety limit (%d; refusing silent truncation)", len(rep.Findings)+len(importedFindings), MaxImportTotalFindings)
		}
		rep.ImportedSources = append(rep.ImportedSources, srcMeta)
		rep.Findings = append(rep.Findings, importedFindings...)
		extraRedactTerms = append(extraRedactTerms, sourceTerms...)

		if strings.TrimSpace(opts.BaseReport) == "" && idx == 0 && srcMeta.SourceAsset != "" {
			rep.Hostname = srcMeta.SourceAsset
			rep.OS = fmt.Sprintf("CycloneDX %s CBOM (%s)", srcMeta.SpecVersion, srcMeta.Tool)
		}
	}

	// Reject output path aliasing any input file (Codex P1-9)
	if strings.TrimSpace(opts.OutDir) != "" {
		for _, outName := range []string{"report.json", "cbom.cyclonedx.json", "report.sarif.json", "report.md", "report.html"} {
			cand := filepath.Join(opts.OutDir, outName)
			if outSt, err := os.Stat(cand); err == nil {
				for _, inSt := range inputStats {
					if os.SameFile(outSt, inSt) {
						return nil, fmt.Errorf("refusing to write %q: aliases an input --base or --cbom file", cand)
					}
				}
			}
		}
	}

	rep.RecomputeCoverage()
	rep.PopulateEvidenceModels()
	if strings.TrimSpace(opts.Policy) != "" {
		if err := ApplyPolicy(rep, opts.Policy); err != nil {
			return nil, err
		}
	}

	// Apply effective redaction monotonically across ALL imported fields before persistence (Codex P1-7)
	if effMode != "none" {
		ApplyRedaction(rep, effMode, extraRedactTerms)
		for i := range rep.ImportedSources {
			if effMode == "full" || effMode == "strict" {
				rep.ImportedSources[i].SourceAsset = "[REDACTED-ASSET]"
			}
		}
	} else {
		rep.RedactionMode = "none"
	}

	if strings.TrimSpace(opts.OutDir) != "" {
		cbomSpec := opts.CBOMSpec
		if cbomSpec == "" {
			cbomSpec = "1.7"
		}
		if err := WriteOfflineArtifacts(rep, WriteOptions{
			OutDir:    opts.OutDir,
			Overwrite: opts.Overwrite,
			CBOMSpec:  cbomSpec,
			Lang:      "en",
		}); err != nil {
			return nil, err
		}
	}

	return rep, nil
}

func parseExternalCycloneDXBytes(raw []byte, srcIndex int, seenIDs map[string]bool) (ImportedCBOMSource, []AuditFinding, []string, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ImportedCBOMSource{}, nil, nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if strField(doc, "bomFormat") != "CycloneDX" {
		return ImportedCBOMSource{}, nil, nil, errors.New("expected bomFormat == \"CycloneDX\"")
	}
	specVer := strField(doc, "specVersion")
	if specVer == "" {
		specVer = "1.6"
	}
	meta := mapField(doc, "metadata")
	metaComp := mapField(meta, "component")
	metaProps := sliceOfMaps(meta["properties"])
	gitURL := propVal(metaProps, "gitUrl")
	commit := propVal(metaProps, "commit")

	toolsObj := mapField(meta, "tools")
	toolComps := sliceOfMaps(toolsObj["components"])
	sourceTool := ""
	if len(toolComps) > 0 {
		sourceTool = strField(toolComps[0], "name")
	}
	if sourceTool == "" {
		if gitURL != "" {
			sourceTool = "CBOMkit"
		} else {
			sourceTool = "External CycloneDX CBOM"
		}
	}

	sourceAsset := strField(metaComp, "name")
	if sourceAsset == "" {
		if gitURL != "" {
			sourceAsset = strings.TrimPrefix(strings.TrimPrefix(gitURL, "https://"), "http://")
		} else {
			sourceAsset = fmt.Sprintf("cbom-source-%d", srcIndex)
		}
	}

	rawComps := sliceOfMaps(doc["components"])
	if len(rawComps) == 0 {
		return ImportedCBOMSource{}, nil, nil, errors.New("CycloneDX CBOM contains zero components")
	}
	if len(rawComps) > MaxImportRawComponents {
		return ImportedCBOMSource{}, nil, nil, fmt.Errorf("CycloneDX CBOM contains %d components (exceeds safety limit %d)", len(rawComps), MaxImportRawComponents)
	}

	byRef := make(map[string]map[string]any, len(rawComps))
	for _, c := range rawComps {
		if ref := strField(c, "bom-ref"); ref != "" {
			byRef[ref] = c
		}
	}
	depTargets := make(map[string][]string)
	for _, d := range sliceOfMaps(doc["dependencies"]) {
		ref := strField(d, "ref")
		if ref == "" {
			continue
		}
		if rawList, ok := d["dependsOn"].([]any); ok {
			for _, item := range rawList {
				if s, ok := item.(string); ok && s != "" {
					depTargets[ref] = append(depTargets[ref], s)
				}
			}
		}
	}

	var utApps []map[string]any
	var cryptoAssets []map[string]any
	for _, c := range rawComps {
		t := strField(c, "type")
		if t == "application" && propVal(sliceOfMaps(c["properties"]), "updatetls:evidence_state") != "" {
			utApps = append(utApps, c)
		} else if t == "cryptographic-asset" {
			cryptoAssets = append(cryptoAssets, c)
		}
	}
	if len(utApps) == 0 && len(cryptoAssets) == 0 {
		return ImportedCBOMSource{}, nil, nil, fmt.Errorf("CycloneDX %s file has no cryptographic-asset or UpdateTLS components", specVer)
	}

	makeCanonicalID := func(bomRef, name string) string {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", sourceTool, sourceAsset, bomRef, name)))
		base := "cbom-" + hex.EncodeToString(h[:6])
		id := base
		for n := 1; seenIDs[id]; n++ {
			id = fmt.Sprintf("%s-%d", base, n)
		}
		seenIDs[id] = true
		return id
	}

	var findings []AuditFinding
	var redactTerms []string
	if sourceAsset != "" {
		redactTerms = append(redactTerms, sourceAsset)
	}
	if gitURL != "" {
		redactTerms = append(redactTerms, gitURL)
	}

	linkedRefs := make(map[string]bool)
	for _, c := range utApps {
		props := sliceOfMaps(c["properties"])
		ref := strField(c, "bom-ref")
		var linkedAlgs []string
		for _, tRef := range depTargets[ref] {
			linkedRefs[tRef] = true
			if target, ok := byRef[tRef]; ok {
				if n := strField(target, "name"); n != "" {
					linkedAlgs = append(linkedAlgs, n)
				}
			}
		}
		state := propVal(props, "updatetls:evidence_state")
		if state == "" {
			state = "unknown"
		}
		f := AuditFinding{
			ID:               makeCanonicalID(ref, strField(c, "name")),
			Category:         fmt.Sprintf("External CBOM (%s)", sourceTool),
			Name:             clampGoStr(strField(c, "name"), 140),
			Version:          fallbackStr(strField(c, "version"), "CDX "+specVer),
			EvidenceState:    state,
			EvidenceKind:     "unknown", // Imported static CBOM never asserts live host runtime negotiation
			EvidenceLabel:    fmt.Sprintf("Imported %s (%s)", state, sourceTool),
			Method:           fmt.Sprintf("Imported CycloneDX %s CBOM (%s)", specVer, sourceTool),
			Source:           fallbackStr(ref, sourceAsset),
			CertVerifyStatus: propVal(props, "updatetls:cert_verify_status"),
			Confidence:       "low",
			Summary:          fmt.Sprintf("Imported from external CycloneDX %s CBOM (%s · %s).", specVer, sourceTool, sourceAsset),
			EvidenceDetail:   fmt.Sprintf("sourceAsset=%s algorithms=%s", sourceAsset, strings.Join(linkedAlgs, ",")),
			Limitations:      "Imported from external CBOM; does not prove live host TLS/SSH negotiation.",
			AlgorithmsFound:  nonNilSlice(linkedAlgs),
			Remediation:      "Verify live runtime negotiation with `updatetls probe --target`.",
		}
		attachExternalEvidenceModel(&f, sourceTool, sourceAsset)
		findings = append(findings, f)
	}

	for _, c := range cryptoAssets {
		ref := strField(c, "bom-ref")
		if len(utApps) > 0 && ref != "" && linkedRefs[ref] {
			continue
		}
		f, certTerms := buildExternalCryptoFinding(c, byRef, specVer, sourceTool, sourceAsset, commit, makeCanonicalID)
		redactTerms = append(redactTerms, certTerms...)
		findings = append(findings, f)
	}

	// Order-independent stable source identity for diff scope set comparison (Codex P2-7)
	srcIDHash := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s", sourceTool, specVer, sourceAsset)))
	srcMeta := ImportedCBOMSource{
		SourceID:       "src-" + hex.EncodeToString(srcIDHash[:6]),
		Tool:           sourceTool,
		SpecVersion:    specVer,
		SourceAsset:    sourceAsset,
		Timestamp:      strField(meta, "timestamp"),
		ComponentCount: len(findings),
	}
	return srcMeta, findings, redactTerms, nil
}

func attachExternalEvidenceModel(f *AuditFinding, sourceTool, sourceAsset string) {
	em := DeriveEvidenceModel(f)
	em.Asset.Type = "external_cbom_asset"
	em.Asset.Product = f.Name
	em.Asset.ServiceID = sourceTool + ":" + sourceAsset
	em.Evidence.Type = "external_cbom"
	em.Verification.Status = "not_tested"
	em.PolicyResult = "unknown"
	f.EvidenceModel = em
}

func buildExternalCryptoFinding(c map[string]any, byRef map[string]map[string]any, specVer, sourceTool, sourceAsset, commit string, makeID func(string, string) string) (AuditFinding, []string) {
	cp := mapField(c, "cryptoProperties")
	assetType := fallbackStr(strField(cp, "assetType"), "cryptographic-asset")
	oid := strField(cp, "oid")
	name := clampGoStr(fallbackStr(strField(c, "name"), "Crypto Asset"), 140)
	ref := strField(c, "bom-ref")
	primaryOcc, occSummaries := extractCBOMOccurrences(c)
	srcDisplay := fallbackStr(primaryOcc, fallbackStr(ref, sourceAsset))

	// Branch 1: Certificate asset (Trivy certificateProperties) with strict three-state CA/EKU logic
	if assetType == "certificate" {
		if certP := mapField(cp, "certificateProperties"); len(certP) > 0 {
			subject := clampGoStr(fallbackStr(strField(certP, "subjectName"), name), 180)
			issuer := clampGoStr(strField(certP, "issuerName"), 180)
			notAfter := strField(certP, "notValidAfter")
			certFmt := strField(certP, "certificateFormat")

			caState := "unknown"
			serverAuthState := "unknown"
			for _, ext := range sliceOfMaps(certP["certificateExtensions"]) {
				common := mapField(ext, "common")
				eName := strings.ToLower(strField(common, "name"))
				eVal := strField(common, "value")
				if eName == "basicconstraints" {
					up := strings.ToUpper(eVal)
					if strings.Contains(up, "CA:TRUE") {
						caState = "true"
					} else if strings.Contains(up, "CA:FALSE") {
						caState = "false"
					}
				}
				if eName == "extendedkeyusage" {
					parts := strings.FieldsFunc(eVal, func(r rune) bool { return r == ',' || r == ';' })
					if len(parts) > 0 {
						matched := false
						for _, p := range parts {
							if serverAuthEKUTokens[strings.ToLower(strings.TrimSpace(p))] {
								matched = true
								break
							}
						}
						if matched {
							serverAuthState = "yes"
						} else {
							serverAuthState = "no"
						}
					}
				}
			}

			var pubKeyCurve, pubKeyDesc string
			linkedPosture := "unknown"
			var foundAlgs []string
			for _, ra := range sliceOfMaps(certP["relatedCryptographicAssets"]) {
				rType := strings.ToLower(strField(ra, "type"))
				rRef := strField(ra, "ref")
				if resolved := resolveCBOMAssetRef(rRef, byRef, 0); resolved != nil {
					if resolved.name != "" {
						foundAlgs = append(foundAlgs, resolved.name)
					}
					if rType == "public-key" || rType == "publickey" {
						pubKeyCurve = fallbackStr(resolved.curve, resolved.name)
						pubKeyDesc = strings.TrimSpace(fallbackStr(resolved.family, resolved.name) + " " + resolved.curve)
						linkedPosture = classifyCBOMPosture(resolved.name, resolved.family, resolved.curve, resolved.primitive, resolved.oid, resolved.nistLvl)
					} else if linkedPosture == "unknown" {
						linkedPosture = classifyCBOMPosture(resolved.name, resolved.family, resolved.curve, resolved.primitive, resolved.oid, resolved.nistLvl)
					}
				}
			}

			chrome2027P256CA := caState == "true" && serverAuthState == "yes" && isP256Text(pubKeyCurve+" "+pubKeyDesc)
			roleLabel := "Role Unknown"
			if caState == "true" {
				roleLabel = "CA"
			} else if caState == "false" {
				roleLabel = "Leaf"
			}
			state := "unknown"
			if linkedPosture == "pq" {
				state = "capable"
			} else if linkedPosture == "classical" || chrome2027P256CA {
				state = "classical_only"
			}
			label := fmt.Sprintf("CBOM X.509 Certificate (%s)", roleLabel)
			if chrome2027P256CA {
				label = "Chrome 2027 Risk: ECDSA P-256 CA Cert"
			} else if linkedPosture == "pq" {
				label = fmt.Sprintf("CBOM PQ Certificate (%s)", fallbackStr(pubKeyDesc, "ML-DSA"))
			}

			details := []string{
				"assetType=certificate",
				"sourceAsset=" + sourceAsset,
				"subject=" + subject,
				"isCA=" + caState,
				"serverAuthEKU=" + serverAuthState,
			}
			if issuer != "" {
				details = append(details, "issuer="+issuer)
			}
			if pubKeyDesc != "" {
				details = append(details, "pubKey="+pubKeyDesc)
			}
			if notAfter != "" {
				details = append(details, "notAfter="+notAfter)
			}
			if certFmt != "" {
				details = append(details, "format="+certFmt)
			}
			if len(occSummaries) > 0 {
				details = append(details, "locations="+strings.Join(occSummaries, " | "))
			}

			c27Status := ""
			if chrome2027P256CA {
				c27Status = "observed_p256_ca"
			}
			verStr := "CDX " + specVer
			if len(notAfter) >= 10 {
				verStr = "Expires " + notAfter[:10]
			}

			f := AuditFinding{
				ID:               makeID(ref, subject),
				Category:         fmt.Sprintf("CBOM Certificate (%s)", sourceTool),
				Name:             subject,
				Version:          verStr,
				EvidenceState:    state,
				EvidenceKind:     "unknown",
				EvidenceLabel:    label,
				Method:           fmt.Sprintf("Imported CycloneDX %s Certificate Asset (%s)", specVer, sourceTool),
				Source:           srcDisplay,
				Chrome2027Status: c27Status,
				Confidence:       "medium",
				Summary:          fmt.Sprintf("Static certificate asset (%s) imported from %s CBOM (%s).", subject, sourceTool, sourceAsset),
				EvidenceDetail:   strings.Join(details, " · "),
				Limitations:      "Static certificate inventory from external CBOM; verify live served TLS chain against Chrome Root Store with `updatetls scan`.",
				AlgorithmsFound:  nonNilSlice(foundAlgs),
				Remediation:      "Confirm whether this certificate chains to a Chrome Root Store anchor on live endpoints.",
			}
			attachExternalEvidenceModel(&f, sourceTool, sourceAsset)
			// Collect certificate subject & issuer as sensitive identifiers for full redaction (Codex P1-1)
			var certSensitive []string
			if subject != "" {
				certSensitive = append(certSensitive, subject)
			}
			if issuer != "" {
				certSensitive = append(certSensitive, issuer)
			}
			return f, certSensitive
		}
	}

	// Branch 2: Related crypto material (keys)
	if assetType == "related-crypto-material" {
		if rm := mapField(cp, "relatedCryptoMaterialProperties"); len(rm) > 0 {
			matType := fallbackStr(strField(rm, "type"), "key-material")
			algRef := strField(rm, "algorithmRef")
			resolved := resolveCBOMAssetRef(algRef, byRef, 0)
			posture := "unknown"
			var algs []string
			displayName := name
			if resolved != nil {
				posture = classifyCBOMPosture(resolved.name, resolved.family, resolved.curve, resolved.primitive, resolved.oid, resolved.nistLvl)
				if resolved.name != "" {
					algs = []string{resolved.name}
					displayName = matType + ": " + resolved.name
				}
			} else {
				posture = classifyCBOMPosture(name, "", "", "", oid, nil)
			}
			state := "unknown"
			if posture == "pq" {
				state = "capable"
			} else if posture == "classical" {
				state = "classical_only"
			}
			details := []string{"assetType=related-crypto-material", "sourceAsset=" + sourceAsset, "materialType=" + matType}
			if len(occSummaries) > 0 {
				details = append(details, "locations="+strings.Join(occSummaries, " | "))
			}
			f := AuditFinding{
				ID:              makeID(ref, displayName),
				Category:        fmt.Sprintf("CBOM Key Material (%s)", sourceTool),
				Name:            clampGoStr(displayName, 140),
				Version:         "CDX " + specVer,
				EvidenceState:   state,
				EvidenceKind:    "unknown",
				EvidenceLabel:   fmt.Sprintf("CBOM %s (%s)", matType, posture),
				Method:          fmt.Sprintf("Imported CycloneDX %s Key Material (%s)", specVer, sourceTool),
				Source:          srcDisplay,
				Confidence:      "low",
				Summary:         fmt.Sprintf("Cryptographic %s imported from %s CBOM (%s).", matType, sourceTool, sourceAsset),
				EvidenceDetail:  strings.Join(details, " · "),
				Limitations:     "Static key material discovery does not prove active TLS/SSH runtime negotiation.",
				AlgorithmsFound: nonNilSlice(algs),
				Remediation:     "Review key lifecycle and whether this key protects long-lived confidentiality or CA trust.",
			}
			attachExternalEvidenceModel(&f, sourceTool, sourceAsset)
			return f, nil
		}
	}

	// Branch 3: Algorithm asset
	ap := mapField(cp, "algorithmProperties")
	family := strField(ap, "algorithmFamily")
	curve := fallbackStr(strField(ap, "ellipticCurve"), strField(ap, "curve"))
	primitive := strField(ap, "primitive")
	var nistLvl *int
	if v, ok := ap["nistQuantumSecurityLevel"].(float64); ok {
		iv := int(v)
		nistLvl = &iv
	}
	posture := classifyCBOMPosture(name, family, curve, primitive, oid, nistLvl)
	state := "unknown"
	label := fmt.Sprintf("CBOM Imported (%s · Unverified)", assetType)
	if posture == "pq" {
		state = "capable"
		label = fmt.Sprintf("CBOM Imported PQ (%s)", fallbackStr(family, name))
	} else if posture == "classical" {
		state = "classical_only"
		label = fmt.Sprintf("CBOM Imported Classical (%s)", fallbackStr(family, name))
	}
	details := []string{"assetType=" + assetType, "sourceAsset=" + sourceAsset}
	if commit != "" {
		details = append(details, "commit="+commit)
	}
	if primitive != "" {
		details = append(details, "primitive="+primitive)
	}
	if curve != "" {
		details = append(details, "curve="+curve)
	}
	if oid != "" {
		details = append(details, "oid="+oid)
	}
	if len(occSummaries) > 0 {
		details = append(details, "locations="+strings.Join(occSummaries, " | "))
	}
	algs := []string{}
	if assetType == "algorithm" {
		algs = []string{name}
	}
	verStr := "CDX " + specVer
	if oid != "" {
		verStr = "OID " + oid
	}

	f := AuditFinding{
		ID:              makeID(ref, name),
		Category:        fmt.Sprintf("External CBOM (%s)", sourceTool),
		Name:            name,
		Version:         verStr,
		EvidenceState:   state,
		EvidenceKind:    "unknown",
		EvidenceLabel:   label,
		Method:          fmt.Sprintf("Imported CycloneDX %s CBOM (%s)", specVer, sourceTool),
		Source:          srcDisplay,
		Confidence:      "low",
		Summary:         fmt.Sprintf("Cryptographic %s (%s) imported from %s CycloneDX %s CBOM (%s).", assetType, name, sourceTool, specVer, sourceAsset),
		EvidenceDetail:  strings.Join(details, " · "),
		Limitations:     "Imported from external CycloneDX CBOM (static/image/source discovery). Live TLS/SSH wire negotiation was NOT verified.",
		AlgorithmsFound: algs,
		Remediation:     "Review source/image occurrences and verify runtime endpoints with `updatetls probe --target`.",
	}
	attachExternalEvidenceModel(&f, sourceTool, sourceAsset)
	return f, nil
}

type resolvedCBOMRef struct {
	name, curve, family, oid, primitive string
	nistLvl                             *int
}

func resolveCBOMAssetRef(ref string, byRef map[string]map[string]any, depth int) *resolvedCBOMRef {
	if ref == "" || depth > 3 {
		return nil
	}
	target, ok := byRef[ref]
	if !ok {
		return nil
	}
	cp := mapField(target, "cryptoProperties")
	ap := mapField(cp, "algorithmProperties")
	rm := mapField(cp, "relatedCryptoMaterialProperties")
	if algRef := strField(rm, "algorithmRef"); algRef != "" && strField(ap, "algorithmFamily") == "" && strField(ap, "ellipticCurve") == "" && strField(ap, "curve") == "" {
		if nested := resolveCBOMAssetRef(algRef, byRef, depth+1); nested != nil {
			return nested
		}
	}
	var nistLvl *int
	if v, ok := ap["nistQuantumSecurityLevel"].(float64); ok {
		iv := int(v)
		nistLvl = &iv
	}
	return &resolvedCBOMRef{
		name:      strField(target, "name"),
		curve:     fallbackStr(strField(ap, "ellipticCurve"), strField(ap, "curve")),
		family:    strField(ap, "algorithmFamily"),
		oid:       strField(cp, "oid"),
		primitive: strField(ap, "primitive"),
		nistLvl:   nistLvl,
	}
}

func classifyCBOMPosture(name, family, curve, primitive, oid string, nistLvl *int) string {
	hay := strings.ToUpper(name + " " + family + " " + curve)
	if (nistLvl != nil && *nistLvl >= 1) ||
		pqOIDSet[oid] ||
		strings.Contains(hay, "ML-KEM") || strings.Contains(hay, "MLKEM") ||
		strings.Contains(hay, "ML-DSA") || strings.Contains(hay, "MLDSA") ||
		strings.Contains(hay, "SLH-DSA") || strings.Contains(hay, "KYBER") ||
		strings.Contains(hay, "DILITHIUM") || strings.Contains(hay, "SNTRUP") ||
		strings.Contains(hay, "FRODO") || strings.Contains(hay, "FALCON") {
		return "pq"
	}
	if (nistLvl != nil && *nistLvl == 0) ||
		isClassicalCBOMOID(oid) ||
		classicalWordRe.MatchString(hay) ||
		classicalCurveRe.MatchString(hay) ||
		((primitive == "key-agree" || primitive == "pke") && strings.Contains(hay, "EC")) {
		return "classical"
	}
	return "unknown"
}

func isClassicalCBOMOID(oid string) bool {
	if oid == "" {
		return false
	}
	for _, p := range classicalOIDPrefixes {
		if oid == p || strings.HasPrefix(oid, p) {
			return true
		}
	}
	return false
}

func isP256Text(s string) bool {
	up := strings.ToUpper(s)
	return strings.Contains(up, "P-256") || strings.Contains(up, "SECP256R1") || strings.Contains(up, "PRIME256V1")
}

func extractCBOMOccurrences(c map[string]any) (string, []string) {
	ev := mapField(c, "evidence")
	occs := sliceOfMaps(ev["occurrences"])
	if len(occs) == 0 {
		return "", nil
	}
	var out []string
	limit := len(occs)
	if limit > 5 {
		limit = 5
	}
	primary := ""
	for i, o := range occs[:limit] {
		loc := clampGoStr(strField(o, "location"), 180)
		if loc == "" {
			continue
		}
		lineStr := ""
		if ln, ok := o["line"].(float64); ok && ln > 0 {
			lineStr = fmt.Sprintf(":%d", int(ln))
		}
		if i == 0 {
			primary = loc + lineStr
		}
		ctxStr := clampGoStr(strField(o, "additionalContext"), 100)
		if ctxStr != "" {
			out = append(out, fmt.Sprintf("%s%s (%s)", loc, lineStr, ctxStr))
		} else {
			out = append(out, loc+lineStr)
		}
	}
	if len(occs) > 5 {
		out = append(out, fmt.Sprintf("+%d more", len(occs)-5))
	}
	return primary, out
}

func mapField(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func sliceOfMaps(v any) []map[string]any {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func propVal(props []map[string]any, name string) string {
	for _, p := range props {
		if strField(p, "name") == name {
			return strField(p, "value")
		}
	}
	return ""
}

func fallbackStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func clampGoStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
