package report

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// AlgMeta describes a reviewed cryptographic algorithm entry aligned with CycloneDX 1.6 cryptoProperties.
// HasNISTLevel distinguishes "level 0 (no NIST PQ category met)" from "omitted/unknown" (e.g. hybrids or sntrup761).
type AlgMeta struct {
	CanonicalName string
	BomRef        string
	Primitive     string   // CycloneDX 1.6 enum: "kem" | "key-agree" | "signature" | "combiner" | "unknown"
	HasNISTLevel  bool
	NISTLevel     int
	Constituents  []string // canonical keys of constituent algorithms for hybrid combiners
	Note          string
}

var reviewedRegistry = map[string]AlgMeta{
	"ML-KEM-512": {
		CanonicalName: "ML-KEM-512",
		BomRef:        "crypto-ml-kem-512",
		Primitive:     "kem",
		HasNISTLevel:  true,
		NISTLevel:     1,
	},
	"ML-KEM-768": {
		CanonicalName: "ML-KEM-768",
		BomRef:        "crypto-ml-kem-768",
		Primitive:     "kem",
		HasNISTLevel:  true,
		NISTLevel:     3,
	},
	"ML-KEM-1024": {
		CanonicalName: "ML-KEM-1024",
		BomRef:        "crypto-ml-kem-1024",
		Primitive:     "kem",
		HasNISTLevel:  true,
		NISTLevel:     5,
	},
	"X25519": {
		CanonicalName: "X25519",
		BomRef:        "crypto-x25519",
		Primitive:     "key-agree",
		HasNISTLevel:  true,
		NISTLevel:     0,
	},
	"SECP256R1": {
		CanonicalName: "secp256r1",
		BomRef:        "crypto-secp256r1",
		Primitive:     "key-agree",
		HasNISTLevel:  true,
		NISTLevel:     0,
	},
	"SECP384R1": {
		CanonicalName: "secp384r1",
		BomRef:        "crypto-secp384r1",
		Primitive:     "key-agree",
		HasNISTLevel:  true,
		NISTLevel:     0,
	},
	"SECP521R1": {
		CanonicalName: "secp521r1",
		BomRef:        "crypto-secp521r1",
		Primitive:     "key-agree",
		HasNISTLevel:  true,
		NISTLevel:     0,
	},
	"X25519MLKEM768": {
		CanonicalName: "X25519MLKEM768",
		BomRef:        "crypto-x25519mlkem768",
		Primitive:     "combiner",
		HasNISTLevel:  false, // Hybrid construction: category belongs to ML-KEM-768 constituent
		Constituents:  []string{"X25519", "ML-KEM-768"},
		Note:          "Hybrid TLS 1.3 key exchange combining X25519 and FIPS 203 ML-KEM-768",
	},
	"SECP256R1MLKEM768": {
		CanonicalName: "SecP256r1MLKEM768",
		BomRef:        "crypto-secp256r1mlkem768",
		Primitive:     "combiner",
		HasNISTLevel:  false,
		Constituents:  []string{"SECP256R1", "ML-KEM-768"},
		Note:          "Hybrid TLS 1.3 key exchange combining secp256r1 and FIPS 203 ML-KEM-768",
	},
	"SECP384R1MLKEM1024": {
		CanonicalName: "SecP384r1MLKEM1024",
		BomRef:        "crypto-secp384r1mlkem1024",
		Primitive:     "combiner",
		HasNISTLevel:  false,
		Constituents:  []string{"SECP384R1", "ML-KEM-1024"},
		Note:          "Hybrid TLS 1.3 key exchange combining secp384r1 and FIPS 203 ML-KEM-1024",
	},
	"MLKEM768X25519-SHA256": {
		CanonicalName: "mlkem768x25519-sha256",
		BomRef:        "crypto-mlkem768x25519-sha256",
		Primitive:     "combiner",
		HasNISTLevel:  false,
		Constituents:  []string{"X25519", "ML-KEM-768"},
		Note:          "OpenSSH hybrid key exchange combining X25519 and FIPS 203 ML-KEM-768 with SHA-256",
	},
	"SNTRUP761X25519-SHA512": {
		CanonicalName: "sntrup761x25519-sha512",
		BomRef:        "crypto-sntrup761x25519-sha512",
		Primitive:     "combiner",
		HasNISTLevel:  false, // NTRU Prime is not a NIST FIPS category
		Constituents:  []string{"X25519"},
		Note:          "OpenSSH interim hybrid key exchange combining X25519 and Streamlined NTRU Prime 761 (non-NIST)",
	},
	"ML-DSA-44": {
		CanonicalName: "ML-DSA-44",
		BomRef:        "crypto-ml-dsa-44",
		Primitive:     "signature",
		HasNISTLevel:  true,
		NISTLevel:     2,
	},
	"ML-DSA-65": {
		CanonicalName: "ML-DSA-65",
		BomRef:        "crypto-ml-dsa-65",
		Primitive:     "signature",
		HasNISTLevel:  true,
		NISTLevel:     3,
	},
	"ML-DSA-87": {
		CanonicalName: "ML-DSA-87",
		BomRef:        "crypto-ml-dsa-87",
		Primitive:     "signature",
		HasNISTLevel:  true,
		NISTLevel:     5,
	},
	"CURVE25519-SHA256": {
		CanonicalName: "curve25519-sha256",
		BomRef:        "crypto-curve25519-sha256",
		Primitive:     "key-agree",
		HasNISTLevel:  true,
		NISTLevel:     0,
	},
}

func lookupAlgorithm(raw string) AlgMeta {
	clean := strings.TrimSpace(raw)
	up := strings.ToUpper(clean)

	// Normalize common aliases to canonical registry keys
	switch up {
	case "P-256", "PRIME256V1", "SECP256R1 (P-256)":
		up = "SECP256R1"
	case "P-384", "SECP384R1 (P-384)":
		up = "SECP384R1"
	case "P-521", "SECP521R1 (P-521)":
		up = "SECP521R1"
	case "SNTRUP761X25519-SHA512@OPENSSH.COM":
		up = "SNTRUP761X25519-SHA512"
	case "CURVE25519-SHA256@LIBSSH.ORG":
		up = "CURVE25519-SHA256"
	case "ML-KEM":
		// Generic family mention without parameter set: do NOT guess level 3!
		return AlgMeta{
			CanonicalName: "ML-KEM (parameter set unspecified)",
			BomRef:        "crypto-ml-kem-unspecified",
			Primitive:     "kem",
			HasNISTLevel:  false,
		}
	}

	if meta, ok := reviewedRegistry[up]; ok {
		return meta
	}

	// Unknown algorithm: honest primitive="unknown", omit nistQuantumSecurityLevel, and append short hash to prevent bom-ref collisions (Pi P2-22)
	sanitized := strings.NewReplacer(" ", "-", "/", "-", "(", "", ")", "", "@", "-", ":", "-").Replace(strings.ToLower(clean))
	h := sha256.Sum256([]byte(clean))
	return AlgMeta{
		CanonicalName: clean,
		BomRef:        "crypto-unknown-" + sanitized + "-" + hex.EncodeToString(h[:3]),
		Primitive:     "unknown",
		HasNISTLevel:  false,
	}
}

// NewUUIDv4 generates a cryptographically random RFC 4122 UUIDv4 and fails closed on RNG errors.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("crypto/rand failed generating CBOM serialNumber: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// BuildCycloneDX16CBOM builds a schema-compliant, semantically honest CycloneDX 1.6 CBOM
// using the reviewed algorithm registry and deduplicated component/dependency graphs.
func BuildCycloneDX16CBOM(r *HostAuditReport) (map[string]any, error) {
	uuid, err := NewUUIDv4()
	if err != nil {
		return nil, err
	}

	components := make([]map[string]any, 0, len(r.Findings)*2)
	depMap := make(map[string]map[string]bool)
	seenSvcRefs := make(map[string]int)
	addedCrypto := make(map[string]bool)

	addDep := func(fromRef, toRef string) {
		if depMap[fromRef] == nil {
			depMap[fromRef] = make(map[string]bool)
		}
		if toRef != "" && toRef != fromRef {
			depMap[fromRef][toRef] = true
		}
	}

	var ensureCryptoAsset func(meta AlgMeta) string
	ensureCryptoAsset = func(meta AlgMeta) string {
		if !addedCrypto[meta.BomRef] {
			addedCrypto[meta.BomRef] = true
			algProps := map[string]any{
				"primitive":            meta.Primitive,
				"executionEnvironment": "software-plain-ram",
			}
			if meta.HasNISTLevel {
				algProps["nistQuantumSecurityLevel"] = meta.NISTLevel
			}
			comp := map[string]any{
				"type":    "cryptographic-asset",
				"bom-ref": meta.BomRef,
				"name":    meta.CanonicalName,
				"cryptoProperties": map[string]any{
					"assetType":           "algorithm",
					"algorithmProperties": algProps,
				},
			}
			if meta.Note != "" {
				comp["description"] = meta.Note
			}
			components = append(components, comp)

			for _, cKey := range meta.Constituents {
				if cMeta, ok := reviewedRegistry[cKey]; ok {
					cRef := ensureCryptoAsset(cMeta)
					addDep(meta.BomRef, cRef)
				}
			}
		}
		return meta.BomRef
	}

	for _, f := range r.Findings {
		baseRef := "svc-" + strings.NewReplacer(" ", "-", "/", "-", ":", "-").Replace(strings.ToLower(f.ID))
		seenSvcRefs[baseRef]++
		svcRef := baseRef
		if seenSvcRefs[baseRef] > 1 {
			svcRef = fmt.Sprintf("%s-%d", baseRef, seenSvcRefs[baseRef])
		}

		kind := f.EvidenceKind
		if kind == "" {
			kind = "unknown"
		}
		props := []map[string]string{
			{"name": "updatetls:evidence_state", "value": f.EvidenceState},
			{"name": "updatetls:evidence_kind", "value": kind},
			{"name": "updatetls:method", "value": f.Method},
			{"name": "updatetls:confidence", "value": f.Confidence},
		}
		if f.CertVerifyStatus != "" {
			props = append(props, map[string]string{"name": "updatetls:cert_verify_status", "value": f.CertVerifyStatus})
		}

		components = append(components, map[string]any{
			"type":       "application",
			"bom-ref":    svcRef,
			"name":       f.Name,
			"version":    f.Version,
			"properties": props,
		})
		if depMap[svcRef] == nil {
			depMap[svcRef] = make(map[string]bool)
		}

		for _, rawAlg := range f.AlgorithmsFound {
			cleanAlg := strings.TrimSpace(rawAlg)
			if cleanAlg == "" || strings.HasPrefix(cleanAlg, "TLSv") {
				continue
			}
			meta := lookupAlgorithm(cleanAlg)
			algRef := ensureCryptoAsset(meta)
			addDep(svcRef, algRef)
		}
	}

	// Build deterministic sorted dependencies list
	refs := make([]string, 0, len(depMap))
	for ref := range depMap {
		refs = append(refs, ref)
	}
	sort.Strings(refs)

	dependencies := make([]map[string]any, 0, len(refs))
	for _, ref := range refs {
		targets := make([]string, 0, len(depMap[ref]))
		for t := range depMap[ref] {
			targets = append(targets, t)
		}
		sort.Strings(targets)
		dependencies = append(dependencies, map[string]any{
			"ref":       ref,
			"dependsOn": targets,
		})
	}

	return map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + uuid,
		"version":      1,
		"metadata": map[string]any{
			"timestamp": r.ScannedAt,
			"tools": map[string]any{
				"components": []map[string]any{
					{"type": "application", "name": "updatetls", "version": r.ProbeVersion},
				},
			},
			"component": map[string]any{
				"type":    "operating-system",
				"name":    r.Hostname,
				"version": r.OS,
			},
		},
		"components":   components,
		"dependencies": dependencies,
	}, nil
}
