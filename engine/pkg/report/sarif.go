package report

import (
	"fmt"
	"strings"
)

// BuildSARIF210 generates a SARIF 2.1.0 log compatible with GitHub Code Scanning and CI security gates.
// Output strictly preserves already-applied redaction and never overclaims compliance.
func BuildSARIF210(r *HostAuditReport) map[string]any {
	if r == nil {
		return map[string]any{}
	}

	rulesByID := make(map[string]map[string]any)
	ruleOrder := make([]string, 0)
	results := make([]map[string]any, 0, len(r.Findings))

	for _, f := range r.Findings {
		ruleID := sarifRuleID(f)
		if _, exists := rulesByID[ruleID]; !exists {
			ruleOrder = append(ruleOrder, ruleID)
			rulesByID[ruleID] = map[string]any{
				"id":   ruleID,
				"name": sarifRuleName(f),
				"shortDescription": map[string]any{
					"text": fmt.Sprintf("%s (%s)", f.Category, f.EvidenceState),
				},
				"fullDescription": map[string]any{
					"text": f.Limitations,
				},
				"help": map[string]any{
					"text": f.Remediation,
				},
				"properties": map[string]any{
					"tags": []string{"cryptography", "pqc", "tls", strings.ToLower(strings.ReplaceAll(f.Category, " ", "-"))},
				},
			}
		}

		level, kind := sarifLevelAndKind(f)
		uri := strings.TrimSpace(f.Source)
		if uri == "" || uri == "N/A" {
			uri = f.ID
		}
		// Keep SARIF artifactLocation URI normalized and safe (POSIX forward slashes)
		uri = strings.ReplaceAll(uri, "\\", "/")
		uri = strings.TrimLeft(uri, "/")
		if uri == "" {
			uri = f.ID
		}

		msg := f.Summary
		if f.EvidenceDetail != "" {
			msg = fmt.Sprintf("%s [evidence: %s]", f.Summary, f.EvidenceDetail)
		}

		props := map[string]any{
			"findingId":     f.ID,
			"category":      f.Category,
			"evidenceState": f.EvidenceState,
			"evidenceKind":  f.EvidenceKind,
			"confidence":    f.Confidence,
			"algorithms":    f.AlgorithmsFound,
		}
		if f.EvidenceModel != nil {
			props["capabilityStatus"] = f.EvidenceModel.Capability.Status
			props["activationStatus"] = f.EvidenceModel.Activation.Status
			props["verificationStatus"] = f.EvidenceModel.Verification.Status
			props["policyResult"] = f.EvidenceModel.PolicyResult
		}

		results = append(results, map[string]any{
			"ruleId": ruleID,
			"level":  level,
			"kind":   kind,
			"message": map[string]any{
				"text": msg,
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{
							"uri": uri,
						},
					},
				},
			},
			"partialFingerprints": map[string]any{
				"updatetlsFindingId/v1": f.ID,
			},
			"properties": props,
		})
	}

	rules := make([]map[string]any, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rules = append(rules, rulesByID[id])
	}

	runProps := map[string]any{
		"schema":        r.Schema,
		"hostname":      r.Hostname,
		"os":            r.OS,
		"arch":          r.Arch,
		"redactionMode": r.RedactionMode,
		"scannedAt":     r.ScannedAt,
	}
	if r.EvaluatedPolicy != "" {
		runProps["evaluatedPolicy"] = r.EvaluatedPolicy
	}
	if r.AssetIdentity != nil {
		runProps["assetId"] = r.AssetIdentity.AssetID
	}

	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "UpdateTLS",
						"version":        r.ProbeVersion,
						"informationUri": "https://updatetls.com",
						"rules":          rules,
					},
				},
				"results":    results,
				"properties": runProps,
			},
		},
	}
}

func sarifRuleID(f AuditFinding) string {
	cat := strings.ToLower(strings.TrimSpace(f.Category))
	var sb strings.Builder
	for _, r := range cat {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('-')
		}
	}
	slug := strings.Trim(sb.String(), "-")
	if slug == "" {
		slug = "crypto"
	}
	return fmt.Sprintf("updatetls/%s/%s", slug, f.EvidenceState)
}

func sarifRuleName(f AuditFinding) string {
	parts := strings.Fields(f.Category + " " + strings.ReplaceAll(f.EvidenceState, "_", " "))
	var out strings.Builder
	for _, p := range parts {
		runes := []rune(p)
		if len(runes) == 0 {
			continue
		}
		out.WriteString(strings.ToUpper(string(runes[0])))
		if len(runes) > 1 {
			out.WriteString(strings.ToLower(string(runes[1:])))
		}
	}
	if out.Len() == 0 {
		return "UpdateTLSFinding"
	}
	return out.String()
}

func sarifLevelAndKind(f AuditFinding) (level string, kind string) {
	if f.EvidenceModel != nil {
		if f.EvidenceModel.PolicyResult == "non_compliant" {
			return "error", "fail"
		}
		if f.EvidenceModel.PolicyResult == "compliant" {
			return "note", "pass"
		}
	}
	// Without an explicitly evaluated policy passing, never emit SARIF kind="pass" (Codex P2-7).
	switch f.EvidenceState {
	case "classical_only":
		return "warning", "fail"
	case "observed_live", "configured", "capable":
		return "note", "informational"
	default:
		return "note", "review"
	}
}
