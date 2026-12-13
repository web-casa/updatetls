package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// DiffExitCode constants matching the CLI contract (Codex P0-4):
// 0 = unchanged, 1 = changed, 2 = usage/read/schema error, 3 = comparison incomplete/incomparable.
const (
	DiffExitUnchanged    = 0
	DiffExitChanged      = 1
	DiffExitError        = 2
	DiffExitIncomparable = 3
)

// DiffEntry captures a state change, addition, or removal for a single finding ID.
type DiffEntry struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Direction    string `json:"direction"` // "improved" | "regressed" | "changed" | "added" | "removed"
	BeforeState  string `json:"beforeState,omitempty"`
	BeforeLabel  string `json:"beforeLabel,omitempty"`
	AfterState   string `json:"afterState,omitempty"`
	AfterLabel   string `json:"afterLabel,omitempty"`
	BeforeDetail string `json:"beforeDetail,omitempty"`
	AfterDetail  string `json:"afterDetail,omitempty"`
}

// DiffResult summarizes an offline before/after report comparison, explicitly separating
// genuine security improvements/regressions from evidence strengthening (e.g. capable -> observed_live).
type DiffResult struct {
	Comparable            bool        `json:"comparable"`
	IncomparabilityReason []string    `json:"incomparabilityReasons,omitempty"`
	Warnings              []string    `json:"warnings,omitempty"`
	BeforeHostname        string      `json:"beforeHostname"`
	AfterHostname         string      `json:"afterHostname"`
	BeforeAssetID         string      `json:"beforeAssetId,omitempty"`
	AfterAssetID          string      `json:"afterAssetId,omitempty"`
	BeforeScannedAt       string      `json:"beforeScannedAt"`
	AfterScannedAt        string      `json:"afterScannedAt"`
	BeforeRulesVersion    string      `json:"beforeRulesVersion,omitempty"`
	AfterRulesVersion     string      `json:"afterRulesVersion,omitempty"`
	Improved              []DiffEntry `json:"improved"`
	Regressed             []DiffEntry `json:"regressed"`
	EvidenceStrengthened  []DiffEntry `json:"evidenceStrengthened"`
	ChangedOther          []DiffEntry `json:"changedOther"`
	Added                 []DiffEntry `json:"added"`
	Removed               []DiffEntry `json:"removed"`
	UnchangedCount        int         `json:"unchangedCount"`
	ExitCode              int         `json:"exitCode"`
}

// effectiveRank orders known PQC evidence states strictly without ranking "unknown" above "classical_only".
// "unknown" is handled explicitly by classifyTransition so broken/unreachable endpoints never appear as improvements!
func effectiveRank(state, kind string) (int, bool) {
	if state == "unknown" {
		return 0, false
	}
	switch state {
	case "observed_live":
		return 5, true
	case "configured":
		return 4, true
	case "capable":
		return 3, true
	case "classical_only":
		if kind == "refused_tls" {
			return 1, true // plaintext / TLS refused < classical TLS negotiated
		}
		return 2, true
	default:
		return 0, false
	}
}

func sortedAlgsKey(algs []string) string {
	if len(algs) == 0 {
		return ""
	}
	cp := append([]string(nil), algs...)
	sort.Strings(cp)
	return strings.Join(cp, ",")
}

const MaxReportFileBytes = 5 * 1024 * 1024

// LoadReportFile reads and validates an updatetls.audit.v1 JSON report from disk using a strict 5 MiB LimitReader.
func LoadReportFile(path string) (*HostAuditReport, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("report file %s is not a regular file", path)
	}

	b, err := io.ReadAll(io.LimitReader(f, MaxReportFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxReportFileBytes {
		return nil, fmt.Errorf("report file %s exceeds 5 MiB limit", path)
	}
	var rep HostAuditReport
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, fmt.Errorf("invalid JSON in %s: %w", path, err)
	}
	if rep.Schema != AuditSchemaVersion {
		return nil, fmt.Errorf("unsupported schema %q in %s (expected %q)", rep.Schema, path, AuditSchemaVersion)
	}
	if strings.TrimSpace(rep.Hostname) == "" {
		return nil, fmt.Errorf("missing hostname in %s", path)
	}
	return &rep, nil
}

// DiffReports compares two HostAuditReport snapshots, strictly separating improvements,
// regressions, neutral/algorithm changes, additions, removals, and incomparability conditions.
func DiffReports(before, after *HostAuditReport) *DiffResult {
	res := &DiffResult{
		Comparable:           true,
		Improved:             []DiffEntry{},
		Regressed:            []DiffEntry{},
		EvidenceStrengthened: []DiffEntry{},
		ChangedOther:         []DiffEntry{},
		Added:                []DiffEntry{},
		Removed:              []DiffEntry{},
	}
	if before == nil || after == nil {
		res.Comparable = false
		res.IncomparabilityReason = append(res.IncomparabilityReason, "before or after report is nil")
		res.ExitCode = DiffExitIncomparable
		return res
	}
	res.BeforeHostname = before.Hostname
	res.AfterHostname = after.Hostname
	res.BeforeScannedAt = before.ScannedAt
	res.AfterScannedAt = after.ScannedAt
	res.BeforeRulesVersion = before.RulesVersion
	res.AfterRulesVersion = after.RulesVersion
	if before.AssetIdentity != nil {
		res.BeforeAssetID = before.AssetIdentity.AssetID
	}
	if after.AssetIdentity != nil {
		res.AfterAssetID = after.AssetIdentity.AssetID
	}
	// Prevent comparing two DIFFERENT redacted hosts that both carry "[REDACTED-HOST]"!
	if res.BeforeAssetID != "" && res.AfterAssetID != "" && res.BeforeAssetID != res.AfterAssetID {
		res.Comparable = false
		res.IncomparabilityReason = append(res.IncomparabilityReason,
			fmt.Sprintf("mismatched host assetId: before=%q vs after=%q (reports originate from different hosts)", res.BeforeAssetID, res.AfterAssetID))
	} else if before.Hostname == "[REDACTED-HOST]" && after.Hostname == "[REDACTED-HOST]" && (res.BeforeAssetID == "" || res.AfterAssetID == "") {
		res.Warnings = append(res.Warnings, "both reports are redacted without assetIdentity.assetId (pre-v2.6 report); cannot cryptographically confirm both snapshots came from the same host.")
	}
	if before.RulesVersion != after.RulesVersion && (before.RulesVersion != "" || after.RulesVersion != "") {
		res.Warnings = append(res.Warnings, fmt.Sprintf("rulesVersion changed between snapshots (before=%q vs after=%q); some label or classification changes may reflect updated detection rules rather than host changes.", before.RulesVersion, after.RulesVersion))
	}
	if !sameImportedSourceSet(before.ImportedSources, after.ImportedSources) {
		res.Warnings = append(res.Warnings, fmt.Sprintf("external imported CBOM source scope differs (before=%d source(s) vs after=%d source(s)); added/removed external CBOM findings may reflect different assessed sources rather than asset changes.", len(before.ImportedSources), len(after.ImportedSources)))
	}

	if before.Schema != after.Schema || (before.Schema != "" && before.Schema != AuditSchemaVersion) {
		res.Comparable = false
		res.IncomparabilityReason = append(res.IncomparabilityReason,
			fmt.Sprintf("incompatible schema versions: before=%q vs after=%q", before.Schema, after.Schema))
	}

	bRedact := before.RedactionMode
	if bRedact == "" {
		bRedact = "none"
	}
	aRedact := after.RedactionMode
	if aRedact == "" {
		aRedact = "none"
	}
	if bRedact != aRedact {
		res.Comparable = false
		res.IncomparabilityReason = append(res.IncomparabilityReason,
			fmt.Sprintf("mismatched redactionMode: before=%q vs after=%q", bRedact, aRedact))
	}
	if before.ClientProfile != "" && after.ClientProfile != "" && before.ClientProfile != after.ClientProfile {
		res.Comparable = false
		res.IncomparabilityReason = append(res.IncomparabilityReason,
			fmt.Sprintf("mismatched clientProfile: before=%q vs after=%q", before.ClientProfile, after.ClientProfile))
	}

	// Build stable ID maps and detect duplicate IDs
	beforeMap := make(map[string]AuditFinding, len(before.Findings))
	for _, f := range before.Findings {
		if _, dup := beforeMap[f.ID]; dup {
			res.Comparable = false
			res.IncomparabilityReason = append(res.IncomparabilityReason, "duplicate finding ID in before report: "+f.ID)
			continue
		}
		beforeMap[f.ID] = f
	}
	afterMap := make(map[string]AuditFinding, len(after.Findings))
	for _, f := range after.Findings {
		if _, dup := afterMap[f.ID]; dup {
			res.Comparable = false
			res.IncomparabilityReason = append(res.IncomparabilityReason, "duplicate finding ID in after report: "+f.ID)
			continue
		}
		afterMap[f.ID] = f
	}

	// Deterministic ID order
	allIDsMap := make(map[string]bool)
	for id := range beforeMap {
		allIDsMap[id] = true
	}
	for id := range afterMap {
		allIDsMap[id] = true
	}
	allIDs := make([]string, 0, len(allIDsMap))
	for id := range allIDsMap {
		allIDs = append(allIDs, id)
	}
	sort.Strings(allIDs)

	for _, id := range allIDs {
		bItem, inBefore := beforeMap[id]
		aItem, inAfter := afterMap[id]
		switch {
		case !inBefore && inAfter:
			res.Added = append(res.Added, DiffEntry{
				ID:          id,
				Name:        aItem.Name,
				Direction:   "added",
				AfterState:  aItem.EvidenceState,
				AfterLabel:  aItem.EvidenceLabel,
				AfterDetail: aItem.EvidenceDetail,
			})
		case inBefore && !inAfter:
			res.Removed = append(res.Removed, DiffEntry{
				ID:           id,
				Name:         bItem.Name,
				Direction:    "removed",
				BeforeState:  bItem.EvidenceState,
				BeforeLabel:  bItem.EvidenceLabel,
				BeforeDetail: bItem.EvidenceDetail,
			})
		default:
			sameState := bItem.EvidenceState == aItem.EvidenceState &&
				bItem.EvidenceKind == aItem.EvidenceKind &&
				bItem.EvidenceLabel == aItem.EvidenceLabel &&
				bItem.CertVerifyStatus == aItem.CertVerifyStatus &&
				sortedAlgsKey(bItem.AlgorithmsFound) == sortedAlgsKey(aItem.AlgorithmsFound)
			if sameState {
				res.UnchangedCount++
				continue
			}
			bRank, bKnown := effectiveRank(bItem.EvidenceState, bItem.EvidenceKind)
			aRank, aKnown := effectiveRank(aItem.EvidenceState, aItem.EvidenceKind)
			entry := DiffEntry{
				ID:           id,
				Name:         aItem.Name,
				BeforeState:  bItem.EvidenceState,
				BeforeLabel:  bItem.EvidenceLabel,
				AfterState:   aItem.EvidenceState,
				AfterLabel:   aItem.EvidenceLabel,
				BeforeDetail: bItem.EvidenceDetail,
				AfterDetail:  aItem.EvidenceDetail,
			}
			switch {
			case bKnown && !aKnown:
				// Lost visibility / endpoint became unreachable/unknown -> never an improvement!
				entry.Direction = "regressed"
				res.Regressed = append(res.Regressed, entry)
			case !bKnown && aKnown:
				if aRank >= 3 { // unknown -> capable/configured/observed_live: gained verification evidence!
					entry.Direction = "evidence_strengthened"
					res.EvidenceStrengthened = append(res.EvidenceStrengthened, entry)
				} else { // unknown -> classical_only/plaintext: newly observed classical posture
					entry.Direction = "changed"
					res.ChangedOther = append(res.ChangedOther, entry)
				}
			case bKnown && aKnown && bRank <= 2 && aRank >= 3:
				// Genuine security upgrade: classical_only/refused_tls -> capable/configured/observed_live PQC!
				entry.Direction = "improved"
				res.Improved = append(res.Improved, entry)
			case bKnown && aKnown && bRank >= 3 && aRank > bRank:
				// Stronger proof of an already capable/configured PQC component (e.g. capable -> observed_live)
				// Classify honestly as evidence_strengthened rather than claiming a software security upgrade!
				entry.Direction = "evidence_strengthened"
				res.EvidenceStrengthened = append(res.EvidenceStrengthened, entry)
			case bKnown && aKnown && aRank <= 2 && bRank >= 3:
				// Genuine security regression: PQC -> classical_only/plaintext
				entry.Direction = "regressed"
				res.Regressed = append(res.Regressed, entry)
			case bKnown && aKnown && aRank < bRank:
				// Lower rank within classical (e.g. classical TLS -> refused_tls) is a regression;
				// lowering only evidence tier (observed_live -> configured) is a neutral scope/evidence change.
				if bRank <= 2 {
					entry.Direction = "regressed"
					res.Regressed = append(res.Regressed, entry)
				} else {
					entry.Direction = "changed"
					res.ChangedOther = append(res.ChangedOther, entry)
				}
			default:
				// Same rank, but algorithm, label, or certVerifyStatus changed (Pi P1-5)
				entry.Direction = "changed"
				res.ChangedOther = append(res.ChangedOther, entry)
			}
		}
	}

	if !res.Comparable {
		res.ExitCode = DiffExitIncomparable
	} else if len(res.Improved) > 0 || len(res.Regressed) > 0 || len(res.EvidenceStrengthened) > 0 || len(res.ChangedOther) > 0 || len(res.Added) > 0 || len(res.Removed) > 0 {
		res.ExitCode = DiffExitChanged
	} else {
		res.ExitCode = DiffExitUnchanged
	}
	return res
}

// FormatDiffText renders a clear terminal diff separating improvements, regressions, evidence strengthening, additions, and removals.
func FormatDiffText(d *DiffResult) string {
	var sb strings.Builder
	s := func(v string, max int) string { return SanitizeTerm(v, max) }
	fmt.Fprintf(&sb, "UpdateTLS Offline Diff: %s (%s) -> %s (%s)\n",
		s(d.BeforeHostname, 128), s(d.BeforeScannedAt, 48), s(d.AfterHostname, 128), s(d.AfterScannedAt, 48))
	if !d.Comparable {
		sb.WriteString("STATUS: INCOMPARABLE (exit 3)\n")
		for _, r := range d.IncomparabilityReason {
			fmt.Fprintf(&sb, "  ! %s\n", s(r, 256))
		}
	}
	fmt.Fprintf(&sb, "Summary: %d improved · %d regressed · %d evidence strengthened · %d added · %d removed · %d other · %d unchanged\n",
		len(d.Improved), len(d.Regressed), len(d.EvidenceStrengthened), len(d.Added), len(d.Removed), len(d.ChangedOther), d.UnchangedCount)

	for _, e := range d.Improved {
		fmt.Fprintf(&sb, "  [+] IMPROVED  [%s] %s: %s -> %s\n", s(e.ID, 96), s(e.Name, 160), s(e.BeforeLabel, 128), s(e.AfterLabel, 128))
	}
	for _, e := range d.EvidenceStrengthened {
		fmt.Fprintf(&sb, "  [^] EVIDENCE  [%s] %s: %s -> %s\n", s(e.ID, 96), s(e.Name, 160), s(e.BeforeLabel, 128), s(e.AfterLabel, 128))
	}
	for _, e := range d.Regressed {
		fmt.Fprintf(&sb, "  [!] REGRESSED [%s] %s: %s -> %s\n", s(e.ID, 96), s(e.Name, 160), s(e.BeforeLabel, 128), s(e.AfterLabel, 128))
	}
	for _, e := range d.ChangedOther {
		fmt.Fprintf(&sb, "  [~] CHANGED   [%s] %s: %s -> %s\n", s(e.ID, 96), s(e.Name, 160), s(e.BeforeLabel, 128), s(e.AfterLabel, 128))
	}
	for _, e := range d.Added {
		fmt.Fprintf(&sb, "  [*] ADDED     [%s] %s: %s\n", s(e.ID, 96), s(e.Name, 160), s(e.AfterLabel, 128))
	}
	for _, e := range d.Removed {
		fmt.Fprintf(&sb, "  [-] REMOVED   [%s] %s: %s\n", s(e.ID, 96), s(e.Name, 160), s(e.BeforeLabel, 128))
	}
	return sb.String()
}

func sameImportedSourceSet(a, b []ImportedCBOMSource) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	setA := make(map[string]struct{}, len(a))
	for _, s := range a {
		setA[s.SourceID] = struct{}{}
	}
	setB := make(map[string]struct{}, len(b))
	for _, s := range b {
		setB[s.SourceID] = struct{}{}
	}
	if len(setA) != len(setB) {
		return false
	}
	for k := range setA {
		if _, ok := setB[k]; !ok {
			return false
		}
	}
	return true
}
