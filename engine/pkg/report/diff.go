package report

import (
	"encoding/json"
	"fmt"
	"os"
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

// DiffResult summarizes an offline before/after report comparison.
type DiffResult struct {
	Comparable            bool        `json:"comparable"`
	IncomparabilityReason []string    `json:"incomparabilityReasons,omitempty"`
	BeforeHostname        string      `json:"beforeHostname"`
	AfterHostname         string      `json:"afterHostname"`
	BeforeScannedAt       string      `json:"beforeScannedAt"`
	AfterScannedAt        string      `json:"afterScannedAt"`
	Improved              []DiffEntry `json:"improved"`
	Regressed             []DiffEntry `json:"regressed"`
	ChangedOther          []DiffEntry `json:"changedOther"`
	Added                 []DiffEntry `json:"added"`
	Removed               []DiffEntry `json:"removed"`
	UnchangedCount        int         `json:"unchangedCount"`
	ExitCode              int         `json:"exitCode"`
}

func stateRank(state string) int {
	switch state {
	case "observed_live":
		return 4
	case "configured":
		return 3
	case "capable":
		return 2
	case "unknown":
		return 1
	case "classical_only":
		return 0
	default:
		return 1
	}
}

// LoadReportFile reads and validates an updatetls.audit.v1 JSON report from disk (bounded to 5 MiB).
func LoadReportFile(path string) (*HostAuditReport, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > 5*1024*1024 {
		return nil, fmt.Errorf("report file %s exceeds 5 MiB limit", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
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
// regressions, additions, removals, and incomparability conditions.
func DiffReports(before, after *HostAuditReport) *DiffResult {
	res := &DiffResult{
		Comparable:      true,
		BeforeHostname:  before.Hostname,
		AfterHostname:   after.Hostname,
		BeforeScannedAt: before.ScannedAt,
		AfterScannedAt:  after.ScannedAt,
		Improved:        []DiffEntry{},
		Regressed:       []DiffEntry{},
		ChangedOther:    []DiffEntry{},
		Added:           []DiffEntry{},
		Removed:         []DiffEntry{},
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
			if bItem.EvidenceState == aItem.EvidenceState && bItem.EvidenceKind == aItem.EvidenceKind {
				res.UnchangedCount++
				continue
			}
			bRank := stateRank(bItem.EvidenceState)
			aRank := stateRank(aItem.EvidenceState)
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
			if aRank > bRank {
				entry.Direction = "improved"
				res.Improved = append(res.Improved, entry)
			} else if aRank < bRank {
				entry.Direction = "regressed"
				res.Regressed = append(res.Regressed, entry)
			} else {
				entry.Direction = "changed"
				res.ChangedOther = append(res.ChangedOther, entry)
			}
		}
	}

	if !res.Comparable {
		res.ExitCode = DiffExitIncomparable
	} else if len(res.Improved) > 0 || len(res.Regressed) > 0 || len(res.ChangedOther) > 0 || len(res.Added) > 0 || len(res.Removed) > 0 {
		res.ExitCode = DiffExitChanged
	} else {
		res.ExitCode = DiffExitUnchanged
	}
	return res
}

// FormatDiffText renders a clear terminal diff separating improvements, regressions, additions, and removals.
func FormatDiffText(d *DiffResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "UpdateTLS Offline Diff: %s (%s) -> %s (%s)\n", d.BeforeHostname, d.BeforeScannedAt, d.AfterHostname, d.AfterScannedAt)
	if !d.Comparable {
		sb.WriteString("STATUS: INCOMPARABLE (exit 3)\n")
		for _, r := range d.IncomparabilityReason {
			fmt.Fprintf(&sb, "  ! %s\n", r)
		}
	}
	fmt.Fprintf(&sb, "Summary: %d improved · %d regressed · %d added · %d removed · %d other · %d unchanged\n",
		len(d.Improved), len(d.Regressed), len(d.Added), len(d.Removed), len(d.ChangedOther), d.UnchangedCount)

	for _, e := range d.Improved {
		fmt.Fprintf(&sb, "  [+] IMPROVED  [%s] %s: %s -> %s\n", e.ID, e.Name, e.BeforeLabel, e.AfterLabel)
	}
	for _, e := range d.Regressed {
		fmt.Fprintf(&sb, "  [!] REGRESSED [%s] %s: %s -> %s\n", e.ID, e.Name, e.BeforeLabel, e.AfterLabel)
	}
	for _, e := range d.ChangedOther {
		fmt.Fprintf(&sb, "  [~] CHANGED   [%s] %s: %s -> %s\n", e.ID, e.Name, e.BeforeLabel, e.AfterLabel)
	}
	for _, e := range d.Added {
		fmt.Fprintf(&sb, "  [*] ADDED     [%s] %s: %s\n", e.ID, e.Name, e.AfterLabel)
	}
	for _, e := range d.Removed {
		fmt.Fprintf(&sb, "  [-] REMOVED   [%s] %s: %s\n", e.ID, e.Name, e.BeforeLabel)
	}
	return sb.String()
}
