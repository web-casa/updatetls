package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxFleetFiles    = 500
	maxFleetFileSize = 5 * 1024 * 1024
)

type FleetHostRow struct {
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	ScannedAt     string `json:"scannedAt"`
	AssetKind     string `json:"assetKind"` // "host" | "container"
	Status        string `json:"status"`    // "live_pqc_verified" | "pqc_capable" | "upgrade_needed" | "unknown"
	ObservedLive  int    `json:"observedLive"`
	Configured    int    `json:"configured"`
	Capable       int    `json:"capable"`
	ClassicalOnly int    `json:"classicalOnly"`
	Unknown       int    `json:"unknown"`
	TotalItems    int    `json:"totalItems"`
}

type FleetBlocker struct {
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	FindingName string `json:"findingName"`
	Category    string `json:"category"`
	Version     string `json:"version"`
	Remediation string `json:"remediation"`
}

type FleetOSCount struct {
	OS    string `json:"os"`
	Count int    `json:"count"`
}

type FleetSummary struct {
	Schema         string         `json:"schema"`
	GeneratedAt    string         `json:"generatedAt"`
	TotalAssets    int            `json:"totalAssets"`
	HostCount      int            `json:"hostCount"`
	ContainerCount int            `json:"containerCount"`
	LivePQCAssets  int            `json:"livePqcAssets"`
	CapableAssets  int            `json:"capableAssets"`
	UpgradeNeeded  int            `json:"upgradeNeeded"`
	UnknownAssets  int            `json:"unknownAssets"`
	TotalFindings  int            `json:"totalFindings"`
	TotalBlockers  int            `json:"totalBlockers"`
	OSBreakdown    []FleetOSCount `json:"osBreakdown"`
	Hosts          []FleetHostRow `json:"hosts"`
	Blockers       []FleetBlocker `json:"blockers"`
	SkippedFiles   []string       `json:"skippedFiles,omitempty"`
}

// BuildFleetSummary aggregates multiple offline UpdateTLS host or container reports into one deterministic summary.
func BuildFleetSummary(reports []*HostAuditReport, skipped []string) *FleetSummary {
	out := &FleetSummary{
		Schema:       "updatetls.fleet-summary.v1",
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		TotalAssets:  len(reports),
		SkippedFiles: skipped,
	}

	osMap := map[string]int{}
	for _, r := range reports {
		if r == nil {
			continue
		}
		kind := "host"
		if strings.HasPrefix(r.Hostname, "container:") {
			kind = "container"
			out.ContainerCount++
		} else {
			out.HostCount++
		}
		osName := strings.TrimSpace(r.OS)
		if osName == "" {
			osName = "Unknown OS"
		}
		osMap[osName]++

		status := "unknown"
		if r.Coverage.ClassicalOnly > 0 {
			status = "upgrade_needed"
			out.UpgradeNeeded++
		} else if r.Coverage.ObservedLive > 0 {
			status = "live_pqc_verified"
			out.LivePQCAssets++
		} else if r.Coverage.Configured > 0 || r.Coverage.Capable > 0 {
			status = "pqc_capable"
			out.CapableAssets++
		} else {
			out.UnknownAssets++
		}

		out.TotalFindings += r.Coverage.TotalItems
		out.Hosts = append(out.Hosts, FleetHostRow{
			Hostname:      r.Hostname,
			OS:            osName,
			Arch:          r.Arch,
			ScannedAt:     r.ScannedAt,
			AssetKind:     kind,
			Status:        status,
			ObservedLive:  r.Coverage.ObservedLive,
			Configured:    r.Coverage.Configured,
			Capable:       r.Coverage.Capable,
			ClassicalOnly: r.Coverage.ClassicalOnly,
			Unknown:       r.Coverage.Unknown,
			TotalItems:    r.Coverage.TotalItems,
		})

		for _, f := range r.Findings {
			if f.EvidenceState == "classical_only" {
				out.Blockers = append(out.Blockers, FleetBlocker{
					Hostname:    r.Hostname,
					OS:          osName,
					FindingName: f.Name,
					Category:    f.Category,
					Version:     f.Version,
					Remediation: f.Remediation,
				})
			}
		}
	}

	out.TotalAssets = out.HostCount + out.ContainerCount
	out.TotalBlockers = len(out.Blockers)
	sort.Slice(out.Hosts, func(i, j int) bool {
		if out.Hosts[i].ClassicalOnly != out.Hosts[j].ClassicalOnly {
			return out.Hosts[i].ClassicalOnly > out.Hosts[j].ClassicalOnly
		}
		return out.Hosts[i].Hostname < out.Hosts[j].Hostname
	})
	for k, v := range osMap {
		out.OSBreakdown = append(out.OSBreakdown, FleetOSCount{OS: k, Count: v})
	}
	sort.Slice(out.OSBreakdown, func(i, j int) bool {
		if out.OSBreakdown[i].Count != out.OSBreakdown[j].Count {
			return out.OSBreakdown[i].Count > out.OSBreakdown[j].Count
		}
		return out.OSBreakdown[i].OS < out.OSBreakdown[j].OS
	})
	return out
}

// LoadReportsFromDir safely loads regular non-symlink UpdateTLS report.json files from a local directory.
func LoadReportsFromDir(dir string) ([]*HostAuditReport, []string, error) {
	absDir, err := filepath.Abs(filepath.Clean(strings.TrimSpace(dir)))
	if err != nil {
		return nil, nil, err
	}
	resolvedDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve fleet directory: %w", err)
	}
	if resolvedDir != absDir {
		return nil, nil, fmt.Errorf("symlink directory path is rejected for safety")
	}

	entries, err := os.ReadDir(absDir)
	if err != nil {
		return nil, nil, err
	}

	var reports []*HostAuditReport
	var skipped []string
	jsonCount := 0

	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		jsonCount++
		if jsonCount > maxFleetFiles {
			return nil, nil, fmt.Errorf("directory contains more than %d .json files (exceeds safety limit)", maxFleetFiles)
		}

		fullPath := filepath.Join(absDir, name)
		f, oErr := openRegularNoFollow(fullPath)
		if oErr != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", name, oErr))
			continue
		}
		info, sErr := f.Stat()
		if sErr != nil || !info.Mode().IsRegular() || info.Size() > maxFleetFileSize {
			_ = f.Close()
			skipped = append(skipped, fmt.Sprintf("%s: not a regular <=5MB file", name))
			continue
		}
		data, rErr := io.ReadAll(io.LimitReader(f, maxFleetFileSize+1))
		_ = f.Close()
		if rErr != nil || len(data) > maxFleetFileSize {
			skipped = append(skipped, fmt.Sprintf("%s: read error or exceeds 5MB", name))
			continue
		}
		var rep HostAuditReport
		if err := json.Unmarshal(data, &rep); err != nil || !strings.HasPrefix(rep.Schema, "updatetls.audit.") {
			skipped = append(skipped, fmt.Sprintf("%s: not an UpdateTLS report.json", name))
			continue
		}
		reports = append(reports, &rep)
	}

	if len(reports) == 0 {
		return nil, skipped, fmt.Errorf("no valid UpdateTLS report.json files found in %s", absDir)
	}
	return reports, skipped, nil
}

// FormatFleetMarkdown renders a clean executive Markdown report for offline compliance & MSP handoffs.
func FormatFleetMarkdown(s *FleetSummary) string {
	var b strings.Builder
	b.WriteString("# UpdateTLS Offline Fleet Readiness Summary\n\n")
	b.WriteString(fmt.Sprintf("- Generated: `%s`\n", s.GeneratedAt))
	b.WriteString(fmt.Sprintf("- Total Assets: **%d** (%d hosts, %d containers)\n", s.TotalAssets, s.HostCount, s.ContainerCount))
	b.WriteString(fmt.Sprintf("- Live PQC Verified: **%d** | Capable: **%d** | Upgrade Needed: **%d** | Unknown: **%d**\n",
		s.LivePQCAssets, s.CapableAssets, s.UpgradeNeeded, s.UnknownAssets))
	b.WriteString(fmt.Sprintf("- Classical-Only Blockers: **%d**\n\n", s.TotalBlockers))

	b.WriteString("## Asset Inventory\n\n")
	b.WriteString("| Asset | Kind | OS | Status | Live | Configured | Capable | Classical | Unknown |\n")
	b.WriteString("| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |\n")
	for _, h := range s.Hosts {
		b.WriteString(fmt.Sprintf("| %s | %s | %s | `%s` | %d | %d | %d | %d | %d |\n",
			escapeMDCell(h.Hostname), h.AssetKind, escapeMDCell(h.OS), h.Status,
			h.ObservedLive, h.Configured, h.Capable, h.ClassicalOnly, h.Unknown))
	}

	if len(s.Blockers) > 0 {
		b.WriteString("\n## Priority Classical-Only Blockers\n\n")
		for _, bl := range s.Blockers {
			b.WriteString(fmt.Sprintf("- **%s** (`%s`) — %s (%s): %s\n",
				escapeMDCell(bl.Hostname), escapeMDCell(bl.OS), escapeMDCell(bl.FindingName), escapeMDCell(bl.Version), escapeMDCell(bl.Remediation)))
		}
	}
	return b.String()
}

func escapeMDCell(s string) string {
	return escMD(s)
}

func safeCSVCell(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 0 {
		switch s[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + s
		}
	}
	return s
}

// FormatFleetCSV renders a spreadsheet-formula-safe CSV table of the fleet inventory.
func FormatFleetCSV(s *FleetSummary) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"hostname", "asset_kind", "os", "arch", "status", "observed_live", "configured", "capable", "classical_only", "unknown", "total_items", "scanned_at"})
	for _, h := range s.Hosts {
		_ = w.Write([]string{
			safeCSVCell(h.Hostname),
			safeCSVCell(h.AssetKind),
			safeCSVCell(h.OS),
			safeCSVCell(h.Arch),
			safeCSVCell(h.Status),
			strconv.Itoa(h.ObservedLive),
			strconv.Itoa(h.Configured),
			strconv.Itoa(h.Capable),
			strconv.Itoa(h.ClassicalOnly),
			strconv.Itoa(h.Unknown),
			strconv.Itoa(h.TotalItems),
			safeCSVCell(h.ScannedAt),
		})
	}
	w.Flush()
	return buf.String()
}
