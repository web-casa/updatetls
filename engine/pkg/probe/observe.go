package probe

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/tlcp"
)

const ObservatorySchemaVersion = "updatetls.observatory.v1"

type ObservatoryTarget struct {
	Rank     int
	Host     string
	Category string
}

type ObserveOptions struct {
	Concurrency    int
	PerHostTimeout time.Duration
	ScannerRegion  string
	SourceDataset  string
	TrancoListID   string
	TrancoListURL  string
	RetryOnce      bool
	ProbeTLCP      bool
	ProgressFn     func(done, total int)
}

type ObservatoryRatio struct {
	Num         int      `json:"num"`
	Den         int      `json:"den"`
	Pct         *float64 `json:"pct"`
	Denominator string   `json:"denominator"`
}

type ObservatoryBreakdownItem struct {
	Key        string   `json:"key"`
	Count      int      `json:"count"`
	PQCHybrid  int      `json:"pqcHybrid,omitempty"`
	Pct        *float64 `json:"pct"`
	PQCPct     *float64 `json:"pqcPct,omitempty"`
}

type ObservatoryMetadata struct {
	Schema               string `json:"schema"`
	GeneratedAt          string `json:"generatedAt"`
	EngineVersion        string `json:"engineVersion"`
	RulesVersion         string `json:"rulesVersion"`
	ScannerRegion        string `json:"scannerRegion"`
	SourceDataset        string `json:"sourceDataset"`
	TrancoListID         string `json:"trancoListId,omitempty"`
	TrancoListURL        string `json:"trancoListUrl,omitempty"`
	RetryPolicy          string `json:"retryPolicy"`
	TargetCount          int    `json:"targetCount"`
	ReachableCount       int    `json:"reachableCount"`
	EvaluatedCount       int    `json:"evaluatedCount"`
	BudgetExhaustedCount int    `json:"budgetExhaustedCount"`
	FailedCount          int    `json:"failedCount"`
	MethodologyNote      string `json:"methodologyNote"`
}

type ObservatorySummary struct {
	FailureRate             ObservatoryRatio  `json:"failureRate"`
	PQCHybrid               ObservatoryRatio  `json:"pqcHybrid"`
	PQCPure                 ObservatoryRatio  `json:"pqcPure"`
	HTTP3Negotiated         ObservatoryRatio  `json:"http3Negotiated"`
	Chrome2027Affected      ObservatoryRatio  `json:"chrome2027Affected"`
	Chrome2027Clear         ObservatoryRatio  `json:"chrome2027Clear"`
	LifecycleReady200d      ObservatoryRatio  `json:"lifecycleReady200d"`
	LifecycleReady100d      ObservatoryRatio  `json:"lifecycleReady100d"`
	LifecycleReady47d       ObservatoryRatio  `json:"lifecycleReady47d"`
	TLCPServerHelloObserved *ObservatoryRatio `json:"tlcpServerHelloObserved,omitempty"`
}

type ObservatoryBreakdowns struct {
	ByGroup            []ObservatoryBreakdownItem `json:"byGroup"`
	ByCDN              []ObservatoryBreakdownItem `json:"byCdn"`
	ByChrome2027Status []ObservatoryBreakdownItem `json:"byChrome2027Status"`
	ByLifecycleStatus  []ObservatoryBreakdownItem `json:"byLifecycleStatus"`
	ByCategory         []ObservatoryBreakdownItem `json:"byCategory,omitempty"`
	ByTLCPStatus       []ObservatoryBreakdownItem `json:"byTlcpStatus,omitempty"`
}

type ObservatorySample struct {
	Rank               int    `json:"rank"`
	Host               string `json:"host"`
	Category           string `json:"category,omitempty"`
	Status             string `json:"status"` // "ok" | "budget_exhausted" | "failed"
	Attempts           int    `json:"attempts"`
	TLSVersion         string `json:"tlsVersion,omitempty"`
	NegotiatedGroup    string `json:"negotiatedGroup,omitempty"`
	IsHybridMLKEM      bool   `json:"isHybridMlKem,omitempty"`
	IsPureMLKEM        bool   `json:"isPureMlKem,omitempty"`
	HTTP3Status        string `json:"http3Status,omitempty"`
	CDNDetected        string `json:"cdnDetected,omitempty"`
	Chrome2027Status   string `json:"chrome2027Status,omitempty"`
	LifecycleStatus    string `json:"lifecycleStatus,omitempty"`
	IssuedValidityDays int64  `json:"issuedValidityDays,omitempty"`
	TLCPStatus         string `json:"tlcpStatus,omitempty"` // "observed_server_hello" | "rejected_or_closed" | "probe_failed" | "not_probed"
	TLCPCipher         string `json:"tlcpCipher,omitempty"`
	Error              string `json:"error,omitempty"`
	ScannedAt          string `json:"scannedAt"`
}

type ObservatorySnapshot struct {
	Metadata   ObservatoryMetadata   `json:"metadata"`
	Summary    ObservatorySummary    `json:"summary"`
	Breakdowns ObservatoryBreakdowns `json:"breakdowns"`
	Samples    []ObservatorySample   `json:"samples"`
}

func makeRatio(num, den int, denominator string) ObservatoryRatio {
	var pct *float64
	if den > 0 {
		v := math.Round((float64(num)*10000.0)/float64(den)) / 100.0
		pct = &v
	}
	return ObservatoryRatio{
		Num:         num,
		Den:         den,
		Pct:         pct,
		Denominator: denominator,
	}
}

func sortedBreakdown(counts map[string]int, pqcCounts map[string]int, den int, limit int) []ObservatoryBreakdownItem {
	items := make([]ObservatoryBreakdownItem, 0, len(counts))
	for k, c := range counts {
		var pct *float64
		if den > 0 {
			v := math.Round((float64(c)*10000.0)/float64(den)) / 100.0
			pct = &v
		}
		item := ObservatoryBreakdownItem{
			Key:   k,
			Count: c,
			Pct:   pct,
		}
		if pqcCounts != nil {
			p := pqcCounts[k]
			item.PQCHybrid = p
			if c > 0 {
				pv := math.Round((float64(p)*10000.0)/float64(c)) / 100.0
				item.PQCPct = &pv
			}
		}
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Key < items[j].Key
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return items
}

// BuildObservatorySnapshot aggregates a deterministic, auditable snapshot from raw samples.
// Budget-exhausted observations are counted separately and excluded from the evaluated PQC/H3 denominator.
func BuildObservatorySnapshot(meta ObservatoryMetadata, samples []ObservatorySample) ObservatorySnapshot {
	ordered := make([]ObservatorySample, len(samples))
	copy(ordered, samples)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Rank != ordered[j].Rank {
			return ordered[i].Rank < ordered[j].Rank
		}
		return ordered[i].Host < ordered[j].Host
	})

	meta.Schema = ObservatorySchemaVersion
	if meta.EngineVersion == "" {
		meta.EngineVersion = EngineVersion
	}
	if meta.RulesVersion == "" {
		meta.RulesVersion = RulesVersion
	}
	if meta.GeneratedAt == "" {
		meta.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if meta.MethodologyNote == "" {
		meta.MethodologyNote = fmt.Sprintf("Measures the listed Tranco sample from a single pinned-IP %s scanner vantage point. Budget-exhausted runs are excluded from PQC/HTTP3 denominators. Sample percentages reflect this list and vantage point, not the entire internet.", runtime.Version())
	}

	targetCount := len(ordered)
	reachable := 0
	evaluated := 0
	budgetExhausted := 0
	failed := 0

	pqcHybrid := 0
	pqcPure := 0
	http3Neg := 0
	c27Affected := 0
	c27Clear := 0
	lc200 := 0
	lc100 := 0
	lc47 := 0
	tlcpProbed := 0
	tlcpObserved := 0

	groupCounts := make(map[string]int)
	cdnCounts := make(map[string]int)
	cdnPQCCounts := make(map[string]int)
	c27Counts := make(map[string]int)
	lcCounts := make(map[string]int)
	catCounts := make(map[string]int)
	catPQCCounts := make(map[string]int)
	tlcpCounts := make(map[string]int)

	for _, s := range ordered {
		switch s.Status {
		case "ok":
			reachable++
			evaluated++
		case "budget_exhausted":
			reachable++
			budgetExhausted++
			continue
		default:
			failed++
			continue
		}

		if s.IsHybridMLKEM {
			pqcHybrid++
		}
		if s.IsPureMLKEM {
			pqcPure++
		}
		if s.HTTP3Status == "negotiated" {
			http3Neg++
		}

		grp := s.NegotiatedGroup
		if grp == "" {
			grp = "unknown"
		}
		groupCounts[grp]++

		cdn := s.CDNDetected
		if cdn == "" {
			cdn = "No CDN Header Detected"
		}
		cdnCounts[cdn]++
		if s.IsHybridMLKEM {
			cdnPQCCounts[cdn]++
		}

		c27 := s.Chrome2027Status
		if c27 == "" {
			c27 = "unknown"
		}
		c27Counts[c27]++
		if c27 == "affected_all_paths" || c27 == "observed_p256_ca" || c27 == "affected_partial_paths" {
			c27Affected++
		} else if c27 == "not_affected_verified" {
			c27Clear++
		}

		lc := s.LifecycleStatus
		if lc == "" {
			lc = "unknown"
		}
		lcCounts[lc]++
		switch lc {
		case "ready_47d":
			lc47++
			lc100++
			lc200++
		case "ready_100d":
			lc100++
			lc200++
		case "ready_200d":
			lc200++
		}

		if cat := strings.TrimSpace(s.Category); cat != "" {
			catCounts[cat]++
			if s.IsHybridMLKEM {
				catPQCCounts[cat]++
			}
		}
		if s.TLCPStatus != "" && s.TLCPStatus != "not_probed" {
			tlcpProbed++
			tlcpCounts[s.TLCPStatus]++
			if s.TLCPStatus == "observed_server_hello" {
				tlcpObserved++
			}
		}
	}

	meta.TargetCount = targetCount
	meta.ReachableCount = reachable
	meta.EvaluatedCount = evaluated
	meta.BudgetExhaustedCount = budgetExhausted
	meta.FailedCount = failed

	summary := ObservatorySummary{
		FailureRate:        makeRatio(failed, targetCount, "targetCount"),
		PQCHybrid:          makeRatio(pqcHybrid, evaluated, "evaluatedCount"),
		PQCPure:            makeRatio(pqcPure, evaluated, "evaluatedCount"),
		HTTP3Negotiated:    makeRatio(http3Neg, evaluated, "evaluatedCount"),
		Chrome2027Affected: makeRatio(c27Affected, evaluated, "evaluatedCount"),
		Chrome2027Clear:    makeRatio(c27Clear, evaluated, "evaluatedCount"),
		LifecycleReady200d: makeRatio(lc200, evaluated, "evaluatedCount"),
		LifecycleReady100d: makeRatio(lc100, evaluated, "evaluatedCount"),
		LifecycleReady47d:  makeRatio(lc47, evaluated, "evaluatedCount"),
	}
	if tlcpProbed > 0 {
		r := makeRatio(tlcpObserved, tlcpProbed, "tlcpProbedCount")
		summary.TLCPServerHelloObserved = &r
	}

	breakdowns := ObservatoryBreakdowns{
		ByGroup:            sortedBreakdown(groupCounts, nil, evaluated, 15),
		ByCDN:              sortedBreakdown(cdnCounts, cdnPQCCounts, evaluated, 12),
		ByChrome2027Status: sortedBreakdown(c27Counts, nil, evaluated, 10),
		ByLifecycleStatus:  sortedBreakdown(lcCounts, nil, evaluated, 10),
	}
	if len(catCounts) > 0 {
		breakdowns.ByCategory = sortedBreakdown(catCounts, catPQCCounts, evaluated, 20)
	}
	if len(tlcpCounts) > 0 {
		breakdowns.ByTLCPStatus = sortedBreakdown(tlcpCounts, nil, tlcpProbed, 10)
	}

	return ObservatorySnapshot{
		Metadata:   meta,
		Summary:    summary,
		Breakdowns: breakdowns,
		Samples:    ordered,
	}
}

func RunObservatoryBatch(ctx context.Context, targets []ObservatoryTarget, opts ObserveOptions) (ObservatorySnapshot, error) {
	if opts.Concurrency <= 0 || opts.Concurrency > 32 {
		return ObservatorySnapshot{}, fmt.Errorf("concurrency must be between 1 and 32 (got %d)", opts.Concurrency)
	}
	if opts.PerHostTimeout < 3*time.Second || opts.PerHostTimeout > 60*time.Second {
		return ObservatorySnapshot{}, fmt.Errorf("per-host timeout must be between 3s and 60s (got %s)", opts.PerHostTimeout)
	}

	jobs := make(chan ObservatoryTarget, len(targets))
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)

	results := make([]ObservatorySample, 0, len(targets))
	var mu sync.Mutex
	doneCount := 0

	var wg sync.WaitGroup
	for w := 0; w < opts.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if ctx.Err() != nil {
					return
				}
				sample := observeOneTarget(ctx, t, opts.PerHostTimeout, opts.RetryOnce, opts.ProbeTLCP)
				mu.Lock()
				results = append(results, sample)
				doneCount++
				cur := doneCount
				mu.Unlock()
				if opts.ProgressFn != nil {
					opts.ProgressFn(cur, len(targets))
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return ObservatorySnapshot{}, fmt.Errorf("observatory scan interrupted (%d/%d completed): %w", len(results), len(targets), err)
	}

	retryPolicy := "none"
	if opts.RetryOnce {
		retryPolicy = "retry_once_on_failure"
	}
	meta := ObservatoryMetadata{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		EngineVersion: EngineVersion,
		RulesVersion:  RulesVersion,
		ScannerRegion: opts.ScannerRegion,
		SourceDataset: opts.SourceDataset,
		TrancoListID:  opts.TrancoListID,
		TrancoListURL: opts.TrancoListURL,
		RetryPolicy:   retryPolicy,
	}
	return BuildObservatorySnapshot(meta, results), nil
}

func observeOneTarget(parent context.Context, t ObservatoryTarget, perHostTimeout time.Duration, retryOnce bool, probeTLCP bool) ObservatorySample {
	maxAttempts := 1
	if retryOnce {
		maxAttempts = 2
	}
	var lastErr error
	var obs *ScanObservation
	attempts := 0

	for a := 1; a <= maxAttempts; a++ {
		if parent.Err() != nil {
			lastErr = parent.Err()
			break
		}
		attempts = a
		hctx, cancel := context.WithTimeout(parent, perHostTimeout)
		res, err := ScanPublicHostWithOptions(hctx, ScanOptions{
			Host:     t.Host,
			Protocol: "https",
		})
		cancel()
		if err == nil && res != nil {
			obs = res
			lastErr = nil
			break
		}
		lastErr = err
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if obs == nil {
		errMsg := "scan failed"
		if lastErr != nil {
			errMsg = strings.TrimSpace(lastErr.Error())
			if len(errMsg) > 140 {
				errMsg = errMsg[:140]
			}
		}
		return ObservatorySample{
			Rank:      t.Rank,
			Host:      t.Host,
			Category:  t.Category,
			Status:    "failed",
			Attempts:  attempts,
			Error:     errMsg,
			ScannedAt: nowStr,
		}
	}

	status := "ok"
	if obs.BudgetExhausted {
		status = "budget_exhausted"
	}
	lcStatus := ""
	var lcDays int64
	if obs.CertificateLifecycle != nil {
		lcStatus = obs.CertificateLifecycle.Status
		lcDays = obs.CertificateLifecycle.IssuedValidityDays
	}

	tlcpStatus := ""
	tlcpCipher := ""
	if probeTLCP {
		tlcpStatus = "not_probed"
		if pinnedAddr, pErr := netip.ParseAddr(strings.TrimSpace(obs.PinnedIP)); pErr == nil && pinnedAddr.IsValid() && parent.Err() == nil {
			tctx, tcancel := context.WithTimeout(parent, 3*time.Second)
			tObs := tlcp.ProbeTLCPWireWithOptions(tctx, tlcp.ProbeOptions{
				DialHost:   obs.Host,
				PinnedIP:   pinnedAddr,
				ServerName: obs.Host,
				Port:       443,
				Mode:       tlcp.ModeTLCP,
			})
			tcancel()
			switch tObs.Status {
			case "tlcp_server_hello_observed":
				tlcpStatus = "observed_server_hello"
				tlcpCipher = tObs.CipherSuite
			case "not_tlcp":
				tlcpStatus = "rejected_or_closed"
			default:
				tlcpStatus = "probe_failed"
			}
		}
	}

	return ObservatorySample{
		Rank:               t.Rank,
		Host:               obs.Host,
		Category:           t.Category,
		Status:             status,
		Attempts:           attempts,
		TLSVersion:         obs.TLS.Version,
		NegotiatedGroup:    obs.TLS.NegotiatedGroup,
		IsHybridMLKEM:      obs.TLS.IsHybridMLKEM,
		IsPureMLKEM:        obs.TLS.IsPureMLKEM,
		HTTP3Status:        obs.HTTP3Quic.Status,
		CDNDetected:        obs.EdgeVsOrigin.CDNDetected,
		Chrome2027Status:   obs.Chrome2027.Status,
		LifecycleStatus:    lcStatus,
		IssuedValidityDays: lcDays,
		TLCPStatus:         tlcpStatus,
		TLCPCipher:         tlcpCipher,
		ScannedAt:          obs.ScannedAt,
	}
}
