package probe

import (
	"testing"
)

func TestBuildObservatorySnapshot_EmptyZeroDivisionSafe(t *testing.T) {
	snap := BuildObservatorySnapshot(ObservatoryMetadata{SourceDataset: "Tranco"}, nil)
	if snap.Metadata.TargetCount != 0 || snap.Metadata.EvaluatedCount != 0 {
		t.Fatalf("unexpected counts: %+v", snap.Metadata)
	}
	if snap.Summary.PQCHybrid.Pct != nil || snap.Summary.FailureRate.Pct != nil {
		t.Fatalf("expected nil Pct when denominator is 0, got %+v", snap.Summary)
	}
}

func TestBuildObservatorySnapshot_AggregationAndBudgetExclusion(t *testing.T) {
	samples := []ObservatorySample{
		{Rank: 3, Host: "c.example", Status: "failed", Attempts: 2, Error: "timeout"},
		{
			Rank:               1,
			Host:               "a.example",
			Status:             "ok",
			Attempts:           1,
			NegotiatedGroup:    "X25519MLKEM768",
			IsHybridMLKEM:      true,
			HTTP3Status:        "negotiated",
			CDNDetected:        "Cloudflare Edge",
			Chrome2027Status:   "affected_all_paths",
			LifecycleStatus:    "ready_100d",
			IssuedValidityDays: 90,
		},
		{
			Rank:               4,
			Host:               "d.example",
			Status:             "budget_exhausted",
			Attempts:           1,
			NegotiatedGroup:    "X25519",
			Chrome2027Status:   "unknown",
			LifecycleStatus:    "unknown",
		},
		{
			Rank:               2,
			Host:               "b.example",
			Status:             "ok",
			Attempts:           1,
			NegotiatedGroup:    "X25519",
			IsHybridMLKEM:      false,
			HTTP3Status:        "not_supported",
			CDNDetected:        "",
			Chrome2027Status:   "not_affected_verified",
			LifecycleStatus:    "ready_47d",
			IssuedValidityDays: 45,
		},
	}

	snap := BuildObservatorySnapshot(ObservatoryMetadata{SourceDataset: "Tranco", TrancoListID: "TEST1"}, samples)

	// Deterministic rank ordering
	if snap.Samples[0].Rank != 1 || snap.Samples[3].Rank != 4 {
		t.Fatalf("samples not sorted by rank: %+v", snap.Samples)
	}
	// Budget-exhausted counts as reachable but NOT evaluated
	if snap.Metadata.TargetCount != 4 || snap.Metadata.ReachableCount != 3 || snap.Metadata.EvaluatedCount != 2 || snap.Metadata.BudgetExhaustedCount != 1 || snap.Metadata.FailedCount != 1 {
		t.Fatalf("metadata counts mismatch: %+v", snap.Metadata)
	}
	if snap.Summary.PQCHybrid.Num != 1 || snap.Summary.PQCHybrid.Den != 2 || snap.Summary.PQCHybrid.Pct == nil || *snap.Summary.PQCHybrid.Pct != 50.0 {
		t.Fatalf("PQCHybrid ratio mismatch: %+v", snap.Summary.PQCHybrid)
	}
	if snap.Summary.LifecycleReady47d.Num != 1 || snap.Summary.LifecycleReady100d.Num != 2 || snap.Summary.LifecycleReady200d.Num != 2 {
		t.Fatalf("Lifecycle cumulative counts mismatch: 47d=%d 100d=%d 200d=%d",
			snap.Summary.LifecycleReady47d.Num, snap.Summary.LifecycleReady100d.Num, snap.Summary.LifecycleReady200d.Num)
	}
}
