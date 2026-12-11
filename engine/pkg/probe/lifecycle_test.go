package probe

import (
	"crypto/x509"
	"testing"
	"time"
)

func makeLeafCert(nb, na time.Time) *x509.Certificate {
	return &x509.Certificate{
		NotBefore: nb,
		NotAfter:  na,
	}
}

func TestAnalyzeCertificateLifecycle_InclusiveOffByOne(t *testing.T) {
	// RFC 5280 §4.1.2.5 inclusive semantics:
	// delta == N*24h is N days + 1s (EXCEEDS N-day cap);
	// delta == N*24h - 1s is exactly N days (MEETS N-day cap).
	base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(24 * time.Hour)

	cases := []struct {
		name           string
		delta          time.Duration
		wantStatus     string
		wantDisplayDay int64
		wantCompliant  bool
	}{
		{"47d minus 1s complies with 47d", 47*24*time.Hour - time.Second, "ready_47d", 47, true},
		{"exact 47d exceeds 47d -> falls to ready_100d", 47 * 24 * time.Hour, "ready_100d", 48, true},
		{"100d minus 1s complies with 100d", 100*24*time.Hour - time.Second, "ready_100d", 100, true},
		{"exact 100d exceeds 100d -> falls to ready_200d", 100 * 24 * time.Hour, "ready_200d", 101, true},
		{"200d minus 1s complies with 200d", 200*24*time.Hour - time.Second, "ready_200d", 200, true},
		{"exact 200d exceeds 200d cap in 2026 -> non_compliant", 200 * 24 * time.Hour, "non_compliant_at_issuance", 201, false},
		{"200d plus 1s exceeds 200d cap -> non_compliant", 200*24*time.Hour + time.Second, "non_compliant_at_issuance", 201, false},
		{"UTCTime minute-granularity 46d 23h 59m complies with 47d", 47*24*time.Hour - time.Minute, "ready_47d", 47, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := AnalyzeCertificateLifecycle(makeLeafCert(base, base.Add(tc.delta)), now)
			if res.Status != tc.wantStatus {
				t.Fatalf("status=%q, want %q (summary=%s)", res.Status, tc.wantStatus, res.Summary)
			}
			if res.IssuedValidityDays != tc.wantDisplayDay {
				t.Fatalf("issuedValidityDays=%d, want %d", res.IssuedValidityDays, tc.wantDisplayDay)
			}
			if res.CompliantWithApplicable != tc.wantCompliant {
				t.Fatalf("compliantWithApplicable=%v, want %v", res.CompliantWithApplicable, tc.wantCompliant)
			}
		})
	}
}

func TestAnalyzeCertificateLifecycle_IssuanceDateCutoffs(t *testing.T) {
	cases := []struct {
		name          string
		notBefore     time.Time
		delta         time.Duration
		now           time.Time
		wantCap       int
		wantStatus    string
		wantCompliant bool
	}{
		{
			name:          "2026-03-14 397d cert is valid legacy pre-2026",
			notBefore:     time.Date(2026, 3, 14, 23, 0, 0, 0, time.UTC),
			delta:         397 * 24 * time.Hour,
			now:           time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
			wantCap:       398,
			wantStatus:    "legacy_pre_2026_03_15",
			wantCompliant: true,
		},
		{
			name:          "2026-03-15 201d cert is non-compliant at issuance",
			notBefore:     time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC),
			delta:         201 * 24 * time.Hour,
			now:           time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
			wantCap:       200,
			wantStatus:    "non_compliant_at_issuance",
			wantCompliant: false,
		},
		{
			name:          "2027-03-15 150d cert violates 100d cap",
			notBefore:     time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC),
			delta:         150 * 24 * time.Hour,
			now:           time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC),
			wantCap:       100,
			wantStatus:    "non_compliant_at_issuance",
			wantCompliant: false,
		},
		{
			name:          "2029-03-15 90d cert violates 47d cap",
			notBefore:     time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC),
			delta:         90 * 24 * time.Hour,
			now:           time.Date(2029, 4, 1, 0, 0, 0, 0, time.UTC),
			wantCap:       47,
			wantStatus:    "non_compliant_at_issuance",
			wantCompliant: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := AnalyzeCertificateLifecycle(makeLeafCert(tc.notBefore, tc.notBefore.Add(tc.delta)), tc.now)
			if res.ApplicableCapDays != tc.wantCap {
				t.Fatalf("applicableCapDays=%d, want %d", res.ApplicableCapDays, tc.wantCap)
			}
			if res.Status != tc.wantStatus {
				t.Fatalf("status=%q, want %q", res.Status, tc.wantStatus)
			}
			if res.CompliantWithApplicable != tc.wantCompliant {
				t.Fatalf("compliant=%v, want %v", res.CompliantWithApplicable, tc.wantCompliant)
			}
		})
	}
}

func TestAnalyzeCertificateLifecycle_EdgeStates(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)

	if res := AnalyzeCertificateLifecycle(nil, now); res.Status != "unknown" {
		t.Fatalf("nil leaf: got %q, want unknown", res.Status)
	}
	if res := AnalyzeCertificateLifecycle(makeLeafCert(now, now.Add(-time.Hour)), now); res.Status != "invalid_validity" {
		t.Fatalf("malformed cert: got %q, want invalid_validity", res.Status)
	}
	if res := AnalyzeCertificateLifecycle(makeLeafCert(now.Add(-90*24*time.Hour), now), now); res.Status != "ready_100d" {
		t.Fatalf("now == NotAfter (inclusive valid endpoint): got %q, want ready_100d", res.Status)
	}
	if res := AnalyzeCertificateLifecycle(makeLeafCert(now.Add(-90*24*time.Hour), now.Add(-time.Second)), now); res.Status != "expired" || res.DaysRemaining != -1 {
		t.Fatalf("expired cert (-1s): got status=%q days=%d, want expired/-1", res.Status, res.DaysRemaining)
	}
	if res := AnalyzeCertificateLifecycle(makeLeafCert(now.Add(time.Hour), now.Add(40*24*time.Hour)), now); res.Status != "not_yet_valid" {
		t.Fatalf("future cert: got %q, want not_yet_valid", res.Status)
	}
	// Extreme date (year 9999) must not saturate at time.Duration's ~292-year limit
	farFuture := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	farRes := AnalyzeCertificateLifecycle(makeLeafCert(now, farFuture), now)
	if farRes.Status != "non_compliant_at_issuance" || farRes.IssuedValidityDays < 2_900_000 {
		t.Fatalf("year 9999 cert saturated or misclassified: status=%q days=%d", farRes.Status, farRes.IssuedValidityDays)
	}
	// Sub-second input must stay consistent between classification and display
	fracRes := AnalyzeCertificateLifecycle(makeLeafCert(now, now.Add(47*24*time.Hour-500*time.Millisecond)), now.Add(time.Hour))
	if fracRes.Status != "ready_47d" || fracRes.IssuedValidityDays != 47 {
		t.Fatalf("fractional 47d-0.5s: status=%q days=%d, want ready_47d/47", fracRes.Status, fracRes.IssuedValidityDays)
	}
	// < 24h remaining: DaysRemaining == 0 but status must NOT be expired
	res := AnalyzeCertificateLifecycle(makeLeafCert(now.Add(-30*24*time.Hour), now.Add(12*time.Hour)), now)
	if res.Status != "ready_47d" || res.DaysRemaining != 0 || res.ExpiresInSeconds != 43200 {
		t.Fatalf("12h remaining: status=%q days=%d secs=%d", res.Status, res.DaysRemaining, res.ExpiresInSeconds)
	}
}
