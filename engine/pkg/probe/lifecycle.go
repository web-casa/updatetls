package probe

import (
	"crypto/x509"
	"fmt"
	"time"
)

var (
	sc081Date2026 = time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	sc081Date2027 = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	sc081Date2029 = time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC)
)

const defaultAutomationCaveat = "Public TLS inspection only observes the currently served certificate's validity span; it cannot verify origin ACME renewal timers, DCV credentials, or reload hooks. Audit renewal automation directly on the host (e.g. certbot renew --dry-run, systemctl list-timers)."

// CertificateLifecycleAssessment evaluates the served leaf certificate against
// CA/Browser Forum Ballot SC-081v3 validity caps using RFC 5280 §4.1.2.5 inclusive
// whole-second semantics (validity spans from notBefore through notAfter inclusive,
// so a delta of exactly N*86400s represents N days + 1 second and exceeds an N-day cap).
type CertificateLifecycleAssessment struct {
	// Status values:
	//   "ready_47d"                 - inclusive validity <= 47d (deltaSeconds < 47*86400); meets 2029-03-15 SC-081v3 cap
	//   "ready_100d"                - inclusive validity <= 100d (deltaSeconds < 100*86400); meets 2027-03-15 cap
	//   "ready_200d"                - inclusive validity <= 200d (deltaSeconds < 200*86400); meets 2026-03-15 cap
	//   "legacy_pre_2026_03_15"     - issued before 2026-03-15 within legacy 398d cap
	//   "non_compliant_at_issuance" - issued validity exceeds the SC-081v3 cap applicable on its NotBefore date
	//   "expired"                   - now > NotAfter (RFC 5280 inclusive endpoint)
	//   "not_yet_valid"             - now < NotBefore
	//   "invalid_validity"          - malformed certificate where NotAfter < NotBefore
	//   "unknown"                   - no leaf certificate observed
	Status                  string `json:"status"`
	IssuedValiditySeconds   int64  `json:"issuedValiditySeconds"`
	IssuedValidityDays      int64  `json:"issuedValidityDays"`
	ExpiresInSeconds        int64  `json:"expiresInSeconds"`
	DaysRemaining           int64  `json:"daysRemaining"`
	ApplicableCapDays       int    `json:"applicableCapDays"`
	CompliantWithApplicable bool   `json:"compliantWithApplicableCap"`
	NextTighterDeadline     string `json:"nextTighterDeadline,omitempty"`
	NextTighterMaxDays      int    `json:"nextTighterMaxDays,omitempty"`
	Summary                 string `json:"summary"`
	AutomationCaveat        string `json:"automationCaveat"`
}

func sc081CapDaysForIssuance(notBefore time.Time) int {
	t := notBefore.UTC()
	switch {
	case !t.Before(sc081Date2029):
		return 47
	case !t.Before(sc081Date2027):
		return 100
	case !t.Before(sc081Date2026):
		return 200
	default:
		return 398
	}
}

// isInclusiveValidityWithinCap enforces RFC 5280 §4.1.2.5 inclusive whole-second
// validity semantics using int64 Unix seconds (avoids time.Duration 292-year saturation):
// deltaSeconds == N*86400 represents N days + 1s and therefore exceeds an N-day cap.
func isInclusiveValidityWithinCap(deltaSeconds int64, capDays int) bool {
	return deltaSeconds >= 0 && deltaSeconds < int64(capDays)*86400
}

// inclusiveValidityDisplayDays converts whole-second deltaSeconds to inclusive days
// rounded up (e.g., 100*86400 - 1 -> 100, 100*86400 -> 101, 0 -> 1).
func inclusiveValidityDisplayDays(deltaSeconds int64) int64 {
	if deltaSeconds < 0 {
		return 0
	}
	return (deltaSeconds + 1 + 86399) / 86400
}

func floorDivDays(seconds int64) int64 {
	if seconds >= 0 {
		return seconds / 86400
	}
	return -((-seconds + 86399) / 86400)
}

func AnalyzeCertificateLifecycle(leaf *x509.Certificate, now time.Time) *CertificateLifecycleAssessment {
	out := &CertificateLifecycleAssessment{
		Status:           "unknown",
		AutomationCaveat: defaultAutomationCaveat,
	}
	if leaf == nil {
		out.Summary = "No leaf certificate observed; certificate lifecycle cannot be evaluated."
		return out
	}

	// Truncate to RFC 5280 whole-second UTC precision to keep classification and display 100% consistent
	// and avoid time.Duration's ~292-year saturation on extreme dates (e.g., year 9999).
	nowUTC := now.UTC().Truncate(time.Second)
	nb := leaf.NotBefore.UTC().Truncate(time.Second)
	na := leaf.NotAfter.UTC().Truncate(time.Second)

	if na.Before(nb) {
		out.Status = "invalid_validity"
		out.Summary = "Malformed leaf certificate: NotAfter precedes NotBefore."
		return out
	}

	deltaSecs := na.Unix() - nb.Unix()
	remSecs := na.Unix() - nowUTC.Unix()
	daysRem := floorDivDays(remSecs)

	applicableCap := sc081CapDaysForIssuance(nb)
	compliantApplicable := isInclusiveValidityWithinCap(deltaSecs, applicableCap)
	displayDays := inclusiveValidityDisplayDays(deltaSecs)

	out.IssuedValiditySeconds = deltaSecs
	out.IssuedValidityDays = displayDays
	out.ExpiresInSeconds = remSecs
	out.DaysRemaining = daysRem
	out.ApplicableCapDays = applicableCap
	out.CompliantWithApplicable = compliantApplicable

	// RFC 5280 §4.1.2.5: certificate is valid THROUGH NotAfter inclusive (expired only when now > NotAfter).
	if nowUTC.After(na) {
		out.Status = "expired"
		out.Summary = fmt.Sprintf("Leaf certificate expired on %s (%d inclusive days issued).", na.Format("2006-01-02"), displayDays)
		return out
	}
	if nowUTC.Before(nb) {
		out.Status = "not_yet_valid"
		out.Summary = fmt.Sprintf("Leaf certificate is not valid until %s (%d inclusive days issued).", nb.Format("2006-01-02"), displayDays)
		return out
	}

	if !compliantApplicable {
		out.Status = "non_compliant_at_issuance"
		out.Summary = fmt.Sprintf("Issued for %d inclusive days (exceeds the %d-day SC-081v3 cap applicable on %s).", displayDays, applicableCap, nb.Format("2006-01-02"))
		return out
	}

	switch {
	case isInclusiveValidityWithinCap(deltaSecs, 47):
		out.Status = "ready_47d"
		out.Summary = fmt.Sprintf("Issued for %d inclusive days (%d days remaining) — already within the 2029-03-15 47-day SC-081v3 cap.", displayDays, daysRem)
	case isInclusiveValidityWithinCap(deltaSecs, 100):
		out.Status = "ready_100d"
		out.NextTighterDeadline = "2029-03-15"
		out.NextTighterMaxDays = 47
		out.Summary = fmt.Sprintf("Issued for %d inclusive days (%d days remaining) — meets the 2027-03-15 100-day cap; must shorten to <=47 days before 2029-03-15.", displayDays, daysRem)
	case isInclusiveValidityWithinCap(deltaSecs, 200):
		out.Status = "ready_200d"
		out.NextTighterDeadline = "2027-03-15"
		out.NextTighterMaxDays = 100
		out.Summary = fmt.Sprintf("Issued for %d inclusive days (%d days remaining) — meets the 2026-03-15 200-day cap; renewals on/after 2027-03-15 must be <=100 days.", displayDays, daysRem)
	default:
		out.Status = "legacy_pre_2026_03_15"
		out.NextTighterDeadline = "2026-03-15"
		out.NextTighterMaxDays = 200
		out.Summary = fmt.Sprintf("Legacy pre-2026-03-15 certificate (%d inclusive days, %d days remaining) — compliant at issuance, but future renewals must follow SC-081v3 caps (200d/100d/47d).", displayDays, daysRem)
	}

	return out
}

func applyCertificateLifecycle(obs *ScanObservation, certs []*x509.Certificate, now time.Time) {
	if obs == nil {
		return
	}
	var leaf *x509.Certificate
	if len(certs) > 0 {
		leaf = certs[0]
	}
	obs.CertificateLifecycle = AnalyzeCertificateLifecycle(leaf, now)
}
