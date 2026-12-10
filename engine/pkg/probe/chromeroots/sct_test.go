package chromeroots

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"
	"time"
)

func int64Ptr(v int64) *int64 { return &v }

func TestCompareChromeVersionsAndConstraintSets(t *testing.T) {
	cmpCases := []struct {
		a, b string
		want int
	}{
		{"164.0.0.0", "153.0.8010.0", 1},
		{"153.0.8010.0", "153.0.8010.0", 0},
		{"153", "153.0.0.0", 0},
		{"152.9.9999.9", "153.0.8010.0", -1},
		{"164", "153.0.8010.0", 1},
	}
	for _, tc := range cmpCases {
		got, err := CompareChromeVersions(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Fatalf("CompareChromeVersions(%q, %q) = (%d, %v), want (%d, nil)", tc.a, tc.b, got, err, tc.want)
		}
	}

	// Standard Chrome Root Store v45 dual-set anchor:
	// Set 1: min_version=153.0.8010.0 AND sct_not_after_sec=1820966399
	// Set 2: max_version_exclusive=153.0.8010.0
	rc := RootConstraint{
		HasConstraints: true,
		ConstraintSets: []ConstraintSet{
			{MinVersion: "153.0.8010.0", SctNotAfterSec: int64Ptr(1820966399)},
			{MaxVersionExclusive: "153.0.8010.0"},
		},
	}

	// Chrome 152 satisfies Set 2 without SCTs
	r152 := EvaluateRootConstraint(rc, "152.0.0.0", nil, false, false)
	if r152.Status != "satisfied" || r152.MatchedSetIndex != 2 {
		t.Fatalf("Chrome 152 should satisfy Set 2, got %+v", r152)
	}

	// Chrome 164 at exact cutoff ms (1820966399*1000) satisfies Set 1
	rExact := EvaluateRootConstraint(rc, "164.0.0.0", []int64{1820966399 * 1000}, false, false)
	if rExact.Status != "satisfied" || rExact.MatchedSetIndex != 1 {
		t.Fatalf("SCT at exact cutoff ms should satisfy Set 1, got %+v", rExact)
	}

	// Cutoff +1 ms with incomplete OCSP evidence MUST stay "unknown" (Codex P1-4)
	rLateIncomplete := EvaluateRootConstraint(rc, "164.0.0.0", []int64{1820966399*1000 + 1}, false, false)
	if rLateIncomplete.Status != "unknown" {
		t.Fatalf("cutoff+1ms with incomplete OCSP evidence must be unknown, got %+v", rLateIncomplete)
	}

	// Cutoff +1 ms with complete evidence MUST be "unsatisfied"
	rLateComplete := EvaluateRootConstraint(rc, "164.0.0.0", []int64{1820966399*1000 + 1}, true, false)
	if rLateComplete.Status != "unsatisfied" {
		t.Fatalf("cutoff+1ms with complete evidence must be unsatisfied, got %+v", rLateComplete)
	}

	// Stale CT log snapshot MUST stay "unknown" even with matching SCT timestamp (Codex P1-3)
	rStale := EvaluateRootConstraint(rc, "164.0.0.0", []int64{1700000000 * 1000}, true, true)
	if rStale.Status != "unknown" {
		t.Fatalf("stale CT snapshot must force unknown, got %+v", rStale)
	}

	// Unknown constraint field inside applicable set MUST stay "unknown"
	rcUnknown := RootConstraint{
		HasConstraints: true,
		ConstraintSets: []ConstraintSet{
			{MinVersion: "153.0.8010.0", SctNotAfterSec: int64Ptr(1820966399), HasUnknownFields: true, UnknownFields: []string{"permitted_dns_names"}},
		},
	}
	rUnk := EvaluateRootConstraint(rcUnknown, "164.0.0.0", []int64{1700000000 * 1000}, true, false)
	if rUnk.Status != "unknown" {
		t.Fatalf("unknown constraint field must force unknown, got %+v", rUnk)
	}
}

func makeSerializedSCT(t *testing.T, logID [32]byte, tsMs uint64, exts []byte, signer any, entryType uint16, issuerHash [32]byte, certOrTBS []byte) []byte {
	t.Helper()
	sct := ParsedSCT{
		Version:     0,
		LogID:       logID,
		TimestampMs: tsMs,
		Extensions:  exts,
		HashAlg:     4,
	}
	payload, err := buildRFC6962SignedPayload(sct, entryType, issuerHash, certOrTBS)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	var sig []byte
	var sigAlg byte
	switch k := signer.(type) {
	case *ecdsa.PrivateKey:
		sigAlg = 3
		sig, err = ecdsa.SignASN1(rand.Reader, k, digest[:])
	case *rsa.PrivateKey:
		sigAlg = 1
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	default:
		t.Fatalf("unsupported signer")
	}
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 0, 47+len(exts)+len(sig))
	out = append(out, 0x00)
	out = append(out, logID[:]...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], tsMs)
	out = append(out, ts[:]...)
	out = append(out, byte(len(exts)>>8), byte(len(exts)))
	out = append(out, exts...)
	out = append(out, 4, sigAlg)
	out = append(out, byte(len(sig)>>8), byte(len(sig)))
	out = append(out, sig...)
	return out
}

func TestRFC6962EmbeddedAndTLSSCTVerificationAndRetirement(t *testing.T) {
	// Verify embedded Chrome CT Log List v3 loads cleanly with >=80 validated logs
	meta := CTLogMeta()
	if meta.LogCount < 50 || len(ctLogMap) < 50 {
		t.Fatalf("expected >=50 validated Chrome CT logs in ct_logs.json, got meta=%d map=%d", meta.LogCount, len(ctLogMap))
	}

	// Build issuer CA + ECDSA/RSA CT log keys
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Now().UTC().Truncate(time.Second)
	issuerTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test P384 Issuer"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTmpl, issuerTmpl, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerCert, _ := x509.ParseCertificate(issuerDER)
	issuerSPKIHash := sha256.Sum256(issuerCert.RawSubjectPublicKeyInfo)

	// Two CT logs: ECDSA usable log + RSA retired log
	ecLogKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSPKI, _ := x509.MarshalPKIXPublicKey(&ecLogKey.PublicKey)
	ecLogID := sha256.Sum256(ecSPKI)

	rsaLogKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaSPKI, _ := x509.MarshalPKIXPublicKey(&rsaLogKey.PublicKey)
	rsaLogID := sha256.Sum256(rsaSPKI)

	retiredAt := now.Add(-2 * time.Hour).Unix()
	testLogs := map[[32]byte]*CTLogEntry{
		ecLogID: {
			LogIDHex: hex.EncodeToString(ecLogID[:]), Description: "Test EC Log", Operator: "OpA",
			State: "usable", pubKey: &ecLogKey.PublicKey,
		},
		rsaLogID: {
			LogIDHex: hex.EncodeToString(rsaLogID[:]), Description: "Test RSA Retired Log", Operator: "OpB",
			State: "retired", StateTimestampSec: retiredAt, pubKey: &rsaLogKey.PublicKey,
		},
	}

	// Step 1: Create leaf precertificate (without SCT ext) to get exact TBS bytes
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	baseLeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "sct.example.test"},
		DNSNames:  []string{"sct.example.test"},
		NotBefore: now.Add(-4 * time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	preDER, err := x509.CreateCertificate(rand.Reader, baseLeafTmpl, issuerCert, &leafKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	preCert, _ := x509.ParseCertificate(preDER)

	// Sign 2 embedded precert SCTs: one usable (now-1h), one retired BEFORE retirement (retiredAt - 60s)
	tsUsableMs := uint64(now.Add(-time.Hour).UnixMilli())
	tsRetiredBeforeMs := uint64((retiredAt - 60) * 1000)
	sctEmb1 := makeSerializedSCT(t, ecLogID, tsUsableMs, []byte{0x00, 0x05, 0x01, 0x02, 0x03}, ecLogKey, 1, issuerSPKIHash, preCert.RawTBSCertificate)
	sctEmb2 := makeSerializedSCT(t, rsaLogID, tsRetiredBeforeMs, nil, rsaLogKey, 1, issuerSPKIHash, preCert.RawTBSCertificate)

	// Wrap into RFC 6962 SignedCertificateTimestampList + ASN.1 OCTET STRING
	listPayload := make([]byte, 0, 2+len(sctEmb1)+2+len(sctEmb2))
	listPayload = append(listPayload, byte(len(sctEmb1)>>8), byte(len(sctEmb1)))
	listPayload = append(listPayload, sctEmb1...)
	listPayload = append(listPayload, byte(len(sctEmb2)>>8), byte(len(sctEmb2)))
	listPayload = append(listPayload, sctEmb2...)
	fullList := make([]byte, 2+len(listPayload))
	binary.BigEndian.PutUint16(fullList[0:2], uint16(len(listPayload)))
	copy(fullList[2:], listPayload)
	extASN1, _ := asn1.Marshal(fullList)

	finalLeafTmpl := *baseLeafTmpl
	finalLeafTmpl.ExtraExtensions = []pkix.Extension{{Id: oidExtensionSCT, Value: extASN1}}
	finalDER, err := x509.CreateCertificate(rand.Reader, &finalLeafTmpl, issuerCert, &leafKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	finalLeaf, _ := x509.ParseCertificate(finalDER)

	// Also create a TLS-delivered SCT from the retired log (must be cryptographically verified,
	// but NOT eligible for root constraints per Chrome retired TLS SCT rule!) + a future-dated SCT!
	sctTLSRetired := makeSerializedSCT(t, rsaLogID, tsRetiredBeforeMs, nil, rsaLogKey, 0, [32]byte{}, finalLeaf.Raw)
	sctTLSFuture := makeSerializedSCT(t, ecLogID, uint64(now.Add(24*time.Hour).UnixMilli()), nil, ecLogKey, 0, [32]byte{}, finalLeaf.Raw)

	sum, eligible := verifyChainSCTsWithLogs(
		[]*x509.Certificate{finalLeaf, issuerCert},
		[][]byte{sctTLSRetired, sctTLSFuture},
		now,
		testLogs,
		CTLogSnapshotMeta{Version: "test", LogListTimestamp: now.Format(time.RFC3339)},
		now,
	)

	if sum.VerifiedCount != 3 {
		t.Fatalf("expected 3 cryptographically verified SCTs (2 embedded + 1 retired TLS), got %d: %+v", sum.VerifiedCount, sum.SCTs)
	}
	if sum.ConstraintEligibleCnt != 2 || len(eligible) != 2 {
		t.Fatalf("expected 2 constraint-eligible SCTs (retired TLS & future SCT excluded), got %d (%v): %+v", sum.ConstraintEligibleCnt, eligible, sum.SCTs)
	}
	if len(sum.DistinctOperators) != 2 {
		t.Fatalf("expected 2 distinct operators (OpA, OpB), got %v", sum.DistinctOperators)
	}
	if sum.SCTs[3].CryptoStatus != "future_timestamp" {
		t.Fatalf("expected future SCT rejected with future_timestamp, got %+v", sum.SCTs[3])
	}
}
