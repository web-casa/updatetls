package tlcp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// Official GB/T 32918.5-2017 sm2p256v1 generator point G and 2G (both mathematically verified on curve).
var (
	sm2Gx, _ = new(big.Int).SetString("32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7", 16)
	sm2Gy, _ = new(big.Int).SetString("BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0", 16)
)

func sm2DoublePoint(x1, y1 *big.Int) (*big.Int, *big.Int) {
	// lambda = (3*x1^2 + a) * (2*y1)^-1 mod p
	num := new(big.Int).Mul(x1, x1)
	num.Mul(num, big.NewInt(3))
	num.Add(num, sm2A)
	num.Mod(num, sm2P)

	den := new(big.Int).Mul(y1, big.NewInt(2))
	den.Mod(den, sm2P)
	denInv := new(big.Int).ModInverse(den, sm2P)

	lam := new(big.Int).Mul(num, denInv)
	lam.Mod(lam, sm2P)

	// x3 = lambda^2 - 2*x1 mod p
	x3 := new(big.Int).Mul(lam, lam)
	x3.Sub(x3, new(big.Int).Mul(x1, big.NewInt(2)))
	x3.Mod(x3, sm2P)

	// y3 = lambda*(x1 - x3) - y1 mod p
	y3 := new(big.Int).Sub(x1, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, y1)
	y3.Mod(y3, sm2P)
	return x3, y3
}

func makeSM2PointBytes(x, y *big.Int) []byte {
	out := make([]byte, 65)
	out[0] = 0x04
	xb := x.Bytes()
	yb := y.Bytes()
	copy(out[33-len(xb):33], xb)
	copy(out[65-len(yb):65], yb)
	return out
}

type testCertOpts struct {
	serial       int64
	issuerCN     string
	subjectCN    string
	pubPoint     []byte
	curveOID     asn1.ObjectIdentifier
	innerSigOID  asn1.ObjectIdentifier
	outerSigOID  asn1.ObjectIdentifier
	notBefore    time.Time
	notAfter     time.Time
	isCA         bool
	hasKU        bool
	kuBits       []byte
	kuBitLen     int
	extraExts    []asn1Extension
	trailingDER  []byte
}

func buildSyntheticSM2CertDER(t *testing.T, opts testCertOpts) []byte {
	t.Helper()
	if opts.curveOID == nil {
		opts.curveOID = oidSM2Curve
	}
	if opts.innerSigOID == nil {
		opts.innerSigOID = oidSM3WithSM2
	}
	if opts.outerSigOID == nil {
		opts.outerSigOID = opts.innerSigOID
	}
	if opts.pubPoint == nil {
		opts.pubPoint = makeSM2PointBytes(sm2Gx, sm2Gy)
	}
	if opts.notBefore.IsZero() {
		opts.notBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	if opts.notAfter.IsZero() {
		opts.notAfter = time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	}

	makeName := func(cn string) asn1.RawValue {
		name := pkix.Name{CommonName: cn, Organization: []string{"UpdateTLS Test"}}.ToRDNSequence()
		b, err := asn1.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: b}
	}

	curveBytes, err := asn1.Marshal(opts.curveOID)
	if err != nil {
		t.Fatal(err)
	}
	nbBytes, err := asn1.Marshal(opts.notBefore)
	if err != nil {
		t.Fatal(err)
	}
	naBytes, err := asn1.Marshal(opts.notAfter)
	if err != nil {
		t.Fatal(err)
	}

	var exts []asn1Extension
	bcVal, _ := asn1.Marshal(asn1BasicConstraints{IsCA: opts.isCA})
	exts = append(exts, asn1Extension{ID: oidExtBasicConstraint, Critical: true, Value: bcVal})
	if opts.hasKU {
		kuVal, _ := asn1.Marshal(asn1.BitString{Bytes: opts.kuBits, BitLength: opts.kuBitLen})
		exts = append(exts, asn1Extension{ID: oidExtKeyUsage, Critical: true, Value: kuVal})
	}
	exts = append(exts, opts.extraExts...)

	tbs := asn1TBSCertificate{
		Version:      2,
		SerialNumber: big.NewInt(opts.serial),
		Signature:    asn1AlgID{Algorithm: opts.innerSigOID},
		Issuer:       makeName(opts.issuerCN),
		Validity: asn1Validity{
			NotBefore: asn1.RawValue{FullBytes: nbBytes},
			NotAfter:  asn1.RawValue{FullBytes: naBytes},
		},
		Subject: makeName(opts.subjectCN),
		SubjectPublicKey: asn1SPKI{
			Algorithm: asn1AlgID{
				Algorithm:  oidECPublicKey,
				Parameters: asn1.RawValue{FullBytes: curveBytes},
			},
			PublicKey: asn1.BitString{Bytes: opts.pubPoint, BitLength: len(opts.pubPoint) * 8},
		},
		Extensions: exts,
	}

	cert := asn1Cert{
		TBSCertificate:     tbs,
		SignatureAlgorithm: asn1AlgID{Algorithm: opts.outerSigOID},
		SignatureValue:     asn1.BitString{Bytes: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, BitLength: 64},
	}
	der, err := asn1.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	return append(der, opts.trailingDER...)
}

func wrapCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCheckDualCertPEM_ValidPairAndCADNMatch(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	x2, y2 := sm2DoublePoint(sm2Gx, sm2Gy)
	x3, y3 := sm2DoublePoint(x2, y2)

	caPEM := wrapCertPEM(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 1, issuerCN: "GM Test Root CA", subjectCN: "GM Test Root CA",
		pubPoint: makeSM2PointBytes(x3, y3), isCA: true, hasKU: true, kuBits: []byte{0x04}, kuBitLen: 6,
	}))
	signPEM := wrapCertPEM(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 101, issuerCN: "GM Test Root CA", subjectCN: "sign.gm.example.cn",
		pubPoint: makeSM2PointBytes(sm2Gx, sm2Gy), hasKU: true, kuBits: []byte{0x80}, kuBitLen: 1, // digitalSignature
	}))
	encPEM := wrapCertPEM(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 102, issuerCN: "GM Test Root CA", subjectCN: "enc.gm.example.cn",
		pubPoint: makeSM2PointBytes(x2, y2), hasKU: true, kuBits: []byte{0x28}, kuBitLen: 5, // keyEncipherment + keyAgreement
	}))

	res := CheckDualCertPEM(signPEM, encPEM, caPEM, now)
	if !res.StructureValid || !res.RoleCompatible {
		t.Fatalf("expected valid dual-cert pair, got issues=%v warnings=%v", res.Issues, res.Warnings)
	}
	if res.ChainNameMatch != "matched" {
		t.Fatalf("expected ChainNameMatch=matched, got %q", res.ChainNameMatch)
	}
	if res.CryptographicallyVerified {
		t.Fatal("pure-Go static check must NEVER claim CryptographicallyVerified=true")
	}
	if !res.SignCert.SM2PointValid || !res.EncCert.SM2PointValid {
		t.Fatal("expected valid SM2 curve points")
	}
}

func TestCheckDualCertPEM_RejectsDuplicateSharedKeyAndConflictingIdentity(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	x2, y2 := sm2DoublePoint(sm2Gx, sm2Gy)

	signPEM := wrapCertPEM(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 101, issuerCN: "CA-A", subjectCN: "gm.example.cn",
		pubPoint: makeSM2PointBytes(sm2Gx, sm2Gy), hasKU: true, kuBits: []byte{0x80}, kuBitLen: 1,
	}))

	// 1. Byte-identical cert reused for both sign & enc
	dup := CheckDualCertPEM(signPEM, signPEM, nil, now)
	if dup.RoleCompatible || !strings.Contains(strings.Join(dup.Issues, " "), "byte-identical") {
		t.Fatalf("expected byte-identical rejection, got roleCompatible=%v issues=%v", dup.RoleCompatible, dup.Issues)
	}

	// 2. Different certs sharing the exact same SM2 public key (SPKI)
	sharedKeyEnc := wrapCertPEM(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 102, issuerCN: "CA-A", subjectCN: "gm.example.cn",
		pubPoint: makeSM2PointBytes(sm2Gx, sm2Gy), hasKU: true, kuBits: []byte{0x20}, kuBitLen: 3,
	}))
	shared := CheckDualCertPEM(signPEM, sharedKeyEnc, nil, now)
	if shared.RoleCompatible || !strings.Contains(strings.Join(shared.Issues, " "), "same SM2 public key") {
		t.Fatalf("expected shared SPKI rejection, got roleCompatible=%v issues=%v", shared.RoleCompatible, shared.Issues)
	}

	// 3. Same Issuer + same Serial with different DER/keys => RFC 5280 identity conflict
	conflictEnc := wrapCertPEM(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 101, issuerCN: "CA-A", subjectCN: "enc.gm.example.cn",
		pubPoint: makeSM2PointBytes(x2, y2), hasKU: true, kuBits: []byte{0x20}, kuBitLen: 3,
	}))
	conf := CheckDualCertPEM(signPEM, conflictEnc, nil, now)
	if conf.RoleCompatible || !strings.Contains(strings.Join(conf.Issues, " "), "conflicting certificate identity") {
		t.Fatalf("expected same-issuer/same-serial conflict rejection, got %v", conf.Issues)
	}

	// 4. Different Issuers + same Serial => ALLOWED per RFC 5280
	diffIssuerEnc := wrapCertPEM(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 101, issuerCN: "CA-B", subjectCN: "enc.gm.example.cn",
		pubPoint: makeSM2PointBytes(x2, y2), hasKU: true, kuBits: []byte{0x20}, kuBitLen: 3,
	}))
	okDiff := CheckDualCertPEM(signPEM, diffIssuerEnc, nil, now)
	if !okDiff.RoleCompatible {
		t.Fatalf("same serial across DIFFERENT issuers must be allowed per RFC 5280, got issues=%v", okDiff.Issues)
	}
}

func TestInspectDERCertificate_FailClosedASN1Guards(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	// 1. Off-curve SM2 point must fail StructureValid
	badPt := makeSM2PointBytes(sm2Gx, new(big.Int).Add(sm2Gy, big.NewInt(1)))
	offCurve := InspectDERCertificate(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 1, issuerCN: "CA", subjectCN: "bad", pubPoint: badPt, hasKU: true, kuBits: []byte{0x80}, kuBitLen: 1,
	}), "sign", now)
	if offCurve.StructureValid || !strings.Contains(offCurve.ParseError, "invalid SM2 public key point") {
		t.Fatalf("expected off-curve SM2 point rejection, got valid=%v err=%q", offCurve.StructureValid, offCurve.ParseError)
	}

	// 2. Trailing bytes after DER must fail
	trailing := InspectDERCertificate(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 2, issuerCN: "CA", subjectCN: "trail", hasKU: true, kuBits: []byte{0x80}, kuBitLen: 1, trailingDER: []byte{0x00, 0x01},
	}), "sign", now)
	if trailing.StructureValid || !strings.Contains(trailing.ParseError, "trailing") {
		t.Fatalf("expected trailing DER rejection, got valid=%v err=%q", trailing.StructureValid, trailing.ParseError)
	}

	// 3. Inner/outer signature algorithm mismatch must fail
	mismatch := InspectDERCertificate(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 3, issuerCN: "CA", subjectCN: "sig", innerSigOID: oidSM3WithSM2, outerSigOID: oidECDSAWithSHA256,
		hasKU: true, kuBits: []byte{0x80}, kuBitLen: 1,
	}), "sign", now)
	if mismatch.StructureValid || !strings.Contains(mismatch.ParseError, "mismatch") {
		t.Fatalf("expected inner/outer sigAlg mismatch rejection, got valid=%v err=%q", mismatch.StructureValid, mismatch.ParseError)
	}

	// 4. Unknown critical extension must fail
	unkCrit := InspectDERCertificate(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 4, issuerCN: "CA", subjectCN: "crit", hasKU: true, kuBits: []byte{0x80}, kuBitLen: 1,
		extraExts: []asn1Extension{{ID: asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6}, Critical: true, Value: []byte{0x05, 0x00}}},
	}), "sign", now)
	if unkCrit.StructureValid || !strings.Contains(unkCrit.ParseError, "critical X.509 extension") {
		t.Fatalf("expected unknown critical ext rejection, got valid=%v err=%q", unkCrit.StructureValid, unkCrit.ParseError)
	}

	// 5. Duplicate extension OID must fail
	kuVal, _ := asn1.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
	dupExt := InspectDERCertificate(buildSyntheticSM2CertDER(t, testCertOpts{
		serial: 5, issuerCN: "CA", subjectCN: "dupext", hasKU: true, kuBits: []byte{0x80}, kuBitLen: 1,
		extraExts: []asn1Extension{{ID: oidExtKeyUsage, Critical: false, Value: kuVal}},
	}), "sign", now)
	if dupExt.StructureValid || !strings.Contains(dupExt.ParseError, "duplicate") {
		t.Fatalf("expected duplicate extension rejection, got valid=%v err=%q", dupExt.StructureValid, dupExt.ParseError)
	}

	// 6. Standard Go P-256 cert is recognized as ECDSA-P256 and rejected as non-SM2 in CheckSingleCertPEM
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "p256.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	single := CheckSingleCertPEM(wrapCertPEM(der), nil, now)
	if !single.StructureValid || single.RoleCompatible || single.SingleCert.PublicKeyAlg != "ECDSA-P256" {
		t.Fatalf("expected valid DER P-256 cert rejected as non-SM2, got %+v", single)
	}
}
