package tlcp

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
	"time"
)

const (
	MaxGMCertPEMBytes = 1 * 1024 * 1024 // 1 MiB read bound per PEM file
	MaxGMCertBlocks   = 16              // Max PEM CERTIFICATE blocks per file
	MaxGMCertDERBytes = 64 * 1024       // 64 KiB cap per DER certificate
	ExpiringSoonDays  = 30
)

// Standard ASN.1 OIDs for GM/T SM2/SM3 and international X.509 certificate inspection.
var (
	oidECPublicKey        = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSM2Curve           = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 301}
	oidSM3WithSM2         = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 501}
	oidP256Curve          = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidP384Curve          = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidP521Curve          = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	oidRSAEncryption      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidEd25519            = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidMLDSA44            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidSHA256WithRSA      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidSHA1WithRSA        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidECDSAWithSHA256    = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384    = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512    = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidExtKeyUsage        = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtBasicConstraint = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtExtendedKU      = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidExtSubjectKeyID    = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidExtAuthorityKeyID  = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidExtSAN             = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtPolicies        = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidExtCRLDP           = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidExtNameConstraints = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidExtAIA             = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidEKUServerAuth      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidEKUClientAuth      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
)

// Official GB/T 32918.5-2017 / GM/T 0003.5-2012 sm2p256v1 curve parameters for on-curve point validation.
var (
	sm2P, _ = new(big.Int).SetString("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF", 16)
	sm2A, _ = new(big.Int).SetString("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC", 16)
	sm2B, _ = new(big.Int).SetString("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93", 16)
)

// GMCertInspection holds strictly bounded, fail-closed ASN.1 X.509 metadata for a single certificate.
type GMCertInspection struct {
	Role               string   `json:"role,omitempty"` // "sign" | "enc" | "leaf" | "ca"
	StructureValid     bool     `json:"structureValid"`
	ParseError         string   `json:"parseError,omitempty"`
	Version            int      `json:"version,omitempty"`
	SerialHex          string   `json:"serialHex,omitempty"`
	Subject            string   `json:"subject,omitempty"`
	Issuer             string   `json:"issuer,omitempty"`
	PublicKeyAlg       string   `json:"publicKeyAlg,omitempty"`
	PublicKeyCurveOID  string   `json:"publicKeyCurveOid,omitempty"`
	SM2PointValid      bool     `json:"sm2PointValid,omitempty"`
	SignatureAlg       string   `json:"signatureAlg,omitempty"`
	SignatureAlgOID    string   `json:"signatureAlgOid,omitempty"`
	NotBefore          string   `json:"notBefore,omitempty"`
	NotAfter           string   `json:"notAfter,omitempty"`
	Expired            bool     `json:"expired"`
	NotYetValid        bool     `json:"notYetValid"`
	ExpiringSoon       bool     `json:"expiringSoon"`
	IsCA               bool     `json:"isCa"`
	HasKeyUsage        bool     `json:"hasKeyUsage"`
	KeyUsage           []string `json:"keyUsage,omitempty"`
	ExtKeyUsage        []string `json:"extKeyUsage,omitempty"`
	FingerprintSHA256  string   `json:"fingerprintSha256,omitempty"`
	SPKISHA256         string   `json:"spkiSha256,omitempty"`
	ExtraChainCerts    int      `json:"extraChainCerts,omitempty"`
	Issues             []string `json:"issues,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
	// Lossless DER DN hashes for exact RFC 5280 Issuer+Serial & CA Subject matching (Codex P2-1).
	issuerDERHash  string
	subjectDERHash string
}

// DualCertCheckResult aggregates fail-closed static structural & role checks for a TLCP 1.1 SM2 dual-cert pair.
// Explicitly separates structural validity, role compatibility, DN name match, and cryptographic verification.
type DualCertCheckResult struct {
	Schema                  string            `json:"schema"`
	CheckedAt               string            `json:"checkedAt"`
	Profile                 string            `json:"profile"` // "GB/T 38636-2020 TLCP 1.1 Dual-Cert" | "Single GM/T X.509"
	StructureValid          bool              `json:"structureValid"`
	RoleCompatible          bool              `json:"roleCompatible"`
	ChainNameMatch          string            `json:"chainNameMatch"`          // "matched" | "mismatch" | "not_checked"
	CryptographicallyVerified bool            `json:"cryptographicallyVerified"` // Always false in pure-Go static mode
	CryptoVerifyNote        string            `json:"cryptoVerifyNote"`
	SignCert                *GMCertInspection `json:"signCert,omitempty"`
	EncCert                 *GMCertInspection `json:"encCert,omitempty"`
	SingleCert              *GMCertInspection `json:"singleCert,omitempty"`
	Issues                  []string          `json:"issues,omitempty"`
	Warnings                []string          `json:"warnings,omitempty"`
	Summary                 string            `json:"summary"`
}

type asn1Cert struct {
	Raw                asn1.RawContent
	TBSCertificate     asn1TBSCertificate
	SignatureAlgorithm asn1AlgID
	SignatureValue     asn1.BitString
}

type asn1TBSCertificate struct {
	Raw                asn1.RawContent
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	Signature          asn1AlgID
	Issuer             asn1.RawValue
	Validity           asn1Validity
	Subject            asn1.RawValue
	SubjectPublicKey   asn1SPKI
	IssuerUniqueID     asn1.BitString  `asn1:"optional,tag:1"`
	SubjectUniqueID    asn1.BitString  `asn1:"optional,tag:2"`
	Extensions         []asn1Extension `asn1:"optional,explicit,tag:3"`
}

type asn1AlgID struct {
	Raw        asn1.RawContent
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type asn1Validity struct {
	Raw       asn1.RawContent
	NotBefore asn1.RawValue
	NotAfter  asn1.RawValue
}

type asn1SPKI struct {
	Raw       asn1.RawContent
	Algorithm asn1AlgID
	PublicKey asn1.BitString
}

type asn1Extension struct {
	Raw      asn1.RawContent
	ID       asn1.ObjectIdentifier
	Critical bool `asn1:"optional"`
	Value    []byte
}

type asn1BasicConstraints struct {
	Raw        asn1.RawContent
	IsCA       bool `asn1:"optional"`
	MaxPathLen int  `asn1:"optional,default:-1"`
}

// InspectPEMCertificate parses the leaf (first) CERTIFICATE block from a bounded PEM payload using strict ASN.1 DER rules.
func InspectPEMCertificate(pemBytes []byte, role string, now time.Time) *GMCertInspection {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res := &GMCertInspection{Role: role}
	if len(pemBytes) == 0 {
		res.ParseError = "empty PEM input"
		res.Issues = append(res.Issues, "empty PEM input")
		return res
	}
	if len(pemBytes) > MaxGMCertPEMBytes {
		res.ParseError = fmt.Sprintf("PEM input exceeds %d byte safety limit", MaxGMCertPEMBytes)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}

	var derBlocks [][]byte
	rest := pemBytes
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			if bytes.Contains(rest, []byte("-----BEGIN ")) {
				res.ParseError = "truncated or malformed PEM block detected"
				res.Issues = append(res.Issues, res.ParseError)
				return res
			}
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if len(derBlocks) >= MaxGMCertBlocks {
			res.ParseError = fmt.Sprintf("PEM bundle exceeds max %d certificate blocks", MaxGMCertBlocks)
			res.Issues = append(res.Issues, res.ParseError)
			return res
		}
		derBlocks = append(derBlocks, blk.Bytes)
	}
	if len(derBlocks) == 0 {
		res.ParseError = "no PEM CERTIFICATE block found"
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}

	out := InspectDERCertificate(derBlocks[0], role, now)
	if len(derBlocks) > 1 {
		out.ExtraChainCerts = len(derBlocks) - 1
	}
	return out
}

// InspectDERCertificate performs strict fail-closed ASN.1 X.509 parsing, SM2 curve-point validation,
// duplicate/unknown-critical extension rejection, and inner/outer signature algorithm consistency verification.
func InspectDERCertificate(der []byte, role string, now time.Time) *GMCertInspection {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res := &GMCertInspection{Role: role}
	if len(der) == 0 || len(der) > MaxGMCertDERBytes {
		res.ParseError = fmt.Sprintf("DER certificate length %d out of bounds (1..%d)", len(der), MaxGMCertDERBytes)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}

	var cert asn1Cert
	rest, err := asn1.Unmarshal(der, &cert)
	if err != nil {
		res.ParseError = fmt.Sprintf("invalid ASN.1 X.509 structure: %v", err)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	if len(rest) != 0 {
		res.ParseError = fmt.Sprintf("trailing non-DER bytes after certificate (%d bytes)", len(rest))
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}

	// Fail-closed nested SEQUENCE element count checks (Go asn1.Unmarshal silently ignores extra SEQUENCE elements — Codex P1-1)
	if n, sErr := countSequenceElements(cert.Raw); sErr != nil || n != 3 {
		res.ParseError = fmt.Sprintf("invalid Certificate SEQUENCE element count (%d, want 3)", n)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	if n, sErr := countSequenceElements(cert.TBSCertificate.Validity.Raw); sErr != nil || n != 2 {
		res.ParseError = fmt.Sprintf("invalid Validity SEQUENCE element count (%d, want 2)", n)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	if n, sErr := countSequenceElements(cert.TBSCertificate.SubjectPublicKey.Raw); sErr != nil || n != 2 {
		res.ParseError = fmt.Sprintf("invalid SubjectPublicKeyInfo SEQUENCE element count (%d, want 2)", n)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	if n, sErr := countSequenceElements(cert.SignatureAlgorithm.Raw); sErr != nil || n < 1 || n > 2 {
		res.ParseError = fmt.Sprintf("invalid outer SignatureAlgorithm SEQUENCE element count (%d)", n)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	if err := validateTBSCertificateElements(cert.TBSCertificate); err != nil {
		res.ParseError = err.Error()
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}

	// Version check (0=v1, 1=v2, 2=v3)
	if cert.TBSCertificate.Version < 0 || cert.TBSCertificate.Version > 2 {
		res.ParseError = fmt.Sprintf("unsupported X.509 version %d", cert.TBSCertificate.Version+1)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	res.Version = cert.TBSCertificate.Version + 1

	// SignatureValue bitstring padding check
	if err := validateBitStringPadding(cert.SignatureValue); err != nil {
		res.ParseError = fmt.Sprintf("malformed certificate signature BIT STRING: %v", err)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	if err := validateBitStringPadding(cert.TBSCertificate.SubjectPublicKey.PublicKey); err != nil {
		res.ParseError = fmt.Sprintf("malformed SubjectPublicKey BIT STRING: %v", err)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}

	// RFC 5280 §4.1.1.2 / §4.1.2.3: complete inner TBS AlgorithmIdentifier (OID + parameters) must match outer Certificate
	if !bytes.Equal(cert.SignatureAlgorithm.Raw, cert.TBSCertificate.Signature.Raw) {
		res.ParseError = fmt.Sprintf("signature AlgorithmIdentifier mismatch between TBS (%s) and outer Certificate (%s)",
			cert.TBSCertificate.Signature.Algorithm.String(), cert.SignatureAlgorithm.Algorithm.String())
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}

	// Serial number
	if cert.TBSCertificate.SerialNumber == nil {
		res.ParseError = "missing certificate serialNumber"
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	res.SerialHex = strings.ToLower(cert.TBSCertificate.SerialNumber.Text(16))

	// Fingerprints (raw DER, raw SPKI, and lossless raw Issuer/Subject DN hashes)
	fp := sha256.Sum256(der)
	res.FingerprintSHA256 = hex.EncodeToString(fp[:])
	spkiFP := sha256.Sum256(cert.TBSCertificate.SubjectPublicKey.Raw)
	res.SPKISHA256 = hex.EncodeToString(spkiFP[:])
	issHash := sha256.Sum256(cert.TBSCertificate.Issuer.FullBytes)
	res.issuerDERHash = hex.EncodeToString(issHash[:])
	subHash := sha256.Sum256(cert.TBSCertificate.Subject.FullBytes)
	res.subjectDERHash = hex.EncodeToString(subHash[:])

	// Subject & Issuer DN
	issuerStr, err := formatASN1Name(cert.TBSCertificate.Issuer.FullBytes)
	if err != nil {
		res.ParseError = fmt.Sprintf("invalid issuer DN: %v", err)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	subjectStr, err := formatASN1Name(cert.TBSCertificate.Subject.FullBytes)
	if err != nil {
		res.ParseError = fmt.Sprintf("invalid subject DN: %v", err)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	res.Issuer = issuerStr
	res.Subject = subjectStr

	// Validity bounds
	nb, err := parseASN1Time(cert.TBSCertificate.Validity.NotBefore)
	if err != nil {
		res.ParseError = fmt.Sprintf("invalid notBefore time: %v", err)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	na, err := parseASN1Time(cert.TBSCertificate.Validity.NotAfter)
	if err != nil {
		res.ParseError = fmt.Sprintf("invalid notAfter time: %v", err)
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	if na.Before(nb) {
		res.ParseError = "certificate validity window inverted (notAfter < notBefore)"
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	res.NotBefore = nb.UTC().Format(time.RFC3339)
	res.NotAfter = na.UTC().Format(time.RFC3339)
	if now.After(na) {
		res.Expired = true
		res.Issues = append(res.Issues, fmt.Sprintf("certificate expired at %s", res.NotAfter))
	} else if now.Before(nb) {
		res.NotYetValid = true
		res.Issues = append(res.Issues, fmt.Sprintf("certificate not yet valid until %s", res.NotBefore))
	} else if na.Sub(now) <= time.Duration(ExpiringSoonDays)*24*time.Hour {
		res.ExpiringSoon = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("certificate expires within %d days (%s)", ExpiringSoonDays, res.NotAfter))
	}

	// Signature algorithm name
	res.SignatureAlgOID = cert.SignatureAlgorithm.Algorithm.String()
	res.SignatureAlg = mapSigAlgOID(cert.SignatureAlgorithm.Algorithm)

	// Public key algorithm + SM2 curve point validation
	pkAlg, curveOID, sm2OK, pkErr := inspectPublicKey(cert.TBSCertificate.SubjectPublicKey)
	if pkErr != nil {
		res.ParseError = pkErr.Error()
		res.Issues = append(res.Issues, res.ParseError)
		return res
	}
	res.PublicKeyAlg = pkAlg
	res.PublicKeyCurveOID = curveOID
	res.SM2PointValid = sm2OK

	// Extensions: fail-closed on duplicates, extra SEQUENCE fields, trailing DER, or unparsed critical extensions (Codex P1-1)
	seenExt := make(map[string]bool)
	for _, ext := range cert.TBSCertificate.Extensions {
		if n, sErr := countSequenceElements(ext.Raw); sErr != nil || n < 2 || n > 3 {
			res.ParseError = fmt.Sprintf("malformed Extension SEQUENCE element count (%d)", n)
			res.Issues = append(res.Issues, res.ParseError)
			return res
		}
		oidStr := ext.ID.String()
		if seenExt[oidStr] {
			res.ParseError = fmt.Sprintf("duplicate X.509 extension OID %s", oidStr)
			res.Issues = append(res.Issues, res.ParseError)
			return res
		}
		seenExt[oidStr] = true

		switch {
		case ext.ID.Equal(oidExtKeyUsage):
			var bs asn1.BitString
			extRest, uErr := asn1.Unmarshal(ext.Value, &bs)
			if uErr != nil || len(extRest) != 0 {
				res.ParseError = "malformed KeyUsage extension DER"
				res.Issues = append(res.Issues, res.ParseError)
				return res
			}
			if padErr := validateBitStringPadding(bs); padErr != nil {
				res.ParseError = fmt.Sprintf("malformed KeyUsage BIT STRING: %v", padErr)
				res.Issues = append(res.Issues, res.ParseError)
				return res
			}
			res.HasKeyUsage = true
			res.KeyUsage = decodeKeyUsageBits(bs)

		case ext.ID.Equal(oidExtBasicConstraint):
			var bc asn1BasicConstraints
			extRest, uErr := asn1.Unmarshal(ext.Value, &bc)
			if uErr != nil || len(extRest) != 0 {
				res.ParseError = "malformed BasicConstraints extension DER"
				res.Issues = append(res.Issues, res.ParseError)
				return res
			}
			if n, sErr := countSequenceElements(bc.Raw); sErr != nil || n > 2 {
				res.ParseError = fmt.Sprintf("malformed BasicConstraints SEQUENCE element count (%d)", n)
				res.Issues = append(res.Issues, res.ParseError)
				return res
			}
			res.IsCA = bc.IsCA

		case ext.ID.Equal(oidExtExtendedKU):
			var oids []asn1.ObjectIdentifier
			extRest, uErr := asn1.Unmarshal(ext.Value, &oids)
			if uErr != nil || len(extRest) != 0 {
				res.ParseError = "malformed ExtendedKeyUsage extension DER"
				res.Issues = append(res.Issues, res.ParseError)
				return res
			}
			for _, u := range oids {
				res.ExtKeyUsage = append(res.ExtKeyUsage, mapEKUOID(u))
			}

		case ext.ID.Equal(oidExtSAN), ext.ID.Equal(oidExtNameConstraints), ext.ID.Equal(oidExtPolicies), ext.ID.Equal(oidExtCRLDP), ext.ID.Equal(oidExtAIA), ext.ID.Equal(oidExtAuthorityKeyID):
			// Standard RFC 5280 SEQUENCE-encoded extensions (including critical SAN / NameConstraints / Policies).
			var seq asn1.RawValue
			extRest, uErr := asn1.Unmarshal(ext.Value, &seq)
			if uErr != nil || len(extRest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
				res.ParseError = fmt.Sprintf("malformed standard X.509 extension %s DER", oidStr)
				res.Issues = append(res.Issues, res.ParseError)
				return res
			}

		case ext.ID.Equal(oidExtSubjectKeyID):
			var ski []byte
			extRest, uErr := asn1.Unmarshal(ext.Value, &ski)
			if uErr != nil || len(extRest) != 0 {
				res.ParseError = "malformed SubjectKeyIdentifier extension DER"
				res.Issues = append(res.Issues, res.ParseError)
				return res
			}

		default:
			// Fail-closed: ANY critical extension whose syntax/semantics are not validated above MUST be rejected (Codex P1-1).
			if ext.Critical {
				res.ParseError = fmt.Sprintf("unsupported/unvalidated critical X.509 extension OID %s", oidStr)
				res.Issues = append(res.Issues, res.ParseError)
				return res
			}
		}
	}

	res.StructureValid = true
	return res
}

// CheckDualCertPEM validates a GB/T 38636-2020 TLCP 1.1 SM2 signing + encryption certificate pair
// in pure Go without CGO. Optional caPEM checks issuer/subject DN name linkage only (NOT cryptographic signature verification).
func CheckDualCertPEM(signPEM, encPEM, caPEM []byte, now time.Time) *DualCertCheckResult {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sign := InspectPEMCertificate(signPEM, "sign", now)
	enc := InspectPEMCertificate(encPEM, "enc", now)

	out := &DualCertCheckResult{
		Schema:                    "updatetls.gmcert.v1",
		CheckedAt:                 now.UTC().Format(time.RFC3339),
		Profile:                   "GB/T 38636-2020 TLCP 1.1 Dual-Cert",
		StructureValid:            sign.StructureValid && enc.StructureValid,
		ChainNameMatch:            "not_checked",
		CryptographicallyVerified: false,
		CryptoVerifyNote:          "Pure-Go static check validates ASN.1 DER structure, SM2 curve points, validity bounds, and TLCP KeyUsage/key separation only. It does NOT cryptographically verify SM3WithSM2 signatures; use `updatetls-tongsuo tlcp-probe --mode tlcp --strict --ca-file <ca.pem>` for live cryptographic verification.",
		SignCert:                  sign,
		EncCert:                   enc,
	}

	for _, iss := range sign.Issues {
		out.Issues = append(out.Issues, "sign-cert: "+iss)
	}
	for _, iss := range enc.Issues {
		out.Issues = append(out.Issues, "enc-cert: "+iss)
	}
	for _, w := range sign.Warnings {
		out.Warnings = append(out.Warnings, "sign-cert: "+w)
	}
	for _, w := range enc.Warnings {
		out.Warnings = append(out.Warnings, "enc-cert: "+w)
	}

	roleOK := out.StructureValid
	if sign.StructureValid {
		if sign.PublicKeyAlg != "SM2" {
			roleOK = false
			out.Issues = append(out.Issues, fmt.Sprintf("sign-cert: public key is %s, expected SM2 (OID 1.2.156.10197.1.301)", sign.PublicKeyAlg))
		}
		if sign.SignatureAlg != "SM3WithSM2" {
			out.Warnings = append(out.Warnings, fmt.Sprintf("sign-cert: signature algorithm is %s (GB/T 38636 typically expects SM3WithSM2)", sign.SignatureAlg))
		}
		if sign.IsCA {
			roleOK = false
			out.Issues = append(out.Issues, "sign-cert: BasicConstraints CA=true (must be a non-CA leaf certificate)")
		}
		if sign.Expired || sign.NotYetValid {
			roleOK = false
		}
		if !sign.HasKeyUsage {
			roleOK = false
			out.Issues = append(out.Issues, "sign-cert: missing KeyUsage extension (GB/T 38636 & Tongsuo strict mode require explicit digitalSignature)")
		} else {
			if !hasString(sign.KeyUsage, "digitalSignature") {
				roleOK = false
				out.Issues = append(out.Issues, "sign-cert: KeyUsage lacks digitalSignature (contentCommitment alone does not satisfy TLCP server signing)")
			}
			if hasString(sign.KeyUsage, "keyEncipherment") || hasString(sign.KeyUsage, "keyAgreement") {
				out.Warnings = append(out.Warnings, "sign-cert: KeyUsage also sets encryption bits (keyEncipherment/keyAgreement); verify strict signing/encryption role separation")
			}
		}
	}

	if enc.StructureValid {
		if enc.PublicKeyAlg != "SM2" {
			roleOK = false
			out.Issues = append(out.Issues, fmt.Sprintf("enc-cert: public key is %s, expected SM2 (OID 1.2.156.10197.1.301)", enc.PublicKeyAlg))
		}
		if enc.SignatureAlg != "SM3WithSM2" {
			out.Warnings = append(out.Warnings, fmt.Sprintf("enc-cert: signature algorithm is %s (GB/T 38636 typically expects SM3WithSM2)", enc.SignatureAlg))
		}
		if enc.IsCA {
			roleOK = false
			out.Issues = append(out.Issues, "enc-cert: BasicConstraints CA=true (must be a non-CA leaf certificate)")
		}
		if enc.Expired || enc.NotYetValid {
			roleOK = false
		}
		if !enc.HasKeyUsage {
			roleOK = false
			out.Issues = append(out.Issues, "enc-cert: missing KeyUsage extension (GB/T 38636 & Tongsuo strict mode require explicit keyEncipherment/keyAgreement/dataEncipherment)")
		} else {
			hasEncBit := hasString(enc.KeyUsage, "keyEncipherment") || hasString(enc.KeyUsage, "keyAgreement") || hasString(enc.KeyUsage, "dataEncipherment")
			if !hasEncBit {
				roleOK = false
				out.Issues = append(out.Issues, "enc-cert: KeyUsage lacks keyEncipherment/keyAgreement/dataEncipherment")
			} else if !hasString(enc.KeyUsage, "keyEncipherment") && !hasString(enc.KeyUsage, "keyAgreement") {
				out.Warnings = append(out.Warnings, "enc-cert: KeyUsage has dataEncipherment without keyEncipherment/keyAgreement; Tongsuo strict NTLS verification may reject")
			}
			if hasString(enc.KeyUsage, "digitalSignature") {
				out.Warnings = append(out.Warnings, "enc-cert: KeyUsage also sets digitalSignature; verify strict signing/encryption role separation")
			}
		}
	}

	// Pair-level separation invariants
	if sign.StructureValid && enc.StructureValid {
		if sign.FingerprintSHA256 == enc.FingerprintSHA256 {
			roleOK = false
			out.Issues = append(out.Issues, "dual-cert: sign-cert and enc-cert are byte-identical (TLCP 1.1 mandates separate signing and encryption certificates)")
		} else {
			if sign.SPKISHA256 == enc.SPKISHA256 {
				roleOK = false
				out.Issues = append(out.Issues, "dual-cert: sign-cert and enc-cert reuse the exact same SM2 public key (SPKI); dual-key separation is violated")
			}
			// RFC 5280 §4.1.2.2: serial uniqueness is scoped to the exact lossless DER Issuer DN (Codex P2-1)
			if sign.issuerDERHash != "" && sign.issuerDERHash == enc.issuerDERHash && sign.SerialHex == enc.SerialHex {
				roleOK = false
				out.Issues = append(out.Issues, "dual-cert: conflicting certificate identity (same Issuer DN and same SerialNumber with different DER)")
			}
		}
	}

	// Optional CA bundle DN name check using lossless raw DER hashes (explicitly NOT cryptographic verification)
	if len(caPEM) > 0 {
		caSubjects, caErr := extractCASubjects(caPEM, now)
		if caErr != nil {
			out.ChainNameMatch = "mismatch"
			out.Issues = append(out.Issues, "ca-file: "+caErr.Error())
		} else if sign.StructureValid && enc.StructureValid {
			signMatch := caSubjects[sign.issuerDERHash]
			encMatch := caSubjects[enc.issuerDERHash]
			if signMatch && encMatch {
				out.ChainNameMatch = "matched"
			} else {
				out.ChainNameMatch = "mismatch"
				if !signMatch {
					out.Issues = append(out.Issues, "ca-file: sign-cert Issuer DN does not match any Subject DN in provided CA bundle")
				}
				if !encMatch {
					out.Issues = append(out.Issues, "ca-file: enc-cert Issuer DN does not match any Subject DN in provided CA bundle")
				}
			}
		}
	}

	out.RoleCompatible = roleOK && len(out.Issues) == 0
	if out.RoleCompatible {
		out.Summary = "SM2 dual-certificate structure, curve points, validity bounds, and TLCP 1.1 KeyUsage/key separation checks passed (static check only; cryptographic signature verification requires Tongsuo)."
	} else {
		out.Summary = fmt.Sprintf("SM2 dual-certificate check detected %d issue(s) (structureValid=%v, roleCompatible=%v).", len(out.Issues), out.StructureValid, out.RoleCompatible)
	}
	return out
}

// CheckSingleCertPEM inspects a single GM/T or X.509 PEM certificate (e.g. RFC 8998 single SM2 server cert).
func CheckSingleCertPEM(certPEM, caPEM []byte, now time.Time) *DualCertCheckResult {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c := InspectPEMCertificate(certPEM, "leaf", now)
	out := &DualCertCheckResult{
		Schema:                    "updatetls.gmcert.v1",
		CheckedAt:                 now.UTC().Format(time.RFC3339),
		Profile:                   "Single GM/T X.509 (RFC 8998 / SM2 Leaf)",
		StructureValid:            c.StructureValid,
		ChainNameMatch:            "not_checked",
		CryptographicallyVerified: false,
		CryptoVerifyNote:          "Pure-Go static check validates ASN.1 DER structure, SM2 curve point, validity bounds, and KeyUsage only. It does NOT cryptographically verify SM3WithSM2 signatures.",
		SingleCert:                c,
	}
	out.Issues = append(out.Issues, c.Issues...)
	out.Warnings = append(out.Warnings, c.Warnings...)
	roleOK := c.StructureValid && !c.Expired && !c.NotYetValid
	if c.StructureValid {
		if c.PublicKeyAlg != "SM2" {
			roleOK = false
			out.Issues = append(out.Issues, fmt.Sprintf("cert: public key is %s, expected SM2 (OID 1.2.156.10197.1.301)", c.PublicKeyAlg))
		}
		if c.IsCA {
			roleOK = false
			out.Issues = append(out.Issues, "cert: BasicConstraints CA=true (expected leaf certificate)")
		}
		if !c.HasKeyUsage || !hasString(c.KeyUsage, "digitalSignature") {
			out.Warnings = append(out.Warnings, "cert: KeyUsage lacks explicit digitalSignature (required for RFC 8998 TLS 1.3 SM2 server authentication)")
		}
	}
	if len(caPEM) > 0 {
		caSubjects, caErr := extractCASubjects(caPEM, now)
		if caErr != nil {
			out.ChainNameMatch = "mismatch"
			out.Issues = append(out.Issues, "ca-file: "+caErr.Error())
		} else if c.StructureValid {
			if caSubjects[c.issuerDERHash] {
				out.ChainNameMatch = "matched"
			} else {
				out.ChainNameMatch = "mismatch"
				out.Issues = append(out.Issues, "ca-file: cert Issuer DN does not match any Subject DN in provided CA bundle")
			}
		}
	}
	out.RoleCompatible = roleOK && len(out.Issues) == 0
	if out.RoleCompatible {
		out.Summary = "Single SM2 certificate structure, curve point, and validity checks passed (static check only; cryptographic signature verification requires Tongsuo)."
	} else {
		out.Summary = fmt.Sprintf("Single SM2 certificate check detected %d issue(s).", len(out.Issues))
	}
	return out
}

// CheckDualCertFiles reads bounded PEM files and runs CheckDualCertPEM.
func CheckDualCertFiles(signPath, encPath, caPath string) (*DualCertCheckResult, error) {
	signPEM, err := readBoundedFile(signPath, MaxGMCertPEMBytes)
	if err != nil {
		return nil, fmt.Errorf("failed reading --sign-cert: %w", err)
	}
	encPEM, err := readBoundedFile(encPath, MaxGMCertPEMBytes)
	if err != nil {
		return nil, fmt.Errorf("failed reading --enc-cert: %w", err)
	}
	var caPEM []byte
	if strings.TrimSpace(caPath) != "" {
		caPEM, err = readBoundedFile(caPath, MaxGMCertPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("failed reading --ca-file: %w", err)
		}
	}
	return CheckDualCertPEM(signPEM, encPEM, caPEM, time.Now().UTC()), nil
}

// CheckSingleCertFile reads a bounded PEM file and runs CheckSingleCertPEM.
func CheckSingleCertFile(certPath, caPath string) (*DualCertCheckResult, error) {
	certPEM, err := readBoundedFile(certPath, MaxGMCertPEMBytes)
	if err != nil {
		return nil, fmt.Errorf("failed reading --cert: %w", err)
	}
	var caPEM []byte
	if strings.TrimSpace(caPath) != "" {
		caPEM, err = readBoundedFile(caPath, MaxGMCertPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("failed reading --ca-file: %w", err)
		}
	}
	return CheckSingleCertPEM(certPEM, caPEM, time.Now().UTC()), nil
}

func readBoundedFile(p string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(strings.TrimSpace(p))
	if err != nil {
		// Redact filesystem path details from error messages so absolute paths never leak into reports/logs.
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("file not found")
		}
		if errors.Is(err, os.ErrPermission) {
			return nil, errors.New("permission denied")
		}
		return nil, errors.New("unable to open certificate file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, errors.New("unable to stat certificate file")
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, errors.New("unable to read certificate file")
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d byte safety limit", maxBytes)
	}
	return data, nil
}

func extractCASubjects(caPEM []byte, now time.Time) (map[string]bool, error) {
	if len(caPEM) > MaxGMCertPEMBytes {
		return nil, fmt.Errorf("CA bundle exceeds %d byte limit", MaxGMCertPEMBytes)
	}
	out := make(map[string]bool)
	rest := caPEM
	count := 0
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			if bytes.Contains(rest, []byte("-----BEGIN ")) {
				return nil, errors.New("truncated or malformed PEM block in CA bundle")
			}
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		count++
		if count > MaxGMCertBlocks {
			return nil, fmt.Errorf("CA bundle exceeds max %d certificate blocks", MaxGMCertBlocks)
		}
		c := InspectDERCertificate(blk.Bytes, "ca", now)
		if !c.StructureValid {
			return nil, fmt.Errorf("CA bundle contains invalid certificate #%d: %s", count, c.ParseError)
		}
		if c.subjectDERHash != "" {
			out[c.subjectDERHash] = true
		}
	}
	if count == 0 {
		return nil, errors.New("no PEM CERTIFICATE block found in CA bundle")
	}
	return out, nil
}

func validateBitStringPadding(bs asn1.BitString) error {
	if bs.BitLength < 0 {
		return errors.New("negative bit length")
	}
	expectedBytes := (bs.BitLength + 7) / 8
	if len(bs.Bytes) != expectedBytes {
		return fmt.Errorf("byte length %d does not match bit length %d", len(bs.Bytes), bs.BitLength)
	}
	unused := expectedBytes*8 - bs.BitLength
	if unused > 0 && len(bs.Bytes) > 0 {
		mask := byte((1 << unused) - 1)
		if bs.Bytes[len(bs.Bytes)-1]&mask != 0 {
			return errors.New("non-zero unused padding bits in DER BIT STRING")
		}
	}
	return nil
}

func inspectPublicKey(spki asn1SPKI) (algName string, curveOID string, sm2PointValid bool, err error) {
	switch {
	case spki.Algorithm.Algorithm.Equal(oidECPublicKey):
		var cOID asn1.ObjectIdentifier
		rest, uErr := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &cOID)
		if uErr != nil || len(rest) != 0 {
			return "", "", false, errors.New("EC SubjectPublicKeyInfo missing valid namedCurve OID")
		}
		curveOID = cOID.String()
		switch {
		case cOID.Equal(oidSM2Curve):
			if !isValidSM2UncompressedPoint(spki.PublicKey.Bytes) {
				return "SM2", curveOID, false, errors.New("invalid SM2 public key point (expected 65-byte uncompressed 0x04||X||Y on sm2p256v1)")
			}
			return "SM2", curveOID, true, nil
		case cOID.Equal(oidP256Curve):
			return "ECDSA-P256", curveOID, false, nil
		case cOID.Equal(oidP384Curve):
			return "ECDSA-P384", curveOID, false, nil
		case cOID.Equal(oidP521Curve):
			return "ECDSA-P521", curveOID, false, nil
		default:
			return "EC-" + curveOID, curveOID, false, nil
		}
	case spki.Algorithm.Algorithm.Equal(oidRSAEncryption):
		return "RSA", "", false, nil
	case spki.Algorithm.Algorithm.Equal(oidEd25519):
		return "Ed25519", "", false, nil
	case spki.Algorithm.Algorithm.Equal(oidMLDSA44):
		return "ML-DSA-44", "", false, nil
	case spki.Algorithm.Algorithm.Equal(oidMLDSA65):
		return "ML-DSA-65", "", false, nil
	case spki.Algorithm.Algorithm.Equal(oidMLDSA87):
		return "ML-DSA-87", "", false, nil
	default:
		return "OID:" + spki.Algorithm.Algorithm.String(), "", false, nil
	}
}

// isValidSM2UncompressedPoint verifies 0x04 || X(32B) || Y(32B) satisfies y^2 == x^3 + a*x + b (mod p) on sm2p256v1.
func isValidSM2UncompressedPoint(raw []byte) bool {
	if len(raw) != 65 || raw[0] != 0x04 {
		return false
	}
	x := new(big.Int).SetBytes(raw[1:33])
	y := new(big.Int).SetBytes(raw[33:65])
	if x.Sign() < 0 || y.Sign() < 0 || x.Cmp(sm2P) >= 0 || y.Cmp(sm2P) >= 0 {
		return false
	}
	if x.Sign() == 0 && y.Sign() == 0 {
		return false
	}
	// lhs = y^2 mod p
	lhs := new(big.Int).Mul(y, y)
	lhs.Mod(lhs, sm2P)
	// rhs = (x^3 + a*x + b) mod p
	x3 := new(big.Int).Mul(x, x)
	x3.Mod(x3, sm2P)
	x3.Mul(x3, x)
	x3.Mod(x3, sm2P)

	ax := new(big.Int).Mul(sm2A, x)
	ax.Mod(ax, sm2P)

	rhs := new(big.Int).Add(x3, ax)
	rhs.Add(rhs, sm2B)
	rhs.Mod(rhs, sm2P)
	return lhs.Cmp(rhs) == 0
}

func decodeKeyUsageBits(bs asn1.BitString) []string {
	names := []string{
		"digitalSignature",
		"contentCommitment",
		"keyEncipherment",
		"dataEncipherment",
		"keyAgreement",
		"keyCertSign",
		"cRLSign",
		"encipherOnly",
		"decipherOnly",
	}
	var out []string
	for i, name := range names {
		if bs.At(i) == 1 {
			out = append(out, name)
		}
	}
	return out
}

func parseASN1Time(rv asn1.RawValue) (time.Time, error) {
	var t time.Time
	rest, err := asn1.Unmarshal(rv.FullBytes, &t)
	if err != nil {
		return time.Time{}, err
	}
	if len(rest) != 0 {
		return time.Time{}, errors.New("trailing bytes in ASN.1 time")
	}
	return t.UTC(), nil
}

func formatASN1Name(raw []byte) (string, error) {
	var rdns pkix.RDNSequence
	rest, err := asn1.Unmarshal(raw, &rdns)
	if err != nil {
		return "", err
	}
	if len(rest) != 0 {
		return "", errors.New("trailing bytes in DN")
	}
	oidLabels := map[string]string{
		"2.5.4.3":  "CN",
		"2.5.4.6":  "C",
		"2.5.4.7":  "L",
		"2.5.4.8":  "ST",
		"2.5.4.10": "O",
		"2.5.4.11": "OU",
	}
	var parts []string
	for _, rdn := range rdns {
		for _, atv := range rdn {
			label := oidLabels[atv.Type.String()]
			if label == "" {
				label = atv.Type.String()
			}
			val := sanitizeDNValue(fmt.Sprint(atv.Value))
			parts = append(parts, fmt.Sprintf("%s=%s", label, val))
		}
	}
	return strings.Join(parts, ","), nil
}

func sanitizeDNValue(s string) string {
	return SanitizePeerText(s, 128)
}

func mapSigAlgOID(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(oidSM3WithSM2):
		return "SM3WithSM2"
	case oid.Equal(oidECDSAWithSHA256):
		return "ECDSAWithSHA256"
	case oid.Equal(oidECDSAWithSHA384):
		return "ECDSAWithSHA384"
	case oid.Equal(oidECDSAWithSHA512):
		return "ECDSAWithSHA512"
	case oid.Equal(oidSHA256WithRSA):
		return "SHA256WithRSA"
	case oid.Equal(oidSHA384WithRSA):
		return "SHA384WithRSA"
	case oid.Equal(oidSHA512WithRSA):
		return "SHA512WithRSA"
	case oid.Equal(oidSHA1WithRSA):
		return "SHA1WithRSA"
	case oid.Equal(oidEd25519):
		return "Ed25519"
	case oid.Equal(oidMLDSA44):
		return "ML-DSA-44"
	case oid.Equal(oidMLDSA65):
		return "ML-DSA-65"
	case oid.Equal(oidMLDSA87):
		return "ML-DSA-87"
	default:
		return "OID:" + oid.String()
	}
}

func mapEKUOID(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(oidEKUServerAuth):
		return "serverAuth"
	case oid.Equal(oidEKUClientAuth):
		return "clientAuth"
	default:
		return oid.String()
	}
}

func countSequenceElements(rawSeq []byte) (int, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(rawSeq, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return 0, errors.New("not a valid DER SEQUENCE")
	}
	inner := seq.Bytes
	count := 0
	for len(inner) > 0 {
		var elem asn1.RawValue
		inner, err = asn1.Unmarshal(inner, &elem)
		if err != nil {
			return 0, err
		}
		count++
		if count > 64 {
			return 0, errors.New("ASN.1 SEQUENCE element count exceeds safety bound")
		}
	}
	return count, nil
}

func validateTBSCertificateElements(tbs asn1TBSCertificate) error {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(tbs.Raw, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return errors.New("malformed TBSCertificate SEQUENCE")
	}
	inner := seq.Bytes
	var elems []asn1.RawValue
	for len(inner) > 0 {
		var elem asn1.RawValue
		inner, err = asn1.Unmarshal(inner, &elem)
		if err != nil {
			return fmt.Errorf("malformed TBSCertificate element: %w", err)
		}
		elems = append(elems, elem)
		if len(elems) > 12 {
			return errors.New("TBSCertificate contains unexpected trailing elements")
		}
	}
	// Expected mandatory fields: serial, sig, issuer, validity, subject, spki (6),
	// plus optional [0] version, [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions.
	idx := 0
	if idx < len(elems) && elems[idx].Class == asn1.ClassContextSpecific && elems[idx].Tag == 0 {
		idx++
	}
	if len(elems)-idx < 6 {
		return errors.New("TBSCertificate missing mandatory fields")
	}
	idx += 6 // serial, signature, issuer, validity, subject, spki
	if idx < len(elems) && elems[idx].Class == asn1.ClassContextSpecific && elems[idx].Tag == 1 {
		idx++
	}
	if idx < len(elems) && elems[idx].Class == asn1.ClassContextSpecific && elems[idx].Tag == 2 {
		idx++
	}
	if idx < len(elems) && elems[idx].Class == asn1.ClassContextSpecific && elems[idx].Tag == 3 {
		idx++
	}
	if idx != len(elems) {
		return fmt.Errorf("TBSCertificate contains %d unexpected trailing ASN.1 element(s)", len(elems)-idx)
	}
	return nil
}

func hasString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
