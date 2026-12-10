package chromeroots

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

//go:embed ct_logs.json
var ctLogsJSON []byte

var oidExtensionSCT = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

const (
	maxSCTsPerCert  = 32
	maxTBSBytes     = 128 * 1024
	ctStaleWindow   = 70 * 24 * time.Hour
	futureSkewLimit = 5 * time.Minute
)

// CTLogEntry represents a validated Chrome CT Log List v3 entry.
type CTLogEntry struct {
	LogIDHex          string `json:"logIdHex"`
	Description       string `json:"description"`
	Operator          string `json:"operator"`
	LogType           string `json:"logType,omitempty"`
	KeySpkiBase64     string `json:"keySpkiBase64"`
	State             string `json:"state"`
	StateTimestampSec int64  `json:"stateTimestampSec"`
	TemporalStartSec  int64  `json:"temporalStartSec,omitempty"`
	TemporalEndSec    int64  `json:"temporalEndSec,omitempty"`

	pubKey any
}

// CTLogSnapshotMeta records provenance and freshness of the embedded Chrome CT log list.
type CTLogSnapshotMeta struct {
	Source           string `json:"source"`
	Version          string `json:"version"`
	LogListTimestamp string `json:"logListTimestamp"`
	RetrievedAt      string `json:"retrievedAt"`
	SourceSha256     string `json:"sourceSha256"`
	LogCount         int    `json:"logCount"`
}

type ctLogsDoc struct {
	CTLogSnapshotMeta
	Logs []CTLogEntry `json:"logs"`
}

// ParsedSCT holds raw RFC 6962 v1 SerializedSCT fields prior to signature verification.
type ParsedSCT struct {
	Origin        string // "embedded" | "tls"
	Version       uint8
	LogID         [32]byte
	TimestampMs   uint64
	Extensions    []byte
	HashAlg       uint8 // 4 = SHA256
	SigAlg        uint8 // 1 = RSA, 3 = ECDSA
	Signature     []byte
}

// VerifiedSCTDetail captures cryptographic verification AND policy metadata for a single observed SCT.
type VerifiedSCTDetail struct {
	Origin                    string `json:"origin"` // "embedded" | "tls"
	LogIDHex                  string `json:"logIdHex"`
	LogDescription            string `json:"logDescription,omitempty"`
	Operator                  string `json:"operator,omitempty"`
	LogState                  string `json:"logState,omitempty"`
	TimestampMs               int64  `json:"timestampMs"`
	TimestampRFC3339          string `json:"timestamp"`
	CryptoStatus              string `json:"cryptoStatus"` // "verified" | "invalid_signature" | "unknown_log" | "future_timestamp" | "missing_issuer" | "unsupported_alg" | "rejected_log"
	EligibleForRootConstraint bool   `json:"eligibleForRootConstraint"`
	Detail                    string `json:"detail,omitempty"`
}

// ChainSCTSummary aggregates RFC 6962 SCT verification for a single verified certificate chain
// (keeping cryptographic validity, root constraint inputs, and CT Policy operator diversity distinct).
type ChainSCTSummary struct {
	SnapshotVersion        string              `json:"snapshotVersion"`
	SnapshotTimestamp      string              `json:"snapshotTimestamp"`
	SnapshotStale          bool                `json:"snapshotStale"`
	TotalObserved          int                 `json:"totalObserved"`
	EmbeddedObserved       int                 `json:"embeddedObserved"`
	TLSObserved            int                 `json:"tlsObserved"`
	VerifiedCount          int                 `json:"verifiedCount"`
	ConstraintEligibleCnt  int                 `json:"constraintEligibleCount"`
	DistinctOperators      []string            `json:"distinctOperators"`
	EarliestVerifiedMs     int64               `json:"earliestVerifiedMs,omitempty"`
	LatestVerifiedMs       int64               `json:"latestVerifiedMs,omitempty"`
	OCSPNotInspected       bool                `json:"ocspNotInspected"`
	ParseErrors            []string            `json:"parseErrors,omitempty"`
	SCTs                   []VerifiedSCTDetail `json:"scts"`
}

var (
	ctOnce       sync.Once
	ctMeta       CTLogSnapshotMeta
	ctListTime   time.Time
	ctLogMap     map[[32]byte]*CTLogEntry
)

func initCTLogs() {
	ctOnce.Do(func() {
		ctLogMap = make(map[[32]byte]*CTLogEntry)
		var doc ctLogsDoc
		if err := json.Unmarshal(ctLogsJSON, &doc); err != nil {
			return
		}
		ctMeta = doc.CTLogSnapshotMeta
		if t, err := time.Parse(time.RFC3339, doc.LogListTimestamp); err == nil {
			ctListTime = t
		}
		for i := range doc.Logs {
			entry := doc.Logs[i]
			spki, err := base64.StdEncoding.DecodeString(entry.KeySpkiBase64)
			if err != nil {
				continue
			}
			computed := sha256.Sum256(spki)
			idBytes, err := hex.DecodeString(entry.LogIDHex)
			if err != nil || len(idBytes) != 32 {
				continue
			}
			var idArr [32]byte
			copy(idArr[:], idBytes)
			if computed != idArr {
				continue // strict log_id == SHA256(SPKI) integrity check
			}
			if _, dup := ctLogMap[idArr]; dup {
				continue
			}
			pub, err := x509.ParsePKIXPublicKey(spki)
			if err != nil {
				continue
			}
			entry.pubKey = pub
			copied := entry
			ctLogMap[idArr] = &copied
		}
	})
}

// CTLogMeta returns provenance metadata for the embedded Chrome CT Log List v3 snapshot.
func CTLogMeta() CTLogSnapshotMeta {
	initCTLogs()
	return ctMeta
}

// ParseSerializedSCT strictly parses a single RFC 6962 v1 SerializedSCT with zero trailing bytes.
func ParseSerializedSCT(raw []byte, origin string) (ParsedSCT, error) {
	// Minimum v1 SCT: 1B version + 32B logID + 8B timestamp + 2B extLen + 2B sigAlg + 2B sigLen = 47 bytes
	if len(raw) < 47 {
		return ParsedSCT{}, fmt.Errorf("truncated SCT (%d bytes)", len(raw))
	}
	ver := raw[0]
	if ver != 0 {
		return ParsedSCT{}, fmt.Errorf("unsupported SCT version %d", ver)
	}
	var logID [32]byte
	copy(logID[:], raw[1:33])
	tsMs := binary.BigEndian.Uint64(raw[33:41])
	extLen := int(binary.BigEndian.Uint16(raw[41:43]))
	pos := 43
	if pos+extLen+4 > len(raw) {
		return ParsedSCT{}, errors.New("SCT extensions length exceeds buffer")
	}
	exts := append([]byte(nil), raw[pos:pos+extLen]...)
	pos += extLen
	hashAlg := raw[pos]
	sigAlg := raw[pos+1]
	sigLen := int(binary.BigEndian.Uint16(raw[pos+2 : pos+4]))
	pos += 4
	if pos+sigLen != len(raw) {
		return ParsedSCT{}, fmt.Errorf("SCT signature length mismatch (expected %d remaining, got %d)", sigLen, len(raw)-pos)
	}
	sig := append([]byte(nil), raw[pos:pos+sigLen]...)
	return ParsedSCT{
		Origin:      origin,
		Version:     ver,
		LogID:       logID,
		TimestampMs: tsMs,
		Extensions:  exts,
		HashAlg:     hashAlg,
		SigAlg:      sigAlg,
		Signature:   sig,
	}, nil
}

// ParseEmbeddedSCTs extracts RFC 6962 SCTs from X.509 certificate extension OID 1.3.6.1.4.1.11129.2.4.2.
func ParseEmbeddedSCTs(leaf *x509.Certificate) ([]ParsedSCT, error) {
	if leaf == nil {
		return nil, nil
	}
	var extVal []byte
	found := 0
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidExtensionSCT) {
			found++
			extVal = ext.Value
		}
	}
	if found == 0 {
		return nil, nil
	}
	if found > 1 {
		return nil, errors.New("duplicate X.509 SCT extensions")
	}
	var octetBytes []byte
	rest, err := asn1.Unmarshal(extVal, &octetBytes)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("malformed SCT ASN.1 OCTET STRING wrapper: %v", err)
	}
	if len(octetBytes) < 2 {
		return nil, errors.New("truncated SignedCertificateTimestampList")
	}
	listLen := int(binary.BigEndian.Uint16(octetBytes[0:2]))
	if listLen+2 != len(octetBytes) {
		return nil, fmt.Errorf("SignedCertificateTimestampList length mismatch (%d vs %d)", listLen+2, len(octetBytes))
	}
	var out []ParsedSCT
	pos := 2
	for pos < len(octetBytes) {
		if len(out) >= maxSCTsPerCert {
			return nil, fmt.Errorf("SCT count exceeded cap (%d)", maxSCTsPerCert)
		}
		if pos+2 > len(octetBytes) {
			return nil, errors.New("truncated SCT item length")
		}
		itemLen := int(binary.BigEndian.Uint16(octetBytes[pos : pos+2]))
		pos += 2
		if itemLen == 0 || pos+itemLen > len(octetBytes) {
			return nil, errors.New("invalid SCT item bounds")
		}
		sct, err := ParseSerializedSCT(octetBytes[pos:pos+itemLen], "embedded")
		if err != nil {
			return nil, err
		}
		out = append(out, sct)
		pos += itemLen
	}
	return out, nil
}

// ReconstructPrecertTBS removes ONLY the RFC 6962 SCT extension (OID 1.3.6.1.4.1.11129.2.4.2)
// from leaf.RawTBSCertificate while preserving all remaining original DER bytes verbatim
// and rewriting only the necessary enclosing DER length octets.
func ReconstructPrecertTBS(rawTBS []byte) ([]byte, error) {
	if len(rawTBS) == 0 || len(rawTBS) > maxTBSBytes {
		return nil, errors.New("invalid TBSCertificate DER size")
	}
	tbsTag, tbsContent, tbsRest, err := readDERTLV(rawTBS)
	if err != nil || tbsTag != 0x30 || len(tbsRest) != 0 {
		return nil, errors.New("malformed outer TBSCertificate SEQUENCE")
	}

	// Walk TBSCertificate children verbatim; locate [3] EXPLICIT extensions (tag 0xa3)
	var rebuiltChildren []byte
	pos := 0
	foundExtWrapper := false
	removedSCT := false

	for pos < len(tbsContent) {
		tag, content, rest, err := readDERTLV(tbsContent[pos:])
		if err != nil {
			return nil, fmt.Errorf("malformed TBSCertificate field at offset %d: %w", pos, err)
		}
		tlvLen := len(tbsContent[pos:]) - len(rest)
		rawElem := tbsContent[pos : pos+tlvLen]

		if tag == 0xa3 {
			if foundExtWrapper {
				return nil, errors.New("duplicate TBSCertificate [3] extensions block")
			}
			foundExtWrapper = true
			// Inside [3] EXPLICIT is SEQUENCE OF Extension (tag 0x30)
			seqTag, seqContent, seqRest, sErr := readDERTLV(content)
			if sErr != nil || seqTag != 0x30 || len(seqRest) != 0 {
				return nil, errors.New("malformed TBSCertificate extensions SEQUENCE")
			}
			var keptExts []byte
			epos := 0
			for epos < len(seqContent) {
				eTag, eContent, eRest, eErr := readDERTLV(seqContent[epos:])
				if eErr != nil || eTag != 0x30 {
					return nil, errors.New("malformed X.509 Extension SEQUENCE")
				}
				eLen := len(seqContent[epos:]) - len(eRest)
				rawExt := seqContent[epos : epos+eLen]

				// First element of Extension is extnID OBJECT IDENTIFIER (tag 0x06)
				oidTag, oidVal, _, oErr := readDERTLV(eContent)
				if oErr != nil || oidTag != 0x06 {
					return nil, errors.New("malformed Extension OID")
				}
				// Reconstruct full OID TLV to unmarshal with encoding/asn1
				var parsedOID asn1.ObjectIdentifier
				oidFull := encodeDERTLV(0x06, oidVal)
				if _, uErr := asn1.Unmarshal(oidFull, &parsedOID); uErr == nil && parsedOID.Equal(oidExtensionSCT) {
					removedSCT = true
				} else {
					keptExts = append(keptExts, rawExt...)
				}
				epos += eLen
			}
			if len(keptExts) > 0 {
				rebuiltSeq := encodeDERTLV(0x30, keptExts)
				rebuiltChildren = append(rebuiltChildren, encodeDERTLV(0xa3, rebuiltSeq)...)
			}
		} else {
			rebuiltChildren = append(rebuiltChildren, rawElem...)
		}
		pos += tlvLen
	}

	if !removedSCT {
		return nil, errors.New("SCT extension not found in TBSCertificate")
	}
	return encodeDERTLV(0x30, rebuiltChildren), nil
}

func readDERTLV(in []byte) (tag byte, content []byte, rest []byte, err error) {
	if len(in) < 2 {
		return 0, nil, nil, errors.New("truncated DER TLV")
	}
	tag = in[0]
	// Reject high-tag-number form (>30) for standard X.509 TBS structures
	if tag&0x1f == 0x1f {
		return 0, nil, nil, errors.New("unsupported high-tag DER form")
	}
	lenByte := in[1]
	headerLen := 2
	var contentLen int
	if lenByte&0x80 == 0 {
		contentLen = int(lenByte)
	} else {
		numOctets := int(lenByte & 0x7f)
		if numOctets == 0 || numOctets > 4 || len(in) < 2+numOctets {
			return 0, nil, nil, errors.New("invalid DER length octets")
		}
		// Reject non-minimal leading zero in DER length
		if in[2] == 0x00 {
			return 0, nil, nil, errors.New("non-canonical DER length")
		}
		for i := 0; i < numOctets; i++ {
			contentLen = (contentLen << 8) | int(in[2+i])
		}
		if contentLen < 128 {
			return 0, nil, nil, errors.New("non-minimal long-form DER length")
		}
		headerLen = 2 + numOctets
	}
	if contentLen < 0 || headerLen+contentLen > len(in) {
		return 0, nil, nil, errors.New("DER content exceeds buffer")
	}
	content = in[headerLen : headerLen+contentLen]
	rest = in[headerLen+contentLen:]
	return tag, content, rest, nil
}

func encodeDERTLV(tag byte, content []byte) []byte {
	n := len(content)
	var lenBytes []byte
	if n < 128 {
		lenBytes = []byte{byte(n)}
	} else {
		var tmp [4]byte
		k := 0
		for v := n; v > 0; v >>= 8 {
			tmp[3-k] = byte(v & 0xff)
			k++
		}
		lenBytes = make([]byte, 1+k)
		lenBytes[0] = 0x80 | byte(k)
		copy(lenBytes[1:], tmp[4-k:])
	}
	out := make([]byte, 0, 1+len(lenBytes)+n)
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, content...)
	return out
}

func buildRFC6962SignedPayload(sct ParsedSCT, entryType uint16, issuerKeyHash [32]byte, certOrTBS []byte) ([]byte, error) {
	if len(certOrTBS) == 0 || len(certOrTBS) > 0xffffff {
		return nil, errors.New("certificate/TBS length out of 24-bit RFC 6962 bounds")
	}
	// Version(1) + SignatureType(1) + Timestamp(8) + EntryType(2) + [IssuerKeyHash(32)] + Len24(3) + Payload + ExtLen(2) + Exts
	capSize := 1 + 1 + 8 + 2 + 3 + len(certOrTBS) + 2 + len(sct.Extensions)
	if entryType == 1 {
		capSize += 32
	}
	buf := make([]byte, 0, capSize)
	buf = append(buf, 0x00) // sct_version = v1 (0)
	buf = append(buf, 0x00) // signature_type = certificate_timestamp (0)
	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], sct.TimestampMs)
	buf = append(buf, tsBytes[:]...)
	buf = append(buf, byte(entryType>>8), byte(entryType&0xff))
	if entryType == 1 {
		buf = append(buf, issuerKeyHash[:]...)
	}
	l := len(certOrTBS)
	buf = append(buf, byte(l>>16), byte(l>>8), byte(l))
	buf = append(buf, certOrTBS...)
	el := len(sct.Extensions)
	buf = append(buf, byte(el>>8), byte(el))
	buf = append(buf, sct.Extensions...)
	return buf, nil
}

func verifySCTSignature(pubKey any, hashAlg, sigAlg uint8, payload, sig []byte) (bool, string) {
	if hashAlg != 4 { // SHA-256
		return false, fmt.Sprintf("unsupported hash algorithm %d", hashAlg)
	}
	digest := sha256.Sum256(payload)
	switch sigAlg {
	case 3: // ECDSA
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return false, "log public key is not ECDSA"
		}
		if ecdsa.VerifyASN1(ecPub, digest[:], sig) {
			return true, ""
		}
		return false, "ECDSA signature mismatch"
	case 1: // RSA PKCS#1 v1.5
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return false, "log public key is not RSA"
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sig); err == nil {
			return true, ""
		}
		return false, "RSA signature mismatch"
	default:
		return false, fmt.Sprintf("unsupported signature algorithm %d", sigAlg)
	}
}

// VerifyChainSCTs verifies embedded precertificate SCTs and TLS handshake SCTs for a specific
// verified certificate path using chain[1] as the path's issuer and the embedded Chrome CT log list.
func VerifyChainSCTs(chain []*x509.Certificate, tlsSCTs [][]byte, now time.Time) (ChainSCTSummary, []int64) {
	initCTLogs()
	return verifyChainSCTsWithLogs(chain, tlsSCTs, now, ctLogMap, ctMeta, ctListTime)
}

func verifyChainSCTsWithLogs(chain []*x509.Certificate, tlsSCTs [][]byte, now time.Time, logMap map[[32]byte]*CTLogEntry, meta CTLogSnapshotMeta, listTime time.Time) (ChainSCTSummary, []int64) {
	sum := ChainSCTSummary{
		SnapshotVersion:   meta.Version,
		SnapshotTimestamp: meta.LogListTimestamp,
		SnapshotStale:     !listTime.IsZero() && now.Sub(listTime) > ctStaleWindow,
		DistinctOperators: []string{},
		OCSPNotInspected:  true,
		SCTs:              []VerifiedSCTDetail{},
	}
	if len(chain) == 0 || chain[0] == nil {
		return sum, nil
	}
	leaf := chain[0]

	var parsed []ParsedSCT
	if emb, err := ParseEmbeddedSCTs(leaf); err != nil {
		sum.ParseErrors = append(sum.ParseErrors, "embedded SCT parse error: "+err.Error())
	} else {
		sum.EmbeddedObserved = len(emb)
		parsed = append(parsed, emb...)
	}

	limitTLS := len(tlsSCTs)
	if limitTLS > maxSCTsPerCert {
		limitTLS = maxSCTsPerCert
		sum.ParseErrors = append(sum.ParseErrors, fmt.Sprintf("TLS SCT count exceeded cap (%d)", maxSCTsPerCert))
	}
	for _, raw := range tlsSCTs[:limitTLS] {
		s, err := ParseSerializedSCT(raw, "tls")
		if err != nil {
			sum.ParseErrors = append(sum.ParseErrors, "TLS SCT parse error: "+err.Error())
			continue
		}
		sum.TLSObserved++
		parsed = append(parsed, s)
	}
	sum.TotalObserved = len(parsed)

	// Reconstruct stripped precert TBS once if embedded SCTs exist and chain has an issuer
	var precertTBS []byte
	var precertTBSErr error
	var issuerKeyHash [32]byte
	hasIssuer := len(chain) >= 2 && chain[1] != nil && len(chain[1].RawSubjectPublicKeyInfo) > 0
	if sum.EmbeddedObserved > 0 && hasIssuer {
		issuerKeyHash = sha256.Sum256(chain[1].RawSubjectPublicKeyInfo)
		precertTBS, precertTBSErr = ReconstructPrecertTBS(leaf.RawTBSCertificate)
	}

	seenOps := make(map[string]bool)
	var eligibleTimestampsMs []int64
	maxFutureMs := now.Add(futureSkewLimit).UnixMilli()

	for _, sct := range parsed {
		tsMs := int64(sct.TimestampMs)
		tsTime := time.UnixMilli(tsMs).UTC()
		det := VerifiedSCTDetail{
			Origin:           sct.Origin,
			LogIDHex:         hex.EncodeToString(sct.LogID[:]),
			TimestampMs:      tsMs,
			TimestampRFC3339: tsTime.Format(time.RFC3339),
		}

		// Reject future-dated SCTs (Codex P1-4)
		if sct.TimestampMs > uint64(maxFutureMs) {
			det.CryptoStatus = "future_timestamp"
			det.Detail = "SCT timestamp is in the future relative to evaluation time"
			sum.SCTs = append(sum.SCTs, det)
			continue
		}

		logEntry, ok := logMap[sct.LogID]
		if !ok || logEntry == nil || logEntry.pubKey == nil {
			det.CryptoStatus = "unknown_log"
			det.Detail = "CT log ID not present in embedded Chrome CT Log List v3 snapshot"
			sum.SCTs = append(sum.SCTs, det)
			continue
		}
		det.LogDescription = logEntry.Description
		det.Operator = logEntry.Operator
		det.LogState = logEntry.State

		if logEntry.State == "rejected" || logEntry.State == "pending" {
			det.CryptoStatus = "rejected_log"
			det.Detail = fmt.Sprintf("CT log state is %q (not trusted for SCT validation)", logEntry.State)
			sum.SCTs = append(sum.SCTs, det)
			continue
		}

		var payload []byte
		var pErr error
		if sct.Origin == "embedded" {
			if !hasIssuer {
				det.CryptoStatus = "missing_issuer"
				det.Detail = "Verified path issuer SPKI unavailable for precertificate SCT verification"
				sum.SCTs = append(sum.SCTs, det)
				continue
			}
			if precertTBSErr != nil {
				det.CryptoStatus = "invalid_signature"
				det.Detail = "Failed reconstructing precertificate TBS: " + precertTBSErr.Error()
				sum.SCTs = append(sum.SCTs, det)
				continue
			}
			payload, pErr = buildRFC6962SignedPayload(sct, 1, issuerKeyHash, precertTBS)
		} else {
			payload, pErr = buildRFC6962SignedPayload(sct, 0, [32]byte{}, leaf.Raw)
		}
		if pErr != nil {
			det.CryptoStatus = "invalid_signature"
			det.Detail = pErr.Error()
			sum.SCTs = append(sum.SCTs, det)
			continue
		}

		valid, reason := verifySCTSignature(logEntry.pubKey, sct.HashAlg, sct.SigAlg, payload, sct.Signature)
		if !valid {
			if strings.HasPrefix(reason, "unsupported") {
				det.CryptoStatus = "unsupported_alg"
			} else {
				det.CryptoStatus = "invalid_signature"
			}
			det.Detail = reason
			sum.SCTs = append(sum.SCTs, det)
			continue
		}

		det.CryptoStatus = "verified"
		sum.VerifiedCount++

		// Distinct retirement eligibility rules for embedded vs TLS-delivered SCTs (Codex P1-3):
		// Embedded SCTs from retired logs remain eligible if timestamp <= retirement timestamp;
		// TLS-delivered SCTs from retired logs are NOT eligible per Chrome CT Policy.
		eligible := false
		switch logEntry.State {
		case "usable", "readonly", "qualified":
			eligible = true
		case "retired":
			if sct.Origin == "embedded" && logEntry.StateTimestampSec > 0 && tsMs <= logEntry.StateTimestampSec*1000 {
				eligible = true
			} else {
				det.Detail = "Cryptographically verified, but log is retired for this SCT delivery method/timestamp"
			}
		}

		if eligible {
			det.EligibleForRootConstraint = true
			sum.ConstraintEligibleCnt++
			eligibleTimestampsMs = append(eligibleTimestampsMs, tsMs)
			if logEntry.Operator != "" && !seenOps[logEntry.Operator] {
				seenOps[logEntry.Operator] = true
				sum.DistinctOperators = append(sum.DistinctOperators, logEntry.Operator)
			}
			if sum.EarliestVerifiedMs == 0 || tsMs < sum.EarliestVerifiedMs {
				sum.EarliestVerifiedMs = tsMs
			}
			if tsMs > sum.LatestVerifiedMs {
				sum.LatestVerifiedMs = tsMs
			}
		}
		sum.SCTs = append(sum.SCTs, det)
	}

	return sum, eligibleTimestampsMs
}
