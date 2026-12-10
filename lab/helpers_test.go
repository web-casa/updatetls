package lab

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/testcontainers/testcontainers-go"
	"github.com/updatetls/updatetls/engine/pkg/recipe"
)

type LabChecks = recipe.LabChecks
type LabCheckResult = recipe.LabCheckResult
type ControlCheck = recipe.ControlCheck
type VerifiedRecipeEntry = recipe.VerifiedLabEntry
type VerifiedRecipesFile = recipe.VerifiedRecipesDoc

type tlsProbeResult struct {
	Version    uint16
	Curve      string
	IsTLSAlert bool
	Err        error
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func gitShortCommit() string {
	out, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "local"
	}
	return strings.TrimSpace(string(out))
}

func generateSelfSignedP384(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lab.updatetls.test"},
		DNSNames:     []string{"localhost", "lab.updatetls.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func isTLSRejectionErr(err error) bool {
	if err == nil {
		return false
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "remote error: tls:") ||
		strings.Contains(msg, "tls: protocol version not supported") ||
		strings.Contains(msg, "tls: handshake failure") ||
		strings.Contains(msg, "connection reset by peer")
}

// probeTLS establishes TCP first (separating reachability from TLS policy rejection),
// then executes a TLS handshake bounded to [minVer, maxVer] and the exact curve list.
func probeTLS(addr string, minVer, maxVer uint16, curves []tls.CurveID) tlsProbeResult {
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return tlsProbeResult{Err: fmt.Errorf("tcp dial: %w", err)}
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(6 * time.Second))

	cfg := &tls.Config{
		InsecureSkipVerify: true, // ephemeral lab self-signed cert
		ServerName:         "lab.updatetls.test",
		MinVersion:         minVer,
		MaxVersion:         maxVer,
	}
	if len(curves) > 0 {
		cfg.CurvePreferences = curves
	}
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		return tlsProbeResult{
			IsTLSAlert: isTLSRejectionErr(err),
			Err:        err,
		}
	}
	st := conn.ConnectionState()
	return tlsProbeResult{
		Version: st.Version,
		Curve:   st.CurveID.String(),
	}
}

func probeTLS13Curve(addr string, curve tls.CurveID) tlsProbeResult {
	return probeTLS(addr, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{curve})
}

func probeTLS12(addr string) tlsProbeResult {
	return probeTLS(addr, tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384})
}

func probePostgresTLS(addr string, directALPN bool, minVer, maxVer uint16, curves []tls.CurveID) tlsProbeResult {
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return tlsProbeResult{Err: fmt.Errorf("tcp dial: %w", err)}
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(6 * time.Second))

	cfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "lab.updatetls.test",
		MinVersion:         minVer,
		MaxVersion:         maxVer,
	}
	if len(curves) > 0 {
		cfg.CurvePreferences = curves
	}
	if directALPN {
		cfg.NextProtos = []string{"postgresql"}
	} else {
		var req [8]byte
		binary.BigEndian.PutUint32(req[0:4], 8)
		binary.BigEndian.PutUint32(req[4:8], 80877103)
		if _, err := raw.Write(req[:]); err != nil {
			return tlsProbeResult{Err: err}
		}
		var ack [1]byte
		if _, err := io.ReadFull(raw, ack[:]); err != nil {
			return tlsProbeResult{Err: err}
		}
		if ack[0] != 'S' {
			return tlsProbeResult{Err: fmt.Errorf("postgres declined SSLRequest: %q", ack[0])}
		}
	}
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		return tlsProbeResult{
			IsTLSAlert: isTLSRejectionErr(err),
			Err:        err,
		}
	}
	st := conn.ConnectionState()
	return tlsProbeResult{
		Version: st.Version,
		Curve:   st.CurveID.String(),
	}
}

func waitForTLSReady(addr string, check func() bool, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	streak := 0
	for time.Now().Before(deadline) {
		if check() {
			streak++
			if streak >= 3 {
				return nil
			}
			time.Sleep(80 * time.Millisecond)
			continue
		}
		streak = 0
		time.Sleep(180 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for TLS transition on %s", addr)
}

func mustRenderActionable(t *testing.T, osID, svcID, polID string) *recipe.Result {
	t.Helper()
	r, err := recipe.RenderStrict(recipe.Request{
		OS:       osID,
		Service:  svcID,
		Policy:   polID,
		Topology: "direct",
		Lang:     "en",
	})
	if err != nil {
		t.Fatalf("recipe.RenderStrict(%s,%s,%s) failed: %v", osID, svcID, polID, err)
	}
	if !r.Actionable || r.Artifact == nil || strings.TrimSpace(r.Artifact.Content) == "" {
		t.Fatalf("expected actionable artifact for %s|%s|%s, got variant=%s", osID, svcID, polID, r.Variant)
	}
	return r
}

func execText(ctx context.Context, ctr testcontainers.Container, cmd ...string) (int, string) {
	code, r, err := ctr.Exec(ctx, cmd)
	if err != nil {
		return -1, ""
	}
	var outBuf, errBuf bytes.Buffer
	if _, copyErr := stdcopy.StdCopy(&outBuf, &errBuf, r); copyErr != nil {
		return code, ""
	}
	combined := strings.TrimSpace(outBuf.String())
	if combined == "" {
		combined = strings.TrimSpace(errBuf.String())
	} else if e := strings.TrimSpace(errBuf.String()); e != "" {
		combined = combined + "\n" + e
	}
	return code, combined
}

func extractLineContaining(text, substr string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, substr) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

type imageProvenance struct {
	ImageID        string
	RepoDigest     string
	TestedPlatform string
}

func inspectImageProvenance(ctx context.Context, ctr testcontainers.Container, imgRef string) imageProvenance {
	prov := imageProvenance{
		TestedPlatform: runtime.GOOS + "/" + runtime.GOARCH,
	}
	if insp, err := ctr.Inspect(ctx); err == nil && insp != nil {
		prov.ImageID = insp.Image
	}
	out, err := exec.Command("docker", "image", "inspect", "--format", "{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}|{{.Os}}/{{.Architecture}}", imgRef).Output()
	if err == nil {
		parts := strings.Split(strings.TrimSpace(string(out)), "|")
		if len(parts) >= 1 && parts[0] != "" {
			prov.RepoDigest = parts[0]
		}
		if len(parts) >= 2 && parts[1] != "/" && parts[1] != "" {
			prov.TestedPlatform = parts[1]
		}
	}
	return prov
}

func indentLines(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n") + "\n"
}

func mustWriteFileInContainer(t *testing.T, ctx context.Context, ctr testcontainers.Container, path, content string) {
	t.Helper()
	if err := ctr.CopyToContainer(ctx, []byte(content), path, 0o644); err != nil {
		t.Fatalf("CopyToContainer %s failed: %v", path, err)
	}
}

func makePassTLSCheckResults(polID, pqcGroup, clsGroup string, tls12Mode string, rollbackOK bool) (LabChecks, map[string]LabCheckResult) {
	checks := LabChecks{
		SyntaxCheck:      true,
		ServiceStart:     true,
		PQCHandshake:     true,
		RollbackVerified: rollbackOK,
	}
	res := map[string]LabCheckResult{
		"syntaxCheck":  {Status: "pass", Method: "daemon-config-check"},
		"serviceStart": {Status: "pass", Method: "tcp-listener-ready"},
		"pqcHandshake": {Status: "pass", Observed: pqcGroup, Method: "go-tls13-mlkem"},
	}
	if polID == "pqc-required" {
		checks.ClassicalFallback = false
		checks.ClassicalRejected = true
		res["classicalFallback"] = LabCheckResult{Status: "not_applicable", Method: "strict-hybrid-policy"}
		res["classicalRejected"] = LabCheckResult{Status: "pass", Observed: "tls-alert", Method: "go-tls13-x25519-only"}
	} else {
		checks.ClassicalFallback = true
		res["classicalFallback"] = LabCheckResult{Status: "pass", Observed: clsGroup, Method: "go-tls13-x25519"}
		res["classicalRejected"] = LabCheckResult{Status: "not_applicable", Method: "fallback-allowed"}
	}
	switch tls12Mode {
	case "accepted":
		checks.TLS12Accepted = true
		res["tls12Accepted"] = LabCheckResult{Status: "pass", Observed: "TLSv1.2", Method: "go-tls12-probe"}
		res["tls12Rejected"] = LabCheckResult{Status: "not_applicable"}
	case "rejected":
		checks.TLS12Rejected = true
		res["tls12Accepted"] = LabCheckResult{Status: "not_applicable"}
		res["tls12Rejected"] = LabCheckResult{Status: "pass", Observed: "tls-alert", Method: "go-tls12-probe"}
	default:
		res["tls12Accepted"] = LabCheckResult{Status: "not_applicable"}
		res["tls12Rejected"] = LabCheckResult{Status: "not_applicable"}
	}
	res["sshKexNegotiated"] = LabCheckResult{Status: "not_applicable"}
	if rollbackOK {
		res["rollbackVerified"] = LabCheckResult{Status: "pass", Method: "config-restore-reload"}
	} else {
		res["rollbackVerified"] = LabCheckResult{Status: "not_run", Method: "static-container-config"}
	}
	return checks, res
}

// replaceRunnerAndWriteVerifiedRecipes fails closed on malformed existing JSON, atomically replaces all
// entries belonging to `runner` while preserving other runners, and publishes via temp file + rename.
func replaceRunnerAndWriteVerifiedRecipes(t *testing.T, outPath, runner string, fresh []VerifiedRecipeEntry, now, commit string) {
	t.Helper()
	existing := VerifiedRecipesFile{Schema: "updatetls.lab-verified.v1"}
	if b, err := os.ReadFile(outPath); err == nil {
		if err := json.Unmarshal(b, &existing); err != nil {
			t.Fatalf("fail-closed: existing verified recipes file %s is malformed JSON: %v", outPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read existing %s: %v", outPath, err)
	}

	merged := make([]VerifiedRecipeEntry, 0, len(existing.Entries)+len(fresh))
	for _, e := range existing.Entries {
		if e.Runner != runner {
			merged = append(merged, e)
		}
	}
	merged = append(merged, fresh...)
	sort.Slice(merged, func(i, j int) bool {
		if merged[i].Key != merged[j].Key {
			return merged[i].Key < merged[j].Key
		}
		if merged[i].Runner != merged[j].Runner {
			return merged[i].Runner < merged[j].Runner
		}
		return merged[i].Scope < merged[j].Scope
	})

	doc := VerifiedRecipesFile{
		Schema:      "updatetls.lab-verified.v1",
		GeneratedAt: now,
		GitCommit:   commit,
		Entries:     merged,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	tmp, err := os.CreateTemp(dir, ".verified-recipes-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		t.Fatal(err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		t.Fatal(err)
	}
	t.Logf("Atomically replaced %d %s entries (total %d) in %s", len(fresh), runner, len(merged), outPath)
}
