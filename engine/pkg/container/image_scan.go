package container

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/catalog"
	"github.com/updatetls/updatetls/engine/pkg/probe"
	"github.com/updatetls/updatetls/engine/pkg/report"
)

const (
	maxTarInputBytes        = 2 * 1024 * 1024 * 1024 // 2 GB archive size limit
	maxLayers               = 64
	maxEntriesPerLayer      = 50000
	maxTotalScannedBytes    = 256 * 1024 * 1024 // 256 MB total extracted inspection cap
	maxDecompressTotalBytes = 512 * 1024 * 1024 // 512 MB GLOBAL hard cap on gzip-decompressed bytes across ALL layers (anti-zip-bomb)
	maxConfigFileBytes      = 128 * 1024
	maxBinaryFileBytes      = 16 * 1024 * 1024
)

type budgetedReader struct {
	r         io.Reader
	remaining *int64
	exceeded  *bool
}

func (b *budgetedReader) Read(p []byte) (int, error) {
	if *b.remaining <= 0 {
		*b.exceeded = true
		return 0, io.EOF
	}
	if int64(len(p)) > *b.remaining {
		p = p[:*b.remaining]
	}
	n, err := b.r.Read(p)
	*b.remaining -= int64(n)
	if *b.remaining <= 0 && err == nil {
		*b.exceeded = true
	}
	return n, err
}

func shortPathHash(rel string) string {
	sum := sha256.Sum256([]byte(rel))
	return hex.EncodeToString(sum[:3])
}

func stripHashComments(raw []byte) []byte {
	var sb strings.Builder
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	return []byte(sb.String())
}

var (
	reOpenSSLBanner = regexp.MustCompile(`OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z0-9-]*)`)
	reGoVer         = regexp.MustCompile(`^go([0-9]+)\.([0-9]+)`)
	reNginxCurve    = regexp.MustCompile(`(?i)\bssl_ecdh_curve\s+([^;]+);`)
	reSSHKex        = regexp.MustCompile(`(?im)^\s*KexAlgorithms\s+(.+)$`)
)

type dockerManifestEntry struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

type ociIndex struct {
	Manifests []struct {
		Digest string `json:"digest"`
	} `json:"manifests"`
}

type ociManifest struct {
	Layers []struct {
		Digest string `json:"digest"`
	} `json:"layers"`
}

type layerArtifact struct {
	kind    string // "os-release" | "libcrypto" | "go-bin" | "nginx-cfg" | "sshd-cfg"
	relPath string
	data    []byte
	goVer   string
	osslVer string
}

// ScanImageTar inspects a Docker `docker save` or OCI image tarball completely offline
// without requiring a Docker/Podman daemon, and returns a standard UpdateTLS HostAuditReport.
func ScanImageTar(tarPath string, outDir string, overwrite bool, cbomSpec string) (*report.HostAuditReport, error) {
	if cbomSpec == "" {
		cbomSpec = "1.7"
	}
	clean := filepath.Clean(strings.TrimSpace(tarPath))
	if clean == "" {
		return nil, fmt.Errorf("missing image tar path")
	}
	absPath, err := filepath.Abs(clean)
	if err != nil {
		return nil, err
	}
	parentDir := filepath.Dir(absPath)
	resolvedParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return nil, fmt.Errorf("resolve parent directory: %w", err)
	}
	if resolvedParent != parentDir {
		return nil, fmt.Errorf("symlink in parent directory path is rejected for safety")
	}

	f, err := openRegularNoFollow(absPath)
	if err != nil {
		return nil, fmt.Errorf("safe open image tar failed: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("image tar must be a regular file")
	}
	if info.Size() > maxTarInputBytes {
		return nil, fmt.Errorf("image tar exceeds 2 GB safety cap")
	}

	// Pass 1: Read outer tar archive to discover manifest.json / index.json and layer entries.
	// Store layer blobs or inspect directly in order.
	outerEntries := map[string][]byte{}
	var layerOrder []string
	var scanWarnings []string
	imageLabel := filepath.Base(absPath)
	var totalBytes int64
	outerTruncated := false

	tr := tar.NewReader(f)
	entryCount := 0
	isFlatRootfs := false

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read outer tar: %w", err)
		}
		entryCount++
		if entryCount > maxEntriesPerLayer {
			outerTruncated = true
			break
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		cleanName := normalizeTarPath(hdr.Name)
		if cleanName == "etc/os-release" || cleanName == "usr/lib/os-release" {
			isFlatRootfs = true
		}

		isMetadata := cleanName == "manifest.json" || cleanName == "index.json"
		// Keep manifest.json, index.json, OCI manifests, and layer blobs (bounded by maxTotalScannedBytes)
		wantOuter := isMetadata ||
			strings.HasSuffix(cleanName, ".tar") ||
			strings.HasSuffix(cleanName, ".tar.gz") ||
			strings.HasSuffix(cleanName, ".tgz") ||
			strings.HasPrefix(cleanName, "blobs/sha256/")

		if !wantOuter {
			continue
		}
		if isMetadata {
			// Always retain small manifest/index metadata even if large blobs filled totalBytes.
			if hdr.Size <= 2*1024*1024 {
				if buf, rErr := io.ReadAll(io.LimitReader(tr, 2*1024*1024+1)); rErr == nil && len(buf) <= 2*1024*1024 {
					outerEntries[cleanName] = buf
				}
			}
			continue
		}
		if totalBytes+hdr.Size > maxTotalScannedBytes {
			outerTruncated = true
			continue
		}
		buf, rErr := io.ReadAll(io.LimitReader(tr, maxTotalScannedBytes-totalBytes+1))
		if rErr != nil {
			continue
		}
		if totalBytes+int64(len(buf)) > maxTotalScannedBytes {
			outerTruncated = true
			continue
		}
		totalBytes += int64(len(buf))
		outerEntries[cleanName] = buf
	}
	if outerTruncated {
		scanWarnings = append(scanWarnings, "outer archive exceeded scan budget (256 MiB / 50000 entries); some image layers may not have been inspected")
	}

	// Determine layer ordering from Docker manifest.json or OCI index.json
	if rawManifest, ok := outerEntries["manifest.json"]; ok {
		var entries []dockerManifestEntry
		if json.Unmarshal(rawManifest, &entries) == nil && len(entries) > 0 {
			if len(entries[0].RepoTags) > 0 && entries[0].RepoTags[0] != "" {
				imageLabel = entries[0].RepoTags[0]
			}
			for _, l := range entries[0].Layers {
				layerOrder = append(layerOrder, normalizeTarPath(l))
			}
		}
	} else if rawIdx, ok := outerEntries["index.json"]; ok {
		var idx ociIndex
		if json.Unmarshal(rawIdx, &idx) == nil && len(idx.Manifests) > 0 {
			dg := strings.TrimPrefix(idx.Manifests[0].Digest, "sha256:")
			if rawMan, exists := outerEntries["blobs/sha256/"+dg]; exists {
				var man ociManifest
				if json.Unmarshal(rawMan, &man) == nil {
					for _, l := range man.Layers {
						ldg := strings.TrimPrefix(l.Digest, "sha256:")
						layerOrder = append(layerOrder, "blobs/sha256/"+ldg)
					}
				}
			}
		}
	}

	// Effective filesystem overlay map (upper layers override lower layers; .wh. deletes lower entries)
	fsState := map[string]*layerArtifact{}
	var scannedBudget int64
	decompressRemaining := int64(maxDecompressTotalBytes)
	decompressExceeded := false
	layersInspected := 0

	if len(layerOrder) > 0 {
		if len(layerOrder) > maxLayers {
			scanWarnings = append(scanWarnings, fmt.Sprintf("image has %d layers; capped at %d layers", len(layerOrder), maxLayers))
			layerOrder = layerOrder[:maxLayers]
		}
		seenLayers := make(map[string]bool, len(layerOrder))
		for _, lp := range layerOrder {
			if seenLayers[lp] {
				continue // Deduplicate repeated layer references to prevent gzip-bomb amplification
			}
			seenLayers[lp] = true
			blob, ok := outerEntries[lp]
			if !ok || len(blob) == 0 {
				continue
			}
			layersInspected++
			inspectLayerTarBytes(blob, fsState, &scannedBudget, &decompressRemaining, &decompressExceeded)
			if decompressExceeded || scannedBudget >= maxTotalScannedBytes {
				break
			}
		}
	} else if isFlatRootfs {
		// Rewind and inspect single-layer rootfs tarball directly
		if _, err := f.Seek(0, io.SeekStart); err == nil {
			layersInspected = 1
			inspectLayerTarReader(f, fsState, &scannedBudget)
		}
	} else {
		return nil, fmt.Errorf("archive does not appear to be a Docker save (manifest.json), OCI layout (index.json), or Linux rootfs tarball")
	}
	if decompressExceeded {
		scanWarnings = append(scanWarnings, "global gzip decompression budget (512 MiB) reached; remaining layer content was skipped")
	}

	rep := buildContainerAuditReport(imageLabel, layersInspected, fsState, scanWarnings, cbomSpec)
	if strings.TrimSpace(outDir) != "" {
		if err := report.WriteOfflineArtifacts(rep, report.WriteOptions{
			OutDir:    outDir,
			Overwrite: overwrite,
			CBOMSpec:  cbomSpec,
			Lang:      "en",
		}); err != nil {
			return nil, fmt.Errorf("write image-scan artifacts: %w", err)
		}
	}
	return rep, nil
}

func normalizeTarPath(p string) string {
	cleaned := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	cleaned = strings.TrimPrefix(cleaned, "./")
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." {
		return ""
	}
	return cleaned
}

func inspectLayerTarBytes(blob []byte, fsState map[string]*layerArtifact, budget *int64, decompressRemaining *int64, decompressExceeded *bool) {
	var r io.Reader = bytes.NewReader(blob)
	// Auto-detect gzip-compressed OCI/Docker layer (0x1f 0x8b) with global cross-layer decompression cap
	if len(blob) >= 2 && blob[0] == 0x1f && blob[1] == 0x8b {
		if *decompressRemaining <= 0 {
			*decompressExceeded = true
			return
		}
		gz, err := gzip.NewReader(bytes.NewReader(blob))
		if err != nil {
			return
		}
		defer gz.Close()
		r = &budgetedReader{
			r:         gz,
			remaining: decompressRemaining,
			exceeded:  decompressExceeded,
		}
	}
	inspectLayerTarReader(r, fsState, budget)
}

func inspectLayerTarReader(r io.Reader, fsState map[string]*layerArtifact, budget *int64) {
	tr := tar.NewReader(r)
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		count++
		if count > maxEntriesPerLayer || *budget >= maxTotalScannedBytes {
			break
		}
		rel := normalizeTarPath(hdr.Name)
		if rel == "" {
			continue
		}

		// Handle OCI/Docker whiteouts (.wh.<name> or .wh..wh..opq)
		base := path.Base(rel)
		dir := path.Dir(rel)
		if base == ".wh..wh..opq" {
			prefix := dir + "/"
			if dir == "." {
				prefix = ""
			}
			for k := range fsState {
				if prefix == "" || strings.HasPrefix(k, prefix) {
					delete(fsState, k)
				}
			}
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			target := strings.TrimPrefix(base, ".wh.")
			fullTarget := target
			if dir != "." {
				fullTarget = dir + "/" + target
			}
			delete(fsState, fullTarget)
			for k := range fsState {
				if strings.HasPrefix(k, fullTarget+"/") {
					delete(fsState, k)
				}
			}
			continue
		}

		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		// Any upper-layer regular file at the same path shadows the lower layer (even if empty or replaced by a non-matching binary).
		delete(fsState, rel)
		if hdr.Size <= 0 {
			continue
		}

		kind, maxSize := classifyInterestedFile(rel)
		if kind == "" {
			continue
		}
		if hdr.Size > maxSize || *budget+hdr.Size > maxTotalScannedBytes {
			continue
		}

		data, rErr := io.ReadAll(io.LimitReader(tr, maxSize+1))
		if rErr != nil || int64(len(data)) > maxSize {
			continue
		}
		*budget += int64(len(data))

		art := &layerArtifact{kind: kind, relPath: rel}
		switch kind {
		case "os-release", "nginx-cfg", "sshd-cfg":
			art.data = data
			fsState[rel] = art
		case "libcrypto":
			if m := reOpenSSLBanner.FindSubmatch(data); len(m) > 1 {
				art.osslVer = string(m[1])
				fsState[rel] = art
			}
		case "go-bin":
			// Only retain ELF binaries carrying Go buildinfo
			if len(data) >= 4 && bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
				if bi, err := buildinfo.Read(bytes.NewReader(data)); err == nil && bi != nil && bi.GoVersion != "" {
					art.goVer = bi.GoVersion
					fsState[rel] = art
				}
			}
		}
	}
}

func classifyInterestedFile(rel string) (string, int64) {
	if rel == "etc/os-release" || rel == "usr/lib/os-release" {
		return "os-release", maxConfigFileBytes
	}
	if rel == "etc/nginx/nginx.conf" || (strings.HasPrefix(rel, "etc/nginx/") && strings.HasSuffix(rel, ".conf")) {
		return "nginx-cfg", maxConfigFileBytes
	}
	if rel == "etc/ssh/sshd_config" || (strings.HasPrefix(rel, "etc/ssh/sshd_config.d/") && strings.HasSuffix(rel, ".conf")) {
		return "sshd-cfg", maxConfigFileBytes
	}
	base := path.Base(rel)
	if strings.HasPrefix(base, "libcrypto.so") || strings.HasPrefix(base, "libssl.so") {
		return "libcrypto", maxBinaryFileBytes
	}
	if strings.HasPrefix(rel, "usr/local/bin/") || strings.HasPrefix(rel, "app/") || strings.HasPrefix(rel, "usr/bin/") {
		if !strings.Contains(base, ".") {
			return "go-bin", maxBinaryFileBytes
		}
	}
	return "", 0
}

func parseOSRelease(raw []byte) (prettyName, id, versionID string) {
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok {
			v = strings.Trim(v, `"'`)
			switch k {
			case "PRETTY_NAME":
				prettyName = v
			case "ID":
				id = v
			case "VERSION_ID":
				versionID = v
			}
		}
	}
	return
}

func versionGte(ver string, wantMaj, wantMin int) bool {
	parts := strings.Split(ver, ".")
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	for i := 0; i < len(minStr); i++ {
		if minStr[i] < '0' || minStr[i] > '9' {
			minStr = minStr[:i]
			break
		}
	}
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > wantMaj || (maj == wantMaj && min >= wantMin)
}

func buildContainerAuditReport(imageLabel string, layers int, fsState map[string]*layerArtifact, scanWarnings []string, cbomSpec string) *report.HostAuditReport {
	osPretty := "Unknown Container Base OS"
	for _, k := range []string{"etc/os-release", "usr/lib/os-release"} {
		if art, ok := fsState[k]; ok {
			if p, id, vid := parseOSRelease(art.data); p != "" {
				osPretty = p
			} else if id != "" {
				osPretty = strings.TrimSpace(id + " " + vid)
			}
			break
		}
	}

	var findings []report.AuditFinding
	keys := make([]string, 0, len(fsState))
	for k := range fsState {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	seenOpenSSL := map[string]bool{}
	for _, k := range keys {
		art := fsState[k]
		switch art.kind {
		case "libcrypto":
			if art.osslVer == "" || seenOpenSSL[art.osslVer] {
				continue
			}
			seenOpenSSL[art.osslVer] = true
			verdict := catalog.EvaluateVersion(catalog.VersionEvalRequest{Product: "openssl", Version: art.osslVer})
			isNative := verdict.State == "default_enabled" || verdict.State == "capable"
			state := "classical_only"
			label := "Classical Only (OpenSSL < 3.5)"
			summary := fmt.Sprintf("Container layer bundles OpenSSL %s at /%s, which lacks native FIPS 203 ML-KEM.", art.osslVer, art.relPath)
			rem := "Rebuild container from a base image shipping OpenSSL 3.5+ (e.g. debian:trixie, ubuntu:26.04, alpine:3.22+)."
			algs := []string{"X25519"}
			if isNative {
				state = "capable"
				label = verdict.Label
				summary = fmt.Sprintf("Container layer ships OpenSSL %s at /%s with native ML-KEM/ML-DSA support.", art.osslVer, art.relPath)
				rem = "Verify runtime TLS services inside this container do not pin legacy ssl_ecdh_curve directives."
				algs = verdict.Algorithms
			}
			findings = append(findings, report.AuditFinding{
				ID:              "container-openssl-" + strings.ReplaceAll(art.osslVer, ".", "-"),
				Category:        "Container Crypto Library",
				Name:            "Container OpenSSL (" + path.Base(art.relPath) + ")",
				Version:         art.osslVer,
				EvidenceState:   state,
				EvidenceKind:    "binary_capability",
				EvidenceLabel:   label,
				Method:          "OCI/Docker Tar Layer ELF Banner Inspection",
				Source:          "/" + art.relPath,
				Confidence:      "high",
				Summary:         summary,
				EvidenceDetail:  fmt.Sprintf("image=%s layers=%d banner=OpenSSL %s rule=%s", imageLabel, layers, art.osslVer, verdict.MatchedRuleID),
				Limitations:     "Static image layer inspection; runtime provider config and active listening handshakes require live verification.",
				AlgorithmsFound: algs,
				Remediation:     rem,
			})

		case "go-bin":
			goVerdict := catalog.EvaluateVersion(catalog.VersionEvalRequest{Product: "go", Version: art.goVer})
			isModernGo := goVerdict.State == "default_enabled" || goVerdict.State == "capable"
			state := "classical_only"
			label := "Classical Go Binary (< 1.24)"
			summary := fmt.Sprintf("Go binary /%s compiled with %s lacks stdlib X25519MLKEM768 (requires Go 1.24+).", art.relPath, art.goVer)
			rem := "Recompile this Go binary with Go 1.24+ (recommended Go 1.27+) so crypto/tls enables X25519MLKEM768 by default."
			algs := []string{"X25519"}
			if isModernGo {
				state = "capable"
				label = goVerdict.Label
				summary = fmt.Sprintf("Go binary /%s compiled with %s includes stdlib crypto/tls ML-KEM (OS OpenSSL independent).", art.relPath, art.goVer)
				rem = "Confirm GODEBUG=tlsmlkem=0 is not set in container env and verify live handshake."
				algs = goVerdict.Algorithms
			}
			findings = append(findings, report.AuditFinding{
				ID:              "container-gobin-" + strings.ReplaceAll(path.Base(art.relPath), "_", "-") + "-" + shortPathHash(art.relPath),
				Category:        "Container Static Binary",
				Name:            "Go Binary: " + path.Base(art.relPath),
				Version:         art.goVer,
				EvidenceState:   state,
				EvidenceKind:    "binary_capability",
				EvidenceLabel:   label,
				Method:          "Go debug/buildinfo ELF Inspection",
				Source:          "/" + art.relPath,
				Confidence:      "high",
				Summary:         summary,
				EvidenceDetail:  fmt.Sprintf("image=%s path=/%s toolchain=%s", imageLabel, art.relPath, art.goVer),
				Limitations:     "Confirms Go compiler version; custom CurvePreferences or GODEBUG env vars can alter runtime negotiation.",
				AlgorithmsFound: algs,
				Remediation:     rem,
			})

		case "nginx-cfg":
			stripped := stripHashComments(art.data)
			if m := reNginxCurve.FindSubmatch(stripped); len(m) > 1 {
				val := strings.TrimSpace(string(m[1]))
				hasPQ := strings.Contains(strings.ToUpper(val), "MLKEM")
				state := "classical_only"
				label := "Configured Classical Pin (ssl_ecdh_curve)"
				if hasPQ {
					state = "configured"
					label = "Configured Hybrid ML-KEM (ssl_ecdh_curve)"
				}
				findings = append(findings, report.AuditFinding{
					ID:             "container-nginx-" + strings.ReplaceAll(path.Base(art.relPath), ".", "-") + "-" + shortPathHash(art.relPath),
					Category:       "Container Web Config",
					Name:           "Nginx Config: " + path.Base(art.relPath),
					Version:        "static-config",
					EvidenceState:  state,
					EvidenceKind:   "configured",
					EvidenceLabel:  label,
					Method:         "Container Layer Config Parser",
					Source:         "/" + art.relPath,
					Confidence:     "high",
					Summary:        fmt.Sprintf("Found explicit ssl_ecdh_curve '%s' baked into container image at /%s.", val, art.relPath),
					EvidenceDetail: "ssl_ecdh_curve " + val,
					Limitations:    "Volume mounts at container startup may override baked-in configs.",
					Remediation:    "Update ssl_ecdh_curve to X25519MLKEM768:SecP256r1MLKEM768/X25519:secp384r1 on OpenSSL 3.5+ base images.",
				})
			}

		case "sshd-cfg":
			stripped := stripHashComments(art.data)
			if m := reSSHKex.FindSubmatch(stripped); len(m) > 1 {
				val := strings.TrimSpace(string(m[1]))
				hasPQ := strings.Contains(strings.ToLower(val), "mlkem768") || strings.Contains(strings.ToLower(val), "sntrup761")
				state := "classical_only"
				label := "Configured Classical SSH KEX"
				if hasPQ {
					state = "configured"
					label = "Configured PQC SSH KEX"
				}
				findings = append(findings, report.AuditFinding{
					ID:             "container-sshd-" + strings.ReplaceAll(path.Base(art.relPath), ".", "-") + "-" + shortPathHash(art.relPath),
					Category:       "Container SSH Config",
					Name:           "OpenSSH Config: " + path.Base(art.relPath),
					Version:        "static-config",
					EvidenceState:  state,
					EvidenceKind:   "configured",
					EvidenceLabel:  label,
					Method:         "Container Layer Config Parser",
					Source:         "/" + art.relPath,
					Confidence:     "high",
					Summary:        fmt.Sprintf("Found explicit KexAlgorithms '%s' baked into container image at /%s.", val, art.relPath),
					EvidenceDetail: "KexAlgorithms " + val,
					Limitations:    "Static image layer config only.",
					Remediation:    "Include mlkem768x25519-sha256 on OpenSSH 9.9+/10.0+ container images.",
				})
			}
		}
	}

	if len(findings) == 0 {
		findings = append(findings, report.AuditFinding{
			ID:            "container-base-os",
			Category:      "Container Base Image",
			Name:          imageLabel,
			Version:       osPretty,
			EvidenceState: "unknown",
			EvidenceKind:  "unknown",
			EvidenceLabel: "No OpenSSL/Go TLS Binaries Detected",
			Method:        "OCI/Docker Tar Layer Inspection",
			Source:        imageLabel,
			Confidence:    "medium",
			Summary:       fmt.Sprintf("Inspected %d image layer(s) for %s (%s); no standard libcrypto.so, Go binary, or Nginx/SSH TLS config found in scanned paths.", layers, imageLabel, osPretty),
			Limitations:   "Distroless or statically linked C/Rust binaries outside standard paths require live runtime probing.",
			Remediation:   "Run `updatetls probe --target` against the running container's exposed port for live wire verification.",
		})
	}

	rep := &report.HostAuditReport{
		Schema:          report.AuditSchemaVersion,
		RulesVersion:    probe.RulesVersion,
		ProbeVersion:    probe.EngineVersion,
		ClientProfile:   "container-image-tar-scanner",
		GoRuntime:       runtime.Version(),
		RedactionMode:   "none",
		Hostname:        "container:" + imageLabel,
		OS:              osPretty,
		Kernel:          fmt.Sprintf("oci-tar-layers=%d", layers),
		Arch:            runtime.GOARCH,
		ScannedAt:       time.Now().UTC().Format(time.RFC3339),
		PrivacyBoundary: "100% offline air-gapped OCI/Docker tar layer inspection; zero upload, zero Docker daemon required.",
		ListenersFound:  []string{},
		Warnings:        scanWarnings,
		Findings:        findings,
	}
	rep.AssetIdentity = report.BuildStableAssetIdentity("", rep.Hostname, "", false)
	rep.RecomputeCoverage()
	rep.PopulateEvidenceModels()
	return rep
}
