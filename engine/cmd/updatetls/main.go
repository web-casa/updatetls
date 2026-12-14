package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/catalog"
	"github.com/updatetls/updatetls/engine/pkg/container"
	"github.com/updatetls/updatetls/engine/pkg/mcp"
	"github.com/updatetls/updatetls/engine/pkg/probe"
	"github.com/updatetls/updatetls/engine/pkg/recipe"
	"github.com/updatetls/updatetls/engine/pkg/report"
	"github.com/updatetls/updatetls/engine/pkg/tlcp"
	"github.com/updatetls/updatetls/engine/pkg/wire"
)

var (
	version   = "2.19.0"
	commit    = "local"
	buildDate = "unknown"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	if version != "" {
		probe.EngineVersion = version
	}
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "help", "-h", "--help":
		printUsage()
		return

	case "version", "-v", "--version":
		cgoState := "unknown"
		if bi, ok := debug.ReadBuildInfo(); ok && bi != nil {
			for _, s := range bi.Settings {
				if s.Key == "CGO_ENABLED" {
					cgoState = s.Value
					break
				}
			}
		}
		if tlcp.TongsuoCGOEnabled() {
			fmt.Printf("updatetls %s (commit=%s, built=%s, CGO_ENABLED=%s, tongsuo=true, lib=%s unified PQC+GM engine)\n", version, commit, buildDate, cgoState, tlcp.TongsuoLibraryVersion())
		} else {
			fmt.Printf("updatetls %s (commit=%s, built=%s, CGO_ENABLED=%s, tongsuo=false unified PQC engine)\n", version, commit, buildDate, cgoState)
		}

	case "observe":
		runObserveCmd(os.Args[2:])

	case "scan":
		fs := flag.NewFlagSet("scan", flag.ContinueOnError)
		host := fs.String("host", "", "Public domain name (or domain:port) for ONLINE observation")
		protocol := fs.String("protocol", "", "Optional public protocol (https|dot|doq|smtps|smtp-starttls|imaps|imap-starttls|pop3s)")
		timeoutSec := fs.Int("timeout", 15, "End-to-end timeout in seconds (1-300)")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		if *host == "" {
			fmt.Fprintln(os.Stderr, `{"error":"missing --host flag"}`)
			os.Exit(2)
		}
		if *timeoutSec < 1 || *timeoutSec > 300 {
			fmt.Fprintln(os.Stderr, `{"error":"--timeout must be between 1 and 300 seconds"}`)
			os.Exit(2)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutSec)*time.Second)
		defer cancel()
		res, err := probe.ScanPublicHostWithOptions(ctx, probe.ScanOptions{
			Host:     *host,
			Protocol: strings.TrimSpace(*protocol),
		})
		if err != nil {
			b, _ := json.Marshal(map[string]string{"error": err.Error()})
			fmt.Fprintln(os.Stderr, string(b))
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(res)

	case "probe":
		fs := flag.NewFlagSet("probe", flag.ContinueOnError)
		outDir := fs.String("out", "./updatetls-report", "Local output directory (0700; pass empty string to skip disk write with --json)")
		overwrite := fs.Bool("overwrite", false, "Allow overwriting existing report artifacts in --out")
		formatFlag := fs.String("format", "all", "Comma-separated output formats to write in --out (all | json,html,md,cdx,sarif)")
		autoTargets := fs.Bool("auto-targets", true, "Automatically probe discovered local loopback encrypted services (22/443/8443/5432/3306/...) when --target is omitted")
		var targets multiStringFlag
		fs.Var(&targets, "target", "Repeatable local target URL (https/tls/rediss/ssh/postgres/mysql/smtp/imap/tlcp/gm-tls13://127.0.0.1:port)")
		sni := fs.String("sni", "", "Legacy single-target SNI (use ?sni= in --target URL for multiple targets)")
		allowNonLoopback := fs.Bool("allow-non-loopback", false, "Explicitly permit probing non-loopback addresses")
		gmCAFile := fs.String("gm-ca-file", "", "Optional PEM CA bundle for tlcp:// and gm-tls13:// targets (loaded into memory, path never emitted)")
		gmSignCert := fs.String("gm-sign-cert", "", "Optional local TLCP SM2 signing certificate PEM for pure-Go static inspection")
		gmEncCert := fs.String("gm-enc-cert", "", "Optional local TLCP SM2 encryption certificate PEM for pure-Go static inspection")
		noExec := fs.Bool("no-exec", false, "Disable external read-only helper commands (openssl/ssh)")
		redactHost := fs.Bool("redact-host", false, "Redact OS hostname only")
		redactFull := fs.Bool("redact", false, "Full shareable redaction (hostname, non-loopback IPs, SNIs, cert subjects, user paths)")
		redactStrict := fs.Bool("redact-strict", false, "Strict shareable redaction (full + anonymize non-standard systemd units and process names)")
		langFlag := fs.String("lang", "auto", "Human-facing terminal & HTML report language: auto | zh | en")
		hostSalt := fs.String("host-salt", "", "Optional org/local salt for deterministic anonymous assetIdentity.assetId (or env UPDATETLS_HOST_SALT)")
		hostRoot := fs.String("host-root", "", "Optional read-only mounted host filesystem root (e.g. /host for container/DaemonSet auditing; implies --no-exec)")
		policy := fs.String("policy", "", "Optional explicit policy evaluation (nist-ir-8547 | cnsa-2.0 | chrome-2027 | gmt-tlcp | gmt-pqc-dual); omitted keeps policyResult=unknown")
		pgDir := fs.String("postgres-dir", "", "Optional explicit PostgreSQL config directory containing postgresql.conf")
		cbomSpec := fs.String("cbom-spec", "1.7", "CycloneDX CBOM spec version (1.7 default, or 1.6 for legacy compatibility)")
		timeoutSec := fs.Int("timeout", 0, "Optional global timeout in seconds for active --target probes (0 = auto-scaled)")
		jsonOut := fs.Bool("json", false, "Print report JSON to stdout")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		if *timeoutSec < 0 || *timeoutSec > 600 {
			fmt.Fprintln(os.Stderr, "probe failed: --timeout must be between 0 and 600 seconds")
			os.Exit(2)
		}
		if *cbomSpec != "1.7" && *cbomSpec != "1.6" {
			fmt.Fprintln(os.Stderr, "probe failed: --cbom-spec must be 1.7 or 1.6")
			os.Exit(2)
		}
		selectedFormats, fmtErr := report.ParseArtifactFormats(*formatFlag)
		if fmtErr != nil {
			fmt.Fprintf(os.Stderr, "probe failed: %v\n", fmtErr)
			os.Exit(2)
		}
		resolvedLang, langErr := report.ParseLang(*langFlag)
		if langErr != nil {
			fmt.Fprintf(os.Stderr, "probe failed: %v\n", langErr)
			os.Exit(2)
		}

		rep, err := probe.RunHostAudit(probe.ProbeOptions{
			OutDir:           *outDir,
			Overwrite:        *overwrite,
			Formats:          selectedFormats,
			AutoTargets:      *autoTargets,
			Targets:          targets,
			TargetSNI:        *sni,
			AllowNonLoopback: *allowNonLoopback,
			GMCAFile:         *gmCAFile,
			GMSignCertFile:   *gmSignCert,
			GMEncCertFile:    *gmEncCert,
			NoExec:           *noExec,
			RedactHost:       *redactHost,
			RedactFull:       *redactFull,
			RedactStrict:     *redactStrict,
			Lang:             resolvedLang,
			HostSalt:         *hostSalt,
			HostRoot:         *hostRoot,
			Policy:           *policy,
			GlobalTimeout:    time.Duration(*timeoutSec) * time.Second,
			CBOMSpec:         *cbomSpec,
			PostgresDir:      *pgDir,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "probe failed: %v\n", err)
			if errors.Is(err, wire.ErrInvalidTargetSpec) {
				os.Exit(2)
			}
			os.Exit(1)
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return
		}
		fmt.Print(report.RenderTerminalSummary(rep, resolvedLang, stdoutSupportsColor(), *outDir, selectedFormats))

	case "diff":
		fs := flag.NewFlagSet("diff", flag.ContinueOnError)
		jsonOut := fs.Bool("json", false, "Output structured diff as JSON")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(report.DiffExitError)
		}
		if fs.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "Usage: updatetls diff [--json] <before/report.json> <after/report.json>")
			os.Exit(report.DiffExitError)
		}
		before, err := report.LoadReportFile(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed loading before report: %v\n", err)
			os.Exit(report.DiffExitError)
		}
		after, err := report.LoadReportFile(fs.Arg(1))
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed loading after report: %v\n", err)
			os.Exit(report.DiffExitError)
		}
		diffRes := report.DiffReports(before, after)
		if *jsonOut {
			b, _ := json.MarshalIndent(diffRes, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Print(report.FormatDiffText(diffRes))
		}
		os.Exit(diffRes.ExitCode)

	case "tlcp-probe":
		fs := flag.NewFlagSet("tlcp-probe", flag.ContinueOnError)
		target := fs.String("target", "", "Target host:port for GB/T 38636 TLCP 1.1 / RFC 8998 / SM2+PQC probe (e.g. 127.0.0.1:443)")
		sni := fs.String("sni", "", "Optional SNI / verification hostname")
		mode := fs.String("mode", tlcp.ModeTLCP, "Probe mode: tlcp | rfc8998 | sm2-pqc | all")
		caFile := fs.String("ca-file", "", "Optional PEM CA bundle for enterprise SM2 CA trust verification (path never emitted in output)")
		strict := fs.Bool("strict", false, "Enforce strict SSL_VERIFY_PEER and NTLS keyUsage during handshake")
		timeoutSec := fs.Int("timeout", 8, "Probe timeout in seconds (1-60)")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		if strings.TrimSpace(*target) == "" {
			fmt.Fprintln(os.Stderr, `{"error":"missing --target host:port"}`)
			os.Exit(2)
		}
		if *timeoutSec < 1 || *timeoutSec > 60 {
			fmt.Fprintln(os.Stderr, `{"error":"--timeout must be between 1 and 60 seconds"}`)
			os.Exit(2)
		}
		normMode := strings.ToLower(strings.TrimSpace(*mode))
		if normMode != tlcp.ModeAll {
			if _, ok := tlcp.NormalizeMode(normMode); !ok {
				fmt.Fprintln(os.Stderr, `{"error":"invalid --mode (allowed: tlcp, rfc8998, sm2-pqc, all)"}`)
				os.Exit(2)
			}
		}
		h, portStr, err := net.SplitHostPort(strings.TrimSpace(*target))
		if err != nil {
			h = strings.Trim(strings.TrimSpace(*target), "[]")
			portStr = "443"
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			fmt.Fprintln(os.Stderr, `{"error":"invalid port in --target"}`)
			os.Exit(2)
		}
		var caPEM []byte
		if strings.TrimSpace(*caFile) != "" {
			caPEM, err = tlcp.LoadCABundle(strings.TrimSpace(*caFile))
			if err != nil {
				b, _ := json.Marshal(map[string]string{"error": err.Error()})
				fmt.Fprintln(os.Stderr, string(b))
				os.Exit(2)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutSec)*time.Second)
		defer cancel()

		// Resolve & pin target IP once so --mode all hits one consistent endpoint (Codex P1-3)
		pinnedIP, _, resolveErr := wire.ResolvePinnedTarget(ctx, wire.TargetSpec{
			Host:             h,
			Port:             portNum,
			AllowNonLoopback: true, // standalone diagnostic tlcp-probe explicitly dials user-supplied --target
		})
		if resolveErr != nil {
			b, _ := json.Marshal(map[string]string{"error": resolveErr.Error()})
			fmt.Fprintln(os.Stderr, string(b))
			os.Exit(1)
		}

		opts := tlcp.ProbeOptions{
			DialHost:     h,
			PinnedIP:     pinnedIP,
			ServerName:   strings.TrimSpace(*sni),
			Port:         portNum,
			Mode:         normMode,
			CAPEM:        caPEM,
			StrictVerify: *strict,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if normMode == tlcp.ModeAll {
			bundle := tlcp.ProbeAllModes(ctx, opts)
			_ = enc.Encode(bundle)
			tracks := []*tlcp.TLCPObservation{bundle.TLCP, bundle.RFC8998, bundle.SM2PQC}
			anyFailed := false
			anyVerified := false
			anyUnverified := false
			for _, tr := range tracks {
				if tr == nil {
					continue
				}
				if tr.Status == "probe_failed" || tr.Status == "adapter_required" {
					anyFailed = true
				}
				if tr.CertVerified {
					anyVerified = true
				}
				if strings.HasSuffix(tr.Status, "_unverified_cert") {
					anyUnverified = true
				}
			}
			// Exit code contract (Codex P1-4): non-zero on probe_failed, or in --strict mode unless >=1 track verified with 0 unverified certs
			if anyFailed || (*strict && (!anyVerified || anyUnverified)) {
				os.Exit(1)
			}
		} else {
			obs := tlcp.ProbeWithOptions(ctx, opts)
			_ = enc.Encode(obs)
			if obs.Status == "probe_failed" || obs.Status == "adapter_required" {
				os.Exit(1)
			}
			if *strict && !obs.CertVerified {
				os.Exit(1)
			}
		}

	case "image-scan":
		fs := flag.NewFlagSet("image-scan", flag.ContinueOnError)
		tarPath := fs.String("tar", "", "Path to Docker save or OCI layout tarball (no Docker daemon needed)")
		outDir := fs.String("out", "", "Optional output directory for 0600 report.json / cbom.cyclonedx.json / report.md / report.html")
		overwrite := fs.Bool("overwrite", false, "Allow overwriting existing report files in --out")
		cbomSpec := fs.String("cbom-spec", "1.7", "CycloneDX CBOM spec version (1.7 or 1.6)")
		jsonOut := fs.Bool("json", false, "Print report JSON to stdout")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		if strings.TrimSpace(*tarPath) == "" {
			fmt.Fprintln(os.Stderr, "image-scan failed: missing --tar <path>")
			os.Exit(2)
		}
		if *cbomSpec != "1.7" && *cbomSpec != "1.6" {
			fmt.Fprintln(os.Stderr, "image-scan failed: --cbom-spec must be 1.7 or 1.6")
			os.Exit(2)
		}
		rep, err := container.ScanImageTar(*tarPath, *outDir, *overwrite, *cbomSpec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "image-scan failed: %v\n", err)
			os.Exit(1)
		}
		if *jsonOut || *outDir == "" {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return
		}
		fmt.Printf("Image Scan: %s | Base OS: %s (%s)\n", rep.Hostname, rep.OS, rep.Kernel)
		fmt.Printf("Coverage: %d Configured · %d Capable · %d Classical · %d Unknown (Total %d)\n",
			rep.Coverage.Configured, rep.Coverage.Capable, rep.Coverage.ClassicalOnly, rep.Coverage.Unknown, rep.Coverage.TotalItems)
		fmt.Printf("Local 0600 artifacts written to: %s\n", *outDir)

	case "import-cbom":
		fs := flag.NewFlagSet("import-cbom", flag.ContinueOnError)
		var cbomPaths multiStringFlag
		fs.Var(&cbomPaths, "cbom", "Repeatable external CycloneDX 1.6/1.7 CBOM JSON path (Trivy, CBOMkit, cdxgen, or UpdateTLS)")
		basePath := fs.String("base", "", "Optional existing UpdateTLS report.json to merge imported CBOM findings into")
		outDir := fs.String("out", "", "Optional output directory for 0600 unified report.json / cbom.cyclonedx.json / report.sarif.json / report.md / report.html")
		overwrite := fs.Bool("overwrite", false, "Allow overwriting existing output files in --out (never overwrites input files)")
		redactHost := fs.Bool("redact-host", false, "Redact hostname")
		redactFull := fs.Bool("redact", false, "Full shareable redaction across all base and imported fields")
		policy := fs.String("policy", "", "Optional explicit policy evaluation (nist-ir-8547 | cnsa-2.0 | chrome-2027)")
		cbomSpec := fs.String("cbom-spec", "1.7", "Derived CycloneDX CBOM spec version (1.7 default, or 1.6)")
		jsonOut := fs.Bool("json", false, "Print unified report JSON to stdout")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		if len(cbomPaths) == 0 {
			fmt.Fprintln(os.Stderr, "import-cbom failed: provide at least one --cbom <path>")
			os.Exit(2)
		}
		if *cbomSpec != "1.7" && *cbomSpec != "1.6" {
			fmt.Fprintln(os.Stderr, "import-cbom failed: --cbom-spec must be 1.7 or 1.6")
			os.Exit(2)
		}
		rep, err := report.ImportAndMergeCBOMs(report.ImportCBOMOptions{
			CBOMPaths:     cbomPaths,
			BaseReport:    *basePath,
			OutDir:        *outDir,
			Overwrite:     *overwrite,
			RedactHost:    *redactHost,
			RedactFull:    *redactFull,
			Policy:        *policy,
			CBOMSpec:      *cbomSpec,
			EngineVersion: version,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "import-cbom failed: %v\n", err)
			os.Exit(1)
		}
		if *jsonOut || *outDir == "" {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return
		}
		fmt.Printf("Imported %d external CBOM source(s) (redaction=%s, totalFindings=%d)\n", len(rep.ImportedSources), rep.RedactionMode, rep.Coverage.TotalItems)
		fmt.Printf("Local 0600 artifacts written to: %s (report.json, cbom.cyclonedx.json [derived], report.sarif.json, report.md, report.html)\n", *outDir)

	case "fleet-summary":
		fs := flag.NewFlagSet("fleet-summary", flag.ContinueOnError)
		dir := fs.String("dir", "", "Directory containing UpdateTLS report.json files")
		format := fs.String("format", "json", "Output format: json | md | csv")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		if strings.TrimSpace(*dir) == "" {
			fmt.Fprintln(os.Stderr, "fleet-summary failed: missing --dir <directory>")
			os.Exit(2)
		}
		reps, skipped, err := report.LoadReportsFromDir(*dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fleet-summary failed: %v\n", err)
			os.Exit(1)
		}
		sum := report.BuildFleetSummary(reps, skipped)
		switch strings.ToLower(strings.TrimSpace(*format)) {
		case "md", "markdown":
			fmt.Print(report.FormatFleetMarkdown(sum))
		case "csv":
			fmt.Print(report.FormatFleetCSV(sum))
		case "json":
			b, _ := json.MarshalIndent(sum, "", "  ")
			fmt.Println(string(b))
		default:
			fmt.Fprintf(os.Stderr, "fleet-summary failed: unsupported --format %q (use json, md, or csv)\n", *format)
			os.Exit(2)
		}

	case "serve-scanner":
		fs := flag.NewFlagSet("serve-scanner", flag.ContinueOnError)
		listen := fs.String("listen", "127.0.0.1:8081", "Internal listen address for isolated scan worker")
		maxConc := fs.Int("max-concurrent", 8, "Maximum concurrent public TLS/QUIC scans (1-32)")
		timeoutSec := fs.Int("timeout", 12, "Per-scan timeout in seconds (2-30)")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		token := strings.TrimSpace(os.Getenv("SCANNER_INTERNAL_TOKEN"))
		if len(token) < 16 {
			fmt.Fprintln(os.Stderr, "serve-scanner failed: set SCANNER_INTERNAL_TOKEN env var (>=16 chars)")
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fmt.Fprintf(os.Stderr, "updatetls serve-scanner listening on %s (max-concurrent=%d, timeout=%ds)\n", *listen, *maxConc, *timeoutSec)
		if err := probe.RunScannerServer(ctx, probe.ScannerServerConfig{
			ListenAddr:    *listen,
			AuthToken:     token,
			MaxConcurrent: *maxConc,
			ScanTimeout:   time.Duration(*timeoutSec) * time.Second,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "serve-scanner error: %v\n", err)
			os.Exit(1)
		}

	case "check-version":
		fs := flag.NewFlagSet("check-version", flag.ContinueOnError)
		product := fs.String("product", "", "Product name, alias, or OS package name (e.g. openssl, libssl3t64, openssh-server, go, rustls, tongsuo)")
		ver := fs.String("version", "", "Version string to evaluate (e.g. 3.5.5, 3.2.2-6.el9_6, 1:10.0p1-5, go1.27.5)")
		distro := fs.String("distro", "", "Optional OS distro ID for explicit backport rules (e.g. rocky-9, rhel-9)")
		ecosystem := fs.String("ecosystem", "", "Optional package ecosystem (dpkg, rpm, apk, cargo, gomod, npm, pypi)")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		if strings.TrimSpace(*product) == "" {
			fmt.Fprintln(os.Stderr, `{"error":"missing required --product flag"}`)
			os.Exit(2)
		}
		verdict := catalog.EvaluateVersion(catalog.VersionEvalRequest{
			Product:   *product,
			Version:   *ver,
			Distro:    *distro,
			Ecosystem: *ecosystem,
		})
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(verdict)
		if !verdict.Matched {
			os.Exit(1)
		}

	case "recipe":
		fs := flag.NewFlagSet("recipe", flag.ContinueOnError)
		osID := fs.String("os", "", "OS profile ID (e.g. debian-13, ubuntu-2604, almalinux-8, alpine-3-24)")
		svcID := fs.String("service", "", "Service ID (nginx, caddy, traefik, envoy, apache-httpd, haproxy, postgresql, openssh, openlitespeed)")
		polID := fs.String("policy", "pqc-preferred", "Policy ID (pqc-preferred, pqc-required, modern, compatible)")
		topoID := fs.String("topology", "direct", "Topology ID (direct, cloudflare, aws-alb)")
		lang := fs.String("lang", "en", "Output language (en or zh)")
		jsonOut := fs.Bool("json", false, "Emit canonical machine-readable JSON")
		listAll := fs.Bool("list", false, "List all supported OS profiles, services, policies, and topologies")
		dumpAll := fs.Bool("dump-all", false, "Dump canonical JSON map of all 4,104 combinations (for cross-language parity verification)")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		if *listAll {
			polDoc, tmplDoc, _, err := recipe.CatalogData()
			if err != nil {
				fmt.Fprintf(os.Stderr, "recipe list error: %v\n", err)
				os.Exit(1)
			}
			osIDs := make([]string, len(polDoc.OSProfiles))
			for i, o := range polDoc.OSProfiles {
				osIDs[i] = o.ID
			}
			svcIDs := make([]string, len(tmplDoc.Services))
			for i, s := range tmplDoc.Services {
				svcIDs[i] = s.ID
			}
			polIDs := make([]string, len(polDoc.Policies))
			for i, p := range polDoc.Policies {
				polIDs[i] = p.ID
			}
			topoIDs := make([]string, len(tmplDoc.Topologies))
			for i, t := range tmplDoc.Topologies {
				topoIDs[i] = t.ID
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"rulesVersion":    polDoc.RulesVersion,
				"templateVersion": tmplDoc.Version,
				"osProfiles":      osIDs,
				"services":        svcIDs,
				"policies":        polIDs,
				"topologies":      topoIDs,
			})
			return
		}
		if *dumpAll {
			polDoc, tmplDoc, _, err := recipe.CatalogData()
			if err != nil {
				fmt.Fprintf(os.Stderr, "recipe dump-all error: %v\n", err)
				os.Exit(1)
			}
			all := make(map[string]*recipe.Result, len(polDoc.OSProfiles)*len(tmplDoc.Services)*len(polDoc.Policies)*len(tmplDoc.Topologies)*2)
			for _, o := range polDoc.OSProfiles {
				for _, s := range tmplDoc.Services {
					for _, p := range polDoc.Policies {
						for _, t := range tmplDoc.Topologies {
							for _, l := range []string{"en", "zh"} {
								res, err := recipe.RenderStrict(recipe.Request{
									OS: o.ID, Service: s.ID, Policy: p.ID, Topology: t.ID, Lang: l,
								})
								if err != nil {
									fmt.Fprintf(os.Stderr, "dump-all render failed (%s|%s|%s|%s|%s): %v\n", o.ID, s.ID, p.ID, t.ID, l, err)
									os.Exit(1)
								}
								key := o.ID + "|" + s.ID + "|" + p.ID + "|" + t.ID + "|" + l
								all[key] = res
							}
						}
					}
				}
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(all)
			return
		}
		res, err := recipe.RenderStrict(recipe.Request{
			OS:       *osID,
			Service:  *svcID,
			Policy:   *polID,
			Topology: *topoID,
			Lang:     *lang,
		})
		if err != nil {
			code := "render_error"
			if ve, ok := recipe.IsValidationError(err); ok {
				code = ve.Code
			}
			b, _ := json.Marshal(map[string]string{"code": code, "error": err.Error()})
			fmt.Fprintln(os.Stderr, string(b))
			os.Exit(2)
		}
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
			return
		}
		fmt.Printf("[%s] %s\n", strings.ToUpper(res.Verdict), res.VerdictTitle)
		fmt.Printf("Target: %s | %s | %s | %s (rules=%s, cap=%s)\n\n", res.OS, res.Service, res.Policy, res.Topology, res.RulesVersion, res.ServiceCapability)
		fmt.Printf("%s\n", res.VerdictSummary)
		if res.CrashWarning != "" {
			fmt.Printf("\nWARNING: %s\n", res.CrashWarning)
		}
		fmt.Printf("\nConfig Path: %s\n", res.ConfigPath)
		if res.Artifact != nil {
			fmt.Printf("Artifact (%s, %s):\n---\n%s---\n", res.Artifact.Format, res.ArtifactHash, res.Artifact.Content)
		} else {
			fmt.Println("Artifact: NONE (policy blocked)")
		}
		fmt.Printf("\nPreflight:\n%s\n\nVerify:\n%s\n", res.PreflightCmd, res.VerifyCmd)
		if res.RollbackCmd != "" {
			fmt.Printf("\nRollback:\n%s\n", res.RollbackCmd)
		}

	case "gm-cert":
		fs := flag.NewFlagSet("gm-cert", flag.ContinueOnError)
		signCert := fs.String("sign-cert", "", "Path to TLCP 1.1 SM2 signing certificate PEM")
		encCert := fs.String("enc-cert", "", "Path to TLCP 1.1 SM2 encryption certificate PEM")
		singleCert := fs.String("cert", "", "Path to single SM2 / RFC 8998 certificate PEM")
		caFile := fs.String("ca-file", "", "Optional CA bundle PEM (checks Issuer/Subject DN name match only, NOT cryptographic signature)")
		jsonOut := fs.Bool("json", false, "Print full JSON output")
		strict := fs.Bool("strict", false, "Exit non-zero if structure, role separation, or optional CA DN match fails")
		if err := fs.Parse(os.Args[2:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		var (
			res *tlcp.DualCertCheckResult
			err error
		)
		if strings.TrimSpace(*singleCert) != "" {
			if strings.TrimSpace(*signCert) != "" || strings.TrimSpace(*encCert) != "" {
				fmt.Fprintln(os.Stderr, `{"error":"cannot combine --cert with --sign-cert/--enc-cert"}`)
				os.Exit(2)
			}
			res, err = tlcp.CheckSingleCertFile(*singleCert, *caFile)
		} else if strings.TrimSpace(*signCert) != "" && strings.TrimSpace(*encCert) != "" {
			res, err = tlcp.CheckDualCertFiles(*signCert, *encCert, *caFile)
		} else {
			fmt.Fprintln(os.Stderr, `{"error":"provide either (--sign-cert AND --enc-cert) for TLCP dual-cert check, or --cert for single SM2 check"}`)
			os.Exit(2)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "gm-cert failed: %v\n", err)
			os.Exit(2)
		}
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
		} else {
			fmt.Printf("Profile: %s\n", res.Profile)
			fmt.Printf("StructureValid=%v  RoleCompatible=%v  ChainNameMatch=%s  CryptographicallyVerified=%v\n",
				res.StructureValid, res.RoleCompatible, res.ChainNameMatch, res.CryptographicallyVerified)
			fmt.Printf("Summary: %s\n", res.Summary)
			for _, iss := range res.Issues {
				fmt.Printf("  [ISSUE] %s\n", iss)
			}
			for _, w := range res.Warnings {
				fmt.Printf("  [WARN]  %s\n", w)
			}
		}
		if *strict && (!res.StructureValid || !res.RoleCompatible || (strings.TrimSpace(*caFile) != "" && res.ChainNameMatch != "matched")) {
			os.Exit(1)
		}

	case "mcp":
		srv := mcp.NewServer(version)
		if err := srv.ServeStdio(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "mcp server error: %v\n", err)
			os.Exit(1)
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand: %s\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: updatetls <probe|diff|scan|observe|serve-scanner|tlcp-probe|gm-cert|image-scan|import-cbom|fleet-summary|check-version|recipe|mcp|version> [flags]")
	fmt.Fprintln(os.Stderr, "  probe          Offline host-local PQC/GM discovery & bounded loopback protocol observation (TLS/SSH/PG/MySQL/SMTP/IMAP/Redis/TLCP/GM-TLS13)")
	fmt.Fprintln(os.Stderr, "  diff           Compare before/after offline report.json files (exit: 0=same, 1=changed, 2=error, 3=incomparable)")
	fmt.Fprintln(os.Stderr, "  scan           Online public domain PQC TLS/QUIC observation (HTTPS/DoT/DoQ/SMTPS/SMTP-STARTTLS/IMAPS/IMAP-STARTTLS/POP3S + DNS crypto + dual-stack)")
	fmt.Fprintln(os.Stderr, "  observe        Batch Tranco observatory snapshot runner for public PQC adoption metrics")
	fmt.Fprintln(os.Stderr, "  serve-scanner  Run isolated Bearer-authenticated HTTP worker for egress-separated public scanning")
	fmt.Fprintln(os.Stderr, "  tlcp-probe     GB/T 38636 TLCP 1.1 / RFC 8998 / curveSM2MLKEM768 probe (pure-Go wire or CGO/Tongsuo 8.5.0)")
	fmt.Fprintln(os.Stderr, "  gm-cert        Pure-Go fail-closed ASN.1 SM2 dual-certificate & KeyUsage static inspector (GB/T 38636 / RFC 8998)")
	fmt.Fprintln(os.Stderr, "  image-scan     Air-gapped Docker/OCI container image tar crypto & OpenSSL/Go binary scanner")
	fmt.Fprintln(os.Stderr, "  import-cbom    Import & unify external Trivy/CBOMkit CycloneDX 1.6/1.7 CBOMs (with optional --base report merge & SARIF)")
	fmt.Fprintln(os.Stderr, "  fleet-summary  Aggregate a directory of offline report.json files into JSON, Markdown, or CSV")
	fmt.Fprintln(os.Stderr, "  check-version  Evaluate a product/package version against embedded machine-readable versionRanges")
	fmt.Fprintln(os.Stderr, "  recipe         Render canonical PQC & GM/T configuration artifact, diff, preflight, verify & rollback commands")
	fmt.Fprintln(os.Stderr, "  mcp            Run strictly read-only MCP JSON-RPC 2.0 server over stdio")
	fmt.Fprintln(os.Stderr, "  version        Print engine version and build mode")
}

// stdoutSupportsColor returns true only when stdout is a terminal, NO_COLOR is unset/empty
// (per no-color.org), and TERM is not "dumb".
func stdoutSupportsColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	if (fi.Mode() & os.ModeCharDevice) == 0 {
		return false
	}
	return enablePlatformVT()
}
