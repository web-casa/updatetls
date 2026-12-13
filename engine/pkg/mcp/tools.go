package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"

	"github.com/updatetls/updatetls/engine/pkg/catalog"
	"github.com/updatetls/updatetls/engine/pkg/container"
	"github.com/updatetls/updatetls/engine/pkg/probe"
	"github.com/updatetls/updatetls/engine/pkg/recipe"
	"github.com/updatetls/updatetls/engine/pkg/report"
)

var (
	matrixJSON    = catalog.MatrixJSON
	policiesJSON  = catalog.PoliciesJSON
	standardsJSON = catalog.StandardsJSON
	vendorsJSON   = catalog.VendorsJSON
)

type kbMatrixEntry struct {
	Slug                  string            `json:"slug"`
	Name                  string            `json:"name"`
	Category              string            `json:"category"`
	Status                string            `json:"status"`
	MinPqcVersion         string            `json:"minPqcVersion"`
	DefaultEnabledVersion string            `json:"defaultEnabledVersion"`
	VerificationTier      string            `json:"verificationTier"`
	Summary               map[string]string `json:"summary"`
	Gotcha                map[string]string `json:"gotcha"`
	UpgradePath           map[string]string `json:"upgradePath"`
	VerifyCommand         string            `json:"verifyCommand"`
}

type kbMatrixDoc struct {
	Schema      string          `json:"schema"`
	DataVersion string          `json:"dataVersion"`
	UpdatedAt   string          `json:"updatedAt"`
	Items       []kbMatrixEntry `json:"items"`
}

type kbPolicyItem struct {
	ID              string            `json:"id"`
	Label           map[string]string `json:"label"`
	Badge           string            `json:"badge"`
	TLSVersions     []string          `json:"tlsVersions"`
	NginxProtocols  string            `json:"nginxProtocols"`
	ApacheProtocols string            `json:"apacheProtocols"`
	HAProxyMinVer   string            `json:"haproxyMinVer"`
	OpenSSL35Groups string            `json:"openssl35Groups"`
	OpenSSL30Groups string            `json:"openssl30Groups"`
	SSHKexModern    string            `json:"sshKexModern"`
	SSHKexInterim   string            `json:"sshKexInterim"`
	PG18Groups      string            `json:"pg18Groups"`
	Summary         map[string]string `json:"summary"`
}

type kbOSProfileItem struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	OpenSSL  string `json:"openssl"`
	IsNative bool   `json:"pqcNative"`
}

type kbPoliciesDoc struct {
	Schema       string            `json:"schema"`
	RulesVersion string            `json:"rulesVersion"`
	Policies     []kbPolicyItem    `json:"policies"`
	OSProfiles   []json.RawMessage `json:"osProfiles"`
}

type kbStandardEntry struct {
	ID               string            `json:"id"`
	Authority        string            `json:"authority"`
	Region           string            `json:"region"`
	Status           string            `json:"status"`
	PublishedDate    string            `json:"publishedDate"`
	EffectiveDate    string            `json:"effectiveDate"`
	Title            map[string]string `json:"title"`
	Summary          map[string]string `json:"summary"`
	Scope            string            `json:"scope"`
	AffectedSoftware []string          `json:"affectedSoftware"`
	OfficialURL      string            `json:"officialUrl"`
	LastVerifiedAt   string            `json:"lastVerifiedAt"`
}

type kbStandardsDoc struct {
	Schema    string            `json:"schema"`
	Version   string            `json:"version"`
	UpdatedAt string            `json:"updatedAt"`
	Standards []kbStandardEntry `json:"standards"`
}

type kbVendorEntry struct {
	Slug             string            `json:"slug"`
	Name             map[string]string `json:"name"`
	Category         string            `json:"category"`
	CommitmentType   string            `json:"commitmentType"`
	TargetYear       string            `json:"targetYear"`
	TargetScope      map[string]string `json:"targetScope"`
	Summary          map[string]string `json:"summary"`
	Algorithms       map[string]any    `json:"algorithms"`
	Products         []map[string]any  `json:"products"`
	OfficialSources  []map[string]any  `json:"officialSources"`
	ObservedEndpoint map[string]any    `json:"observedEndpoint"`
	VerifiedAt       string            `json:"verifiedAt"`
}

type kbVendorsDoc struct {
	Schema          string            `json:"schema"`
	UpdatedAt       string            `json:"updatedAt"`
	MethodologyNote map[string]string `json:"methodologyNote"`
	Vendors         []kbVendorEntry   `json:"vendors"`
}

var (
	kbOnce      sync.Once
	kbErr       error
	kbMatrix    kbMatrixDoc
	kbPolicies  kbPoliciesDoc
	kbStandards kbStandardsDoc
	kbVendors   kbVendorsDoc
)

func loadKB() error {
	kbOnce.Do(func() {
		if err := json.Unmarshal(matrixJSON, &kbMatrix); err != nil {
			kbErr = fmt.Errorf("embedded matrix KB corrupted: %w", err)
			return
		}
		if err := json.Unmarshal(policiesJSON, &kbPolicies); err != nil {
			kbErr = fmt.Errorf("embedded policies KB corrupted: %w", err)
			return
		}
		if err := json.Unmarshal(standardsJSON, &kbStandards); err != nil {
			kbErr = fmt.Errorf("embedded standards KB corrupted: %w", err)
			return
		}
		if err := json.Unmarshal(vendorsJSON, &kbVendors); err != nil {
			kbErr = fmt.Errorf("embedded vendors KB corrupted: %w", err)
			return
		}
	})
	return kbErr
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "get_pqc_matrix",
			"description": "Search UpdateTLS embedded PQC compatibility knowledge base (64 OS distros, crypto libraries, servers, browsers, and GM/T stacks). Read-only.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"category":     map[string]any{"type": "string", "description": "Optional category filter: distro, library, webserver, ssh-proxy, runtime-db, edge-client"},
					"status":       map[string]any{"type": "string", "description": "Optional PQC status filter: default, capable, partial, unsupported"},
					"query":        map[string]any{"type": "string", "description": "Optional substring query matching slug, name, or summary"},
					"verifiedOnly": map[string]any{"type": "boolean", "description": "When true, return only empirically live-tested entries"},
				},
			},
		},
		{
			"name":        "check_component",
			"description": "Look up PQC readiness, minimum version, and upgrade guidance for a specific product or Linux distro slug/name. Read-only.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"product"},
				"properties": map[string]any{
					"product": map[string]any{"type": "string", "description": "Product or distro identifier (e.g. debian-13, openssl-35, postgresql, nginx, tongsuo)"},
				},
			},
		},
		{
			"name":        "get_upgrade_recipe",
			"description": "Retrieve declarative TLSRef-style policy settings (compatible, modern, pqc-preferred, pqc-required) and OS profile constraints. Read-only.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"policy": map[string]any{"type": "string", "description": "Policy ID: compatible, modern, pqc-preferred (default), or pqc-required"},
					"os":     map[string]any{"type": "string", "description": "Optional OS profile ID (e.g. debian-13, ubuntu-2604, rocky-10, debian-12)"},
				},
			},
		},
		{
			"name":        "audit_local_host",
			"description": "Run the local read-only UpdateTLS host PQC discovery engine on THIS machine (zero disk writes, zero network uploads, zero config mutation).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"redact": map[string]any{"type": "boolean", "description": "Redact hostname/IPs (default: true)"},
					"noExec": map[string]any{"type": "boolean", "description": "Skip external read-only helper commands like openssl/ssh (default: false)"},
				},
			},
		},
		{
			"name":        "compare_reports",
			"description": "Compute a deterministic Before/After cryptographic upgrade diff between two local UpdateTLS report.json files (regular non-symlink .json files <= 5MB only).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"beforePath", "afterPath"},
				"properties": map[string]any{
					"beforePath": map[string]any{"type": "string", "description": "Path to baseline report.json"},
					"afterPath":  map[string]any{"type": "string", "description": "Path to post-upgrade report.json"},
				},
			},
		},
		{
			"name":        "get_migration_policy",
			"description": "Query tracked global & Chinese PQC standardization milestones (NIST FIPS 203/204/205, NIST IR 8547, Chrome March 15 2027 P-256 CA, Let's Encrypt MTC, UK NCSC, China GB/T 38636 & NGCC). Read-only.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"region": map[string]any{"type": "string", "description": "Optional region filter: global, uk-eu, cn"},
					"status": map[string]any{"type": "string", "description": "Optional status filter: published, scheduled, planned, evaluating"},
				},
			},
		},
		{
			"name":        "scan_image_tar",
			"description": "Inspect a local saved Docker/OCI container image tarball offline (no Docker daemon needed) for base OS, OpenSSL ELF banners, Go buildinfo, and baked-in TLS configs. Read-only, rejects symlinks.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"tarPath"},
				"properties": map[string]any{
					"tarPath": map[string]any{"type": "string", "description": "Local path to saved Docker/OCI image tarball (.tar)"},
				},
			},
		},
		{
			"name":        "summarize_fleet",
			"description": "Aggregate a local directory of UpdateTLS report.json files (hosts & container scans) into an offline fleet PQC readiness summary. Read-only, rejects symlinks.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"dirPath"},
				"properties": map[string]any{
					"dirPath": map[string]any{"type": "string", "description": "Local directory containing UpdateTLS report.json files"},
				},
			},
		},
		{
			"name":        "evaluate_software_version",
			"description": "Evaluate a specific software/package version against UpdateTLS machine-readable versionRanges (supports SemVer, OpenSSL, OpenSSH, Go toolchain, and dpkg/rpm/apk packages with conservative distro backport awareness). Read-only.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"product", "version"},
				"properties": map[string]any{
					"product":   map[string]any{"type": "string", "description": "Product name, alias, or OS package name (e.g. openssl, libssl3t64, openssh-server, go, rustls, tongsuo, nginx, postgresql)"},
					"version":   map[string]any{"type": "string", "description": "Version string (e.g. 3.5.5, 3.2.2-6.el9_6, 1:10.0p1-5, go1.27.5, 0.23.27, 8.5.0)"},
					"distro":    map[string]any{"type": "string", "description": "Optional OS distro identifier for backport evaluation (e.g. rocky-9, rhel-9, debian-13)"},
					"ecosystem": map[string]any{"type": "string", "description": "Optional package ecosystem (dpkg, rpm, apk, cargo, gomod, npm, pypi)"},
				},
			},
		},
		{
			"name":        "get_config_recipe",
			"description": "Render a canonical declarative PQC or GM/T configuration artifact, unified diff, preflight, verification, and rollback commands across 24 Linux OS profiles (including openEuler, OpenAnolis, Kylin, UOS), 10 services (including tongsuo-gateway), and 7 policies (4 international + 3 GM/T tracks). Strictly read-only.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"os", "service"},
				"properties": map[string]any{
					"os":       map[string]any{"type": "string", "description": "OS profile ID (e.g. debian-13, ubuntu-2604, rhel-10, openeuler-2403-lts, openanolis-23, kylin-v10-sp3, uos-server-20)"},
					"service":  map[string]any{"type": "string", "description": "Service ID: nginx, caddy, traefik, envoy, apache-httpd, haproxy, postgresql, openssh, openlitespeed, or tongsuo-gateway"},
					"policy":   map[string]any{"type": "string", "description": "Policy ID: pqc-preferred (default), pqc-required, modern, compatible, gm-tlcp, gm-rfc8998, or gm-sm2-mlkem"},
					"topology": map[string]any{"type": "string", "description": "Topology ID: direct (default), cloudflare, or aws-alb"},
					"lang":     map[string]any{"type": "string", "description": "Output language: en (default) or zh"},
				},
			},
		},
		{
			"name":        "get_miping_checklist",
			"description": "Return a structured GB/T 39786-2021 & GM/T 0115-2021 Commercial Cryptography (MiPing) technical self-check reference mapping, China NGCC 2025–2027 PQC tracking summary, and corresponding offline updatetls CLI evidence commands. Strictly read-only; never substitutes for accredited formal MiPing certification.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"lang": map[string]any{"type": "string", "description": "Output language: zh (default) or en"},
				},
			},
		},
		{
			"name":        "get_vendor_readiness",
			"description": "Query UpdateTLS Global PQC Vendor Readiness Tracker (10 major cloud, CDN, and platform vendors) combining traceable official roadmaps with empirical public-endpoint TLS observations. Read-only.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"vendor":     map[string]any{"type": "string", "description": "Optional vendor slug (e.g. cloudflare, aws, google-cloud, microsoft, tencent-cloud, alibaba-cloud, akamai, fastly, apple, huawei-cloud)"},
					"category":   map[string]any{"type": "string", "description": "Optional category filter: cloud, cdn, platform"},
					"capability": map[string]any{"type": "string", "description": "Optional product capability filter: edge_tls, lb_api_gateway, kms_hsm, pki_ca"},
				},
			},
		},
	}
}

func decodeToolArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid tool arguments: %w", err)
	}
	if dec.More() {
		return fmt.Errorf("invalid tool arguments: unexpected trailing JSON data")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("invalid tool arguments: trailing tokens after JSON object")
	}
	return nil
}

func dispatchTool(name string, rawArgs json.RawMessage) (any, bool) {
	if err := loadKB(); err != nil {
		return map[string]string{"error": err.Error()}, true
	}
	switch name {
	case "get_pqc_matrix":
		var args struct {
			Category     string `json:"category"`
			Status       string `json:"status"`
			Query        string `json:"query"`
			VerifiedOnly bool   `json:"verifiedOnly"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		cat := strings.ToLower(strings.TrimSpace(args.Category))
		st := strings.ToLower(strings.TrimSpace(args.Status))
		q := strings.ToLower(strings.TrimSpace(args.Query))
		var out []kbMatrixEntry
		for _, item := range kbMatrix.Items {
			if cat != "" && strings.ToLower(item.Category) != cat {
				continue
			}
			if st != "" && strings.ToLower(item.Status) != st {
				continue
			}
			if args.VerifiedOnly && item.VerificationTier != "live_tested_ovh_pve" && item.VerificationTier != "live_tested_ci" {
				continue
			}
			if q != "" {
				hay := strings.ToLower(item.Slug + " " + item.Name + " " + item.DefaultEnabledVersion + " " + item.Summary["en"] + " " + item.Summary["zh"])
				if !strings.Contains(hay, q) {
					continue
				}
			}
			out = append(out, item)
		}
		return map[string]any{
			"datasetVersion": kbMatrix.DataVersion,
			"count":          len(out),
			"items":          out,
		}, false

	case "check_component":
		var args struct {
			Product string `json:"product"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil || strings.TrimSpace(args.Product) == "" {
			return map[string]string{"error": "missing or invalid required argument: product"}, true
		}
		q := strings.ToLower(strings.TrimSpace(args.Product))
		var matches []kbMatrixEntry
		for _, item := range kbMatrix.Items {
			if strings.ToLower(item.Slug) == q {
				return map[string]any{"exactMatch": true, "item": item}, false
			}
			if strings.Contains(strings.ToLower(item.Slug), q) || strings.Contains(strings.ToLower(item.Name), q) {
				matches = append(matches, item)
			}
		}
		if len(matches) == 0 {
			return map[string]any{
				"exactMatch": false,
				"matches":    []any{},
				"note":       fmt.Sprintf("No tracked entry matched %q in UpdateTLS dataset %s.", args.Product, kbMatrix.DataVersion),
			}, false
		}
		return map[string]any{"exactMatch": false, "count": len(matches), "matches": matches}, false

	case "get_upgrade_recipe":
		var args struct {
			Policy string `json:"policy"`
			OS     string `json:"os"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		polID := strings.ToLower(strings.TrimSpace(args.Policy))
		if polID == "" {
			polID = "pqc-preferred"
		}
		var matchedPolicy *kbPolicyItem
		for i := range kbPolicies.Policies {
			if strings.ToLower(kbPolicies.Policies[i].ID) == polID {
				matchedPolicy = &kbPolicies.Policies[i]
				break
			}
		}
		if matchedPolicy == nil {
			return map[string]string{"error": fmt.Sprintf("unknown policy %q (valid: compatible, modern, pqc-preferred, pqc-required)", polID)}, true
		}
		resp := map[string]any{
			"rulesVersion": kbPolicies.RulesVersion,
			"policyId":     matchedPolicy.ID,
			"policy":       matchedPolicy,
		}
		var availableOS []string
		osID := strings.ToLower(strings.TrimSpace(args.OS))
		var matchedOS json.RawMessage
		for _, raw := range kbPolicies.OSProfiles {
			var meta kbOSProfileItem
			if json.Unmarshal(raw, &meta) == nil && meta.ID != "" {
				availableOS = append(availableOS, meta.ID)
				if osID != "" && strings.ToLower(meta.ID) == osID {
					matchedOS = raw
				}
			}
		}
		if osID != "" {
			if len(matchedOS) > 0 {
				resp["osProfileId"] = osID
				resp["osProfile"] = matchedOS
			} else {
				resp["osProfileNote"] = fmt.Sprintf("OS profile %q not in 10-distro live-tested set.", osID)
				resp["availableOsProfiles"] = availableOS
			}
		} else {
			resp["availableOsProfiles"] = availableOS
		}
		return resp, false

	case "audit_local_host":
		var args struct {
			Redact *bool `json:"redact"`
			NoExec bool  `json:"noExec"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		doRedact := true
		if args.Redact != nil {
			doRedact = *args.Redact
		}
		rep, err := probe.RunHostAudit(probe.ProbeOptions{
			OutDir:           "", // Zero disk writes in MCP read-only mode
			AllowNonLoopback: false,
			NoExec:           args.NoExec,
			RedactHost:       doRedact,
			RedactFull:       doRedact,
			CBOMSpec:         "1.7",
		})
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return rep, false

	case "compare_reports":
		var args struct {
			BeforePath string `json:"beforePath"`
			AfterPath  string `json:"afterPath"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil || args.BeforePath == "" || args.AfterPath == "" {
			return map[string]string{"error": "beforePath and afterPath are required"}, true
		}
		before, err := loadSafeReportSingleOpen(args.BeforePath)
		if err != nil {
			return map[string]string{"error": "beforePath rejected: " + err.Error()}, true
		}
		after, err := loadSafeReportSingleOpen(args.AfterPath)
		if err != nil {
			return map[string]string{"error": "afterPath rejected: " + err.Error()}, true
		}
		return report.DiffReports(before, after), false

	case "get_migration_policy":
		var args struct {
			Region string `json:"region"`
			Status string `json:"status"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		reg := strings.ToLower(strings.TrimSpace(args.Region))
		st := strings.ToLower(strings.TrimSpace(args.Status))
		var out []kbStandardEntry
		for _, s := range kbStandards.Standards {
			if reg != "" && strings.ToLower(s.Region) != reg {
				continue
			}
			if st != "" && strings.ToLower(s.Status) != st {
				continue
			}
			out = append(out, s)
		}
		return map[string]any{
			"version":   kbStandards.Version,
			"updatedAt": kbStandards.UpdatedAt,
			"count":     len(out),
			"standards": out,
		}, false

	case "scan_image_tar":
		var args struct {
			TarPath string `json:"tarPath"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil || strings.TrimSpace(args.TarPath) == "" {
			return map[string]string{"error": "missing or invalid required argument: tarPath"}, true
		}
		rep, err := container.ScanImageTar(args.TarPath, "", false, "1.7")
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return rep, false

	case "summarize_fleet":
		var args struct {
			DirPath string `json:"dirPath"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil || strings.TrimSpace(args.DirPath) == "" {
			return map[string]string{"error": "missing or invalid required argument: dirPath"}, true
		}
		reps, skipped, err := report.LoadReportsFromDir(args.DirPath)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return report.BuildFleetSummary(reps, skipped), false

	case "evaluate_software_version":
		var args struct {
			Product   string `json:"product"`
			Version   string `json:"version"`
			Distro    string `json:"distro"`
			Ecosystem string `json:"ecosystem"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil || strings.TrimSpace(args.Product) == "" {
			return map[string]string{"error": "missing or invalid required argument: product"}, true
		}
		if len(args.Product) > 128 || len(args.Version) > 128 || len(args.Distro) > 64 || len(args.Ecosystem) > 32 {
			return map[string]string{"error": "argument exceeds length limit"}, true
		}
		return catalog.EvaluateVersion(catalog.VersionEvalRequest{
			Product:   args.Product,
			Version:   args.Version,
			Distro:    args.Distro,
			Ecosystem: args.Ecosystem,
		}), false

	case "get_config_recipe":
		var args struct {
			OS       string `json:"os"`
			Service  string `json:"service"`
			Policy   string `json:"policy"`
			Topology string `json:"topology"`
			Lang     string `json:"lang"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		if len(args.OS) > 64 || len(args.Service) > 64 || len(args.Policy) > 64 || len(args.Topology) > 64 || len(args.Lang) > 8 {
			return map[string]string{"error": "argument exceeds length limit"}, true
		}
		res, err := recipe.RenderStrict(recipe.Request{
			OS:       args.OS,
			Service:  args.Service,
			Policy:   args.Policy,
			Topology: args.Topology,
			Lang:     args.Lang,
		})
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return res, false

	case "get_miping_checklist":
		var args struct {
			Lang string `json:"lang"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		lang := strings.ToLower(strings.TrimSpace(args.Lang))
		if lang != "en" {
			lang = "zh"
		}
		disclaimer := report.MiPingDisclaimerZH
		if lang == "en" {
			disclaimer = report.MiPingDisclaimerEN
		}
		return map[string]any{
			"schema":        report.MiPingSchemaVersion,
			"standard":      report.MiPingStandardRef,
			"disclaimer":    disclaimer,
			"auditPolicies": []string{"gmt-tlcp", "gmt-pqc-dual"},
			"recipePolicies": map[string]string{
				"gm-tlcp":      "GB/T 38636-2020 TLCP 1.1 dual-cert (ECC_SM4_GCM_SM3 / ECC_SM4_CBC_SM3)",
				"gm-rfc8998":   "Strict IETF RFC 8998 TLS 1.3 ShangMi (TLS_SM4_GCM_SM3 + curveSM2)",
				"gm-sm2-mlkem": "Tongsuo 8.5+ experimental SM2+ML-KEM hybrid (curveSM2MLKEM768; non-NGCC experimental)",
			},
			"ngccTracking": map[string]any{
				"launched":               "2025-02 (ICCS / OSCCA)",
				"round1PublicKeyCount":   84,
				"expectedRound1Complete": "2027-06",
				"guidance":               "Classical SM2/TLCP is NOT quantum-resistant. Run FIPS 203 ML-KEM on international edges and track NGCC 2027 + Tongsuo/openHiTLS for domestic PQC migration.",
			},
			"controls": []map[string]string{
				{
					"controlId": "NET-01",
					"layer":     "网络和通信安全",
					"focus":     "通信双方身份鉴别（SM2 双证书 / RFC 8998 证书验证）",
					"cliHint":   "updatetls gm-cert --sign-cert sign.pem --enc-cert enc.pem --ca-file sm2-ca.pem --strict && updatetls-tongsuo tlcp-probe --target 127.0.0.1:443 --mode tlcp --strict --ca-file sm2-ca.pem",
				},
				{
					"controlId": "NET-02",
					"layer":     "网络和通信安全",
					"focus":     "通信数据完整性保护（SM3 / SM4-GCM / SM4-CCM）",
					"cliHint":   "updatetls-tongsuo probe --target 'tlcp://127.0.0.1:443?sni=gm.example.cn&verify=strict' --gm-ca-file sm2-ca.pem --policy gmt-tlcp --out ./miping-audit --redact",
				},
				{
					"controlId": "NET-03",
					"layer":     "网络和通信安全",
					"focus":     "通信数据机密性保护（SM4 加密与弱协议排除）",
					"cliHint":   "updatetls-tongsuo probe --target 'gm-tls13://127.0.0.1:8443?mode=rfc8998&verify=strict' --gm-ca-file sm2-ca.pem --policy gmt-tlcp --out ./miping-audit --redact",
				},
				{
					"controlId": "NET-04",
					"layer":     "网络和通信安全",
					"focus":     "远程管理与运维通道密码保护（SSH / 国密堡垒机 / VPN）",
					"cliHint":   "updatetls probe --target 'ssh://127.0.0.1:22' --policy gmt-tlcp --out ./miping-audit --redact",
				},
				{
					"controlId": "DEV-01",
					"layer":     "设备和计算安全",
					"focus":     "主机内核国密驱动（/proc/crypto）、Tongsuo/GmSSL/openHiTLS 进程库与 PKCS#11/SDF/国产加速卡只读盘点（须人工核验商密产品认证证书）",
					"cliHint":   "updatetls probe --policy gmt-tlcp --out ./miping-audit --redact",
				},
			},
		}, false

	case "get_vendor_readiness":
		var rawMap map[string]json.RawMessage
		if err := decodeToolArgs(rawArgs, &rawMap); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		for k, v := range rawMap {
			if k != "vendor" && k != "category" && k != "capability" {
				return map[string]string{"error": "unknown argument: " + k}, true
			}
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return map[string]string{"error": fmt.Sprintf("argument %q must be a string, not null", k)}, true
			}
		}
		var args struct {
			Vendor     string `json:"vendor"`
			Category   string `json:"category"`
			Capability string `json:"capability"`
		}
		if err := decodeToolArgs(rawArgs, &args); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		vSlug := strings.ToLower(strings.TrimSpace(args.Vendor))
		vCat := strings.ToLower(strings.TrimSpace(args.Category))
		vCap := strings.ToLower(strings.TrimSpace(args.Capability))
		if len(vSlug) > 64 || len(vCat) > 32 || len(vCap) > 32 {
			return map[string]string{"error": "filter parameter exceeds max length"}, true
		}
		if vCat != "" && vCat != "cloud" && vCat != "cdn" && vCat != "platform" {
			return map[string]string{"error": "invalid category (expected cloud|cdn|platform)"}, true
		}
		if vCap != "" && vCap != "edge_tls" && vCap != "lb_api_gateway" && vCap != "kms_hsm" && vCap != "pki_ca" {
			return map[string]string{"error": "invalid capability (expected edge_tls|lb_api_gateway|kms_hsm|pki_ca)"}, true
		}
		out := make([]kbVendorEntry, 0)
		for _, v := range kbVendors.Vendors {
			if vSlug != "" && v.Slug != vSlug {
				continue
			}
			if vCat != "" && v.Category != vCat {
				continue
			}
			if vCap != "" {
				matched := false
				for _, p := range v.Products {
					if c, _ := p["category"].(string); c == vCap {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			out = append(out, v)
		}
		return map[string]any{
			"schema":          kbVendors.Schema,
			"updatedAt":       kbVendors.UpdatedAt,
			"methodologyNote": kbVendors.MethodologyNote["en"],
			"count":           len(out),
			"vendors":         out,
		}, false

	default:
		return map[string]string{"error": "unknown tool: " + name}, true
	}
}

// loadSafeReportSingleOpen eliminates check/open TOCTOU races and parent-symlink bypasses (Codex P2-1):
// verifies parent directory has no symlink redirection, opens ONCE with O_NOFOLLOW|O_NONBLOCK,
// checks fstat regular file + <=5MB cap on the opened descriptor, and reads directly from that fd.
func loadSafeReportSingleOpen(p string) (*report.HostAuditReport, error) {
	clean := filepath.Clean(strings.TrimSpace(p))
	if !strings.HasSuffix(strings.ToLower(clean), ".json") {
		return nil, fmt.Errorf("only .json report files are permitted")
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
		return nil, fmt.Errorf("safe open failed (symlinks rejected): %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("must be a regular file (FIFO/device/dir rejected)")
	}
	const maxBytes = 5 * 1024 * 1024
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds 5 MB safety limit")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("file exceeds 5 MB safety limit")
	}

	var rep probe.HostAuditReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("invalid report.json: %w", err)
	}
	if rep.Schema != report.AuditSchemaVersion {
		return nil, fmt.Errorf("unsupported UpdateTLS report schema %q (expected %q)", rep.Schema, report.AuditSchemaVersion)
	}
	if strings.TrimSpace(rep.Hostname) == "" {
		return nil, fmt.Errorf("missing hostname in UpdateTLS report")
	}
	return &rep, nil
}
