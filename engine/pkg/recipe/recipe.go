package recipe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/updatetls/updatetls/engine/pkg/catalog"
)

type BilingualText struct {
	EN string `json:"en"`
	ZH string `json:"zh"`
}

func (b BilingualText) Get(lang string) string {
	if lang == "zh" && b.ZH != "" {
		return b.ZH
	}
	return b.EN
}

type PolicyProfile struct {
	ID                string        `json:"id"`
	Track             string        `json:"track"` // "international" | "gm"
	Label             BilingualText `json:"label"`
	Badge             string        `json:"badge"`
	TLSVersions       []string      `json:"tlsVersions"`
	NginxProtocols    string        `json:"nginxProtocols"`
	ApacheProtocols   string        `json:"apacheProtocols"`
	HAProxyMinVer     string        `json:"haproxyMinVer"`
	CaddyProtocols    string        `json:"caddyProtocols"`
	OLSSslProtocol    string        `json:"olsSslProtocol"`
	PGMinProtocol     string        `json:"pgMinProtocol"`
	TraefikMinVersion string        `json:"traefikMinVersion"`
	TraefikCurves     []string      `json:"traefikCurves"`
	EnvoyMinVersion   string        `json:"envoyMinVersion"`
	EnvoyCurves       []string      `json:"envoyCurves"`
	OpenSSL35Groups   string        `json:"openssl35Groups"`
	OpenSSL30Groups   string        `json:"openssl30Groups"`
	SSHKexModern      string        `json:"sshKexModern"`
	SSHKexInterim     string        `json:"sshKexInterim"`
	SSHKexClassical   string        `json:"sshKexClassical"`
	PG18Groups        string        `json:"pg18Groups"`
	Summary           BilingualText `json:"summary"`
}

type OSCapabilities struct {
	OpenSSL    string `json:"openssl"`    // "supported" | "unsupported" | "unknown"
	OpenSSH    string `json:"openssh"`    // "supported" | "unsupported" | "unknown"
	PostgreSQL string `json:"postgresql"` // "supported" | "unsupported" | "unknown"
}

func (c OSCapabilities) ForKey(key string) string {
	switch key {
	case "openssl":
		return c.OpenSSL
	case "openssh":
		return c.OpenSSH
	case "postgresql":
		return c.PostgreSQL
	case "standalone":
		return "supported"
	case "tongsuo-ntls":
		return "unknown"
	default:
		return "unknown"
	}
}

type OSProfile struct {
	ID               string         `json:"id"`
	Label            string         `json:"label"`
	Family           string         `json:"family"`
	WikiSlug         string         `json:"wikiSlug"`
	OpenSSL          string         `json:"openssl"`
	PQCNative        bool           `json:"pqcNative"`
	Capabilities     OSCapabilities `json:"capabilities"`
	SSHService       string         `json:"sshService"`
	SSHConfigPath    string         `json:"sshConfigPath"`
	NginxConfigPath  string         `json:"nginxConfigPath"`
	ApacheConfigPath string         `json:"apacheConfigPath"`
	ApacheBin        string         `json:"apacheBin"`
	ApacheService    string         `json:"apacheService"`
	PGConfigPath     string         `json:"pgConfigPath"`
	PGVersionNote    string         `json:"pgVersionNote"`
	EvidenceBadge    string         `json:"evidenceBadge"`
	EvidenceURL      string         `json:"evidenceUrl"`
}

type PoliciesDoc struct {
	Schema       string          `json:"schema"`
	RulesVersion string          `json:"rulesVersion"`
	UpdatedAt    string          `json:"updatedAt"`
	Policies     []PolicyProfile `json:"policies"`
	OSProfiles   []OSProfile     `json:"osProfiles"`
}

type TopologyDef struct {
	ID    string        `json:"id"`
	Label BilingualText `json:"label"`
	Note  BilingualText `json:"note"`
}

type DiffLine struct {
	Type string `json:"type"` // "ctx" | "del" | "add"
	Text string `json:"text"`
}

type Artifact struct {
	Filename  string `json:"filename"`
	Placement string `json:"placement"`
	Format    string `json:"format"`
	Content   string `json:"content"`
}

type VariantTemplate struct {
	Actionable            bool           `json:"actionable"`
	Verdict               string         `json:"verdict"`
	VerdictTitle          BilingualText  `json:"verdictTitle"`
	VerdictSummary        BilingualText  `json:"verdictSummary"`
	CrashWarning          *BilingualText `json:"crashWarning,omitempty"`
	ConfigPath            string         `json:"configPath"`
	Artifact              *Artifact      `json:"artifact"`
	ConfigDiff            []DiffLine     `json:"configDiff"`
	StrictCdnNoteOverride *BilingualText `json:"strictCdnNoteOverride,omitempty"`
	PreflightCmd          string         `json:"preflightCmd"`
	VerifyCmd             string         `json:"verifyCmd"`
	RollbackCmd           string         `json:"rollbackCmd"`
}

type ServiceTemplate struct {
	ID                string                     `json:"id"`
	Label             BilingualText              `json:"label"`
	WikiSlug          string                     `json:"wikiSlug"`
	TLSStack          string                     `json:"tlsStack"`
	CapabilityKey     string                     `json:"capabilityKey"`
	SupportsStrictPQC bool                       `json:"supportsStrictPqc"`
	TopologyMode      string                     `json:"topologyMode"` // "http" | "ssh" | "database"
	Variants          map[string]VariantTemplate `json:"variants"`
}

type TemplatesDoc struct {
	Schema               string                   `json:"schema"`
	Version              string                   `json:"version"`
	Topologies           []TopologyDef            `json:"topologies"`
	ServiceTopologyNotes map[string]BilingualText `json:"serviceTopologyNotes"`
	Services             []ServiceTemplate        `json:"services"`
}

type LabCheckResult struct {
	Status   string `json:"status"` // "pass" | "fail" | "not_run" | "not_applicable"
	Observed string `json:"observed,omitempty"`
	Method   string `json:"method,omitempty"`
}

type LabChecks struct {
	SyntaxCheck       bool `json:"syntaxCheck"`
	ServiceStart      bool `json:"serviceStart"`
	PQCHandshake      bool `json:"pqcHandshake"`
	ClassicalFallback bool `json:"classicalFallback"`
	ClassicalRejected bool `json:"classicalRejected,omitempty"`
	TLS12Accepted     bool `json:"tls12Accepted,omitempty"`
	TLS12Rejected     bool `json:"tls12Rejected,omitempty"`
	SSHKexNegotiated  bool `json:"sshKexNegotiated,omitempty"`
	RollbackVerified  bool `json:"rollbackVerified"`
}

type ControlCheck struct {
	ControlPassed      bool   `json:"controlPassed"`
	ExpectedDiagnostic string `json:"expectedDiagnostic"`
	ObservedDiagnostic string `json:"observedDiagnostic"`
}

type VerifiedLabEntry struct {
	Key             string                    `json:"key"`
	OS              string                    `json:"os"`
	Service         string                    `json:"service"`
	Policy          string                    `json:"policy"`
	Outcome         string                    `json:"outcome"`
	Scope           string                    `json:"scope"`
	Runner          string                    `json:"runner"`
	ArtifactHash    string                    `json:"artifactHash,omitempty"`
	RulesVersion    string                    `json:"rulesVersion,omitempty"`
	ImageRef        string                    `json:"imageRef,omitempty"`
	ImageID         string                    `json:"imageId,omitempty"`
	ImageDigest     string                    `json:"imageDigest,omitempty"`
	RepoDigest      string                    `json:"repoDigest,omitempty"`
	TestedPlatform  string                    `json:"testedPlatform,omitempty"`
	SoftwareVersion string                    `json:"softwareVersion"`
	OpenSSLVersion  string                    `json:"opensslVersion,omitempty"`
	NegotiatedGroup string                    `json:"negotiatedGroup,omitempty"`
	Checks          LabChecks                 `json:"checks"`
	CheckResults    map[string]LabCheckResult `json:"checkResults,omitempty"`
	ControlCheck    *ControlCheck             `json:"controlCheck,omitempty"`
	Notes           string                    `json:"notes"`
	TestedAt        string                    `json:"testedAt"`
	GitCommit       string                    `json:"gitCommit"`
	ArtifactMatches bool                      `json:"artifactMatches"`
}

type VerifiedRecipesDoc struct {
	Schema      string             `json:"schema"`
	GeneratedAt string             `json:"generatedAt"`
	GitCommit   string             `json:"gitCommit"`
	Entries     []VerifiedLabEntry `json:"entries"`
}

type Request struct {
	OS       string `json:"os"`
	Service  string `json:"service"`
	Policy   string `json:"policy"`
	Topology string `json:"topology"`
	Lang     string `json:"lang"`
}

type Result struct {
	OS                string             `json:"os"`
	Service           string             `json:"service"`
	Policy            string             `json:"policy"`
	PolicyTrack       string             `json:"policyTrack"` // "international" | "gm"
	Topology          string             `json:"topology"`
	Lang              string             `json:"lang"`
	RulesVersion      string             `json:"rulesVersion"`
	TemplateVersion   string             `json:"templateVersion"`
	Variant           string             `json:"variant"`
	ServiceCapability string             `json:"serviceCapability"`
	TLSStack          string             `json:"tlsStack"`
	WikiSlug          string             `json:"wikiSlug"`
	OSWikiSlug        string             `json:"osWikiSlug"`
	Actionable        bool               `json:"actionable"`
	Verdict           string             `json:"verdict"`
	VerdictTitle      string             `json:"verdictTitle"`
	VerdictSummary    string             `json:"verdictSummary"`
	CrashWarning      string             `json:"crashWarning,omitempty"`
	PolicyBadge       string             `json:"policyBadge"`
	PolicySummaryEn   string             `json:"policySummaryEn"`
	PolicySummaryZh   string             `json:"policySummaryZh"`
	EvidenceBadge     string             `json:"evidenceBadge"`
	EvidenceURL       string             `json:"evidenceUrl"`
	OSNote            string             `json:"osNote"`
	PreflightCmd      string             `json:"preflightCmd"`
	ConfigPath        string             `json:"configPath"`
	Artifact          *Artifact          `json:"artifact"`
	ArtifactHash      string             `json:"artifactHash"`
	ConfigDiff        []DiffLine         `json:"configDiff"`
	CDNNote           string             `json:"cdnNote"`
	VerifyCmd         string             `json:"verifyCmd"`
	RollbackCmd       string             `json:"rollbackCmd"`
	LabVerified       []VerifiedLabEntry `json:"labVerified"`
}

type ValidationError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *ValidationError) Error() string {
	return e.Code + ": " + e.Message
}

var (
	loadOnce     sync.Once
	policiesDoc  PoliciesDoc
	templatesDoc TemplatesDoc
	verifiedDoc  VerifiedRecipesDoc
	loadErr      error
)

func ensureLoaded() error {
	loadOnce.Do(func() {
		if err := json.Unmarshal(catalog.PoliciesJSON, &policiesDoc); err != nil {
			loadErr = fmt.Errorf("parse tls-policies.json: %w", err)
			return
		}
		if err := json.Unmarshal(catalog.RecipeTemplatesJSON, &templatesDoc); err != nil {
			loadErr = fmt.Errorf("parse recipe-templates.json: %w", err)
			return
		}
		if err := json.Unmarshal(catalog.VerifiedRecipesJSON, &verifiedDoc); err != nil {
			loadErr = fmt.Errorf("parse verified-recipes.json: %w", err)
			return
		}
	})
	return loadErr
}

// CatalogData returns deep-copied catalog snapshots so callers cannot mutate
// package-level state concurrently with RenderStrict (Codex P2-11).
func CatalogData() (PoliciesDoc, TemplatesDoc, VerifiedRecipesDoc, error) {
	if err := ensureLoaded(); err != nil {
		return PoliciesDoc{}, TemplatesDoc{}, VerifiedRecipesDoc{}, err
	}
	var p PoliciesDoc
	var t TemplatesDoc
	var v VerifiedRecipesDoc
	if err := json.Unmarshal(catalog.PoliciesJSON, &p); err != nil {
		return PoliciesDoc{}, TemplatesDoc{}, VerifiedRecipesDoc{}, err
	}
	if err := json.Unmarshal(catalog.RecipeTemplatesJSON, &t); err != nil {
		return PoliciesDoc{}, TemplatesDoc{}, VerifiedRecipesDoc{}, err
	}
	if err := json.Unmarshal(catalog.VerifiedRecipesJSON, &v); err != nil {
		return PoliciesDoc{}, TemplatesDoc{}, VerifiedRecipesDoc{}, err
	}
	return p, t, v, nil
}

func yamlFlowArray(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = `"` + s + `"`
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func computeArtifactHash(rulesVersion, serviceID string, art *Artifact) string {
	if art == nil {
		return ""
	}
	payload := rulesVersion + "\n" + serviceID + "\n" + art.Format + "\n" + art.Content
	sum := sha256.Sum256([]byte(payload))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func interpolate(tmpl string, vars map[string]string) (string, error) {
	out := tmpl
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	if strings.Contains(out, "{{") || strings.Contains(out, "}}") {
		return "", fmt.Errorf("unresolved placeholder in %q", out)
	}
	return out, nil
}

// RenderStrict renders a deterministic, canonical recipe for the given request.
// Unknown OS, service, policy, topology, or language values fail closed with *ValidationError.
func RenderStrict(req Request) (*Result, error) {
	if err := ensureLoaded(); err != nil {
		return nil, err
	}

	osID := strings.TrimSpace(req.OS)
	svcID := strings.TrimSpace(req.Service)
	polID := strings.TrimSpace(req.Policy)
	topoID := strings.TrimSpace(req.Topology)
	lang := strings.TrimSpace(req.Lang)

	if osID == "" {
		return nil, &ValidationError{Code: "missing_os", Message: "parameter 'os' is required"}
	}
	if svcID == "" {
		return nil, &ValidationError{Code: "missing_service", Message: "parameter 'service' is required"}
	}
	if polID == "" {
		polID = "pqc-preferred"
	}
	if topoID == "" {
		topoID = "direct"
	}
	if lang == "" {
		lang = "en"
	}
	if lang != "en" && lang != "zh" {
		return nil, &ValidationError{Code: "unknown_lang", Message: fmt.Sprintf("unsupported lang %q (must be 'en' or 'zh')", lang)}
	}

	var osProf *OSProfile
	for i := range policiesDoc.OSProfiles {
		if policiesDoc.OSProfiles[i].ID == osID {
			osProf = &policiesDoc.OSProfiles[i]
			break
		}
	}
	if osProf == nil {
		return nil, &ValidationError{Code: "unknown_os", Message: fmt.Sprintf("unknown os profile %q", osID)}
	}

	var svcTmpl *ServiceTemplate
	for i := range templatesDoc.Services {
		if templatesDoc.Services[i].ID == svcID {
			svcTmpl = &templatesDoc.Services[i]
			break
		}
	}
	if svcTmpl == nil {
		return nil, &ValidationError{Code: "unknown_service", Message: fmt.Sprintf("unknown service %q", svcID)}
	}

	var pol *PolicyProfile
	for i := range policiesDoc.Policies {
		if policiesDoc.Policies[i].ID == polID {
			pol = &policiesDoc.Policies[i]
			break
		}
	}
	if pol == nil {
		return nil, &ValidationError{Code: "unknown_policy", Message: fmt.Sprintf("unknown policy %q", polID)}
	}

	var topo *TopologyDef
	for i := range templatesDoc.Topologies {
		if templatesDoc.Topologies[i].ID == topoID {
			topo = &templatesDoc.Topologies[i]
			break
		}
	}
	if topo == nil {
		return nil, &ValidationError{Code: "unknown_topology", Message: fmt.Sprintf("unknown topology %q", topoID)}
	}

	capState := osProf.Capabilities.ForKey(svcTmpl.CapabilityKey)
	variantKey := selectVariant(svcTmpl, pol, capState)
	vTmpl, ok := svcTmpl.Variants[variantKey]
	if !ok {
		return nil, fmt.Errorf("template %q missing variant %q", svcTmpl.ID, variantKey)
	}

	vars := map[string]string{
		"os.id":                   osProf.ID,
		"os.label":                osProf.Label,
		"os.openssl":              osProf.OpenSSL,
		"os.sshService":           osProf.SSHService,
		"os.sshConfigPath":        osProf.SSHConfigPath,
		"os.nginxConfigPath":      osProf.NginxConfigPath,
		"os.apacheConfigPath":     osProf.ApacheConfigPath,
		"os.apacheBin":            osProf.ApacheBin,
		"os.apacheService":        osProf.ApacheService,
		"os.pgConfigPath":         osProf.PGConfigPath,
		"os.pgVersionNote":        osProf.PGVersionNote,
		"policy.id":               pol.ID,
		"policy.badge":            pol.Badge,
		"policy.nginxProtocols":   pol.NginxProtocols,
		"policy.apacheProtocols":  pol.ApacheProtocols,
		"policy.haproxyMinVer":    pol.HAProxyMinVer,
		"policy.caddyProtocols":   pol.CaddyProtocols,
		"policy.olsSslProtocol":   pol.OLSSslProtocol,
		"policy.pgMinProtocol":    pol.PGMinProtocol,
		"policy.traefikMinVersion": pol.TraefikMinVersion,
		"policy.traefikCurvesFlow": yamlFlowArray(pol.TraefikCurves),
		"policy.envoyMinVersion":  pol.EnvoyMinVersion,
		"policy.envoyCurvesFlow":  yamlFlowArray(pol.EnvoyCurves),
		"policy.openssl35Groups":  pol.OpenSSL35Groups,
		"policy.openssl30Groups":  pol.OpenSSL30Groups,
		"policy.sshKexModern":      pol.SSHKexModern,
		"policy.sshKexInterim":     pol.SSHKexInterim,
		"policy.sshKexClassical":   pol.SSHKexClassical,
		"policy.pg18Groups":        pol.PG18Groups,
	}

	verdictTitle, err := interpolate(vTmpl.VerdictTitle.Get(lang), vars)
	if err != nil {
		return nil, err
	}
	verdictSummary, err := interpolate(vTmpl.VerdictSummary.Get(lang), vars)
	if err != nil {
		return nil, err
	}
	var crashWarning string
	if vTmpl.CrashWarning != nil {
		crashWarning, err = interpolate(vTmpl.CrashWarning.Get(lang), vars)
		if err != nil {
			return nil, err
		}
	}
	configPath, err := interpolate(vTmpl.ConfigPath, vars)
	if err != nil {
		return nil, err
	}
	preflightCmd, err := interpolate(vTmpl.PreflightCmd, vars)
	if err != nil {
		return nil, err
	}
	verifyCmd, err := interpolate(vTmpl.VerifyCmd, vars)
	if err != nil {
		return nil, err
	}
	rollbackCmd, err := interpolate(vTmpl.RollbackCmd, vars)
	if err != nil {
		return nil, err
	}

	var renderedArt *Artifact
	if vTmpl.Artifact != nil {
		placement, err := interpolate(vTmpl.Artifact.Placement, vars)
		if err != nil {
			return nil, err
		}
		content, err := interpolate(vTmpl.Artifact.Content, vars)
		if err != nil {
			return nil, err
		}
		renderedArt = &Artifact{
			Filename:  vTmpl.Artifact.Filename,
			Placement: placement,
			Format:    vTmpl.Artifact.Format,
			Content:   content,
		}
	}
	artHash := computeArtifactHash(policiesDoc.RulesVersion, svcTmpl.ID, renderedArt)

	diff := make([]DiffLine, len(vTmpl.ConfigDiff))
	for i, d := range vTmpl.ConfigDiff {
		txt, err := interpolate(d.Text, vars)
		if err != nil {
			return nil, err
		}
		diff[i] = DiffLine{Type: d.Type, Text: txt}
	}

	cdnNoteRaw := topo.Note.Get(lang)
	if svcTmpl.TopologyMode == "ssh" {
		if n, ok := templatesDoc.ServiceTopologyNotes["ssh"]; ok {
			cdnNoteRaw = n.Get(lang)
		}
	} else if svcTmpl.TopologyMode == "database" {
		if n, ok := templatesDoc.ServiceTopologyNotes["database"]; ok {
			cdnNoteRaw = n.Get(lang)
		}
	}
	if pol.ID == "pqc-required" && vTmpl.StrictCdnNoteOverride != nil {
		cdnNoteRaw = vTmpl.StrictCdnNoteOverride.Get(lang)
	}
	cdnNote, err := interpolate(cdnNoteRaw, vars)
	if err != nil {
		return nil, err
	}

	key := osProf.ID + "|" + svcTmpl.ID + "|" + pol.ID
	matchedLab := make([]VerifiedLabEntry, 0)
	for _, e := range verifiedDoc.Entries {
		if e.Key == key {
			cp := e
			cp.ArtifactMatches = cp.ArtifactHash != "" && artHash != "" && cp.ArtifactHash == artHash
			matchedLab = append(matchedLab, cp)
		}
	}

	return &Result{
		OS:                osProf.ID,
		Service:           svcTmpl.ID,
		Policy:            pol.ID,
		PolicyTrack:       pol.Track,
		Topology:          topo.ID,
		Lang:              lang,
		RulesVersion:      policiesDoc.RulesVersion,
		TemplateVersion:   templatesDoc.Version,
		Variant:           variantKey,
		ServiceCapability: capState,
		TLSStack:          svcTmpl.TLSStack,
		WikiSlug:          svcTmpl.WikiSlug,
		OSWikiSlug:        osProf.WikiSlug,
		Actionable:        vTmpl.Actionable,
		Verdict:           vTmpl.Verdict,
		VerdictTitle:      verdictTitle,
		VerdictSummary:    verdictSummary,
		CrashWarning:      crashWarning,
		PolicyBadge:       pol.Badge,
		PolicySummaryEn:   pol.Summary.EN,
		PolicySummaryZh:   pol.Summary.ZH,
		EvidenceBadge:     osProf.EvidenceBadge,
		EvidenceURL:       osProf.EvidenceURL,
		OSNote:            osProf.PGVersionNote,
		PreflightCmd:      preflightCmd,
		ConfigPath:        configPath,
		Artifact:          renderedArt,
		ArtifactHash:      artHash,
		ConfigDiff:        diff,
		CDNNote:           cdnNote,
		VerifyCmd:         verifyCmd,
		RollbackCmd:       rollbackCmd,
		LabVerified:       matchedLab,
	}, nil
}

func selectVariant(svc *ServiceTemplate, pol *PolicyProfile, capState string) string {
	if pol.Track == "gm" {
		if _, ok := svc.Variants[pol.ID]; ok {
			return pol.ID
		}
		if _, ok := svc.Variants["gm_sni_passthrough"]; ok {
			return "gm_sni_passthrough"
		}
		return "gm_gateway_required"
	}
	if svc.CapabilityKey == "tongsuo-ntls" {
		return "international_tongsuo"
	}
	if !svc.SupportsStrictPQC && pol.ID == "pqc-required" {
		return "strict_unsupported"
	}
	if svc.CapabilityKey == "standalone" {
		return "standalone"
	}
	if capState == "supported" {
		return "native"
	}
	if pol.ID == "pqc-required" {
		return "non_native_strict_blocked"
	}
	if capState == "interim" {
		if _, ok := svc.Variants["interim_sntrup"]; ok {
			return "interim_sntrup"
		}
	}
	if capState == "unknown" {
		return "unknown_prereq_guard"
	}
	return "non_native_crash_guard"
}

// IsValidationError reports whether err is a client input *ValidationError.
func IsValidationError(err error) (*ValidationError, bool) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		return ve, true
	}
	return nil, false
}
