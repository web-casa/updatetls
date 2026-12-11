package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPStdioInitializeListAndTools(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_pqc_matrix","arguments":{"category":"library","query":"tongsuo"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check_component","arguments":{"product":"debian-13"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_upgrade_recipe","arguments":{"policy":"pqc-preferred","os":"debian-13"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_migration_policy","arguments":{"region":"cn"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"evaluate_software_version","arguments":{"product":"openssl-libs","version":"3.2.2-6.el9_6","distro":"rocky-9","ecosystem":"rpm"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_config_recipe","arguments":{"os":"debian-13","service":"traefik","policy":"pqc-required","lang":"zh"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_miping_checklist","arguments":{"lang":"zh"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	srv := NewServer("v2.4.0-test")
	if err := srv.ServeStdio(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 9 responses (notification must NOT emit a response!)
	if len(lines) != 9 {
		t.Fatalf("expected 9 JSON-RPC responses (notification silent), got %d:\n%s", len(lines), out.String())
	}

	// Check initialize
	var r1 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil {
		t.Fatal(err)
	}
	res1 := r1["result"].(map[string]any)
	if res1["protocolVersion"] != MCPProtocolVersion {
		t.Fatalf("unexpected protocolVersion: %v", res1["protocolVersion"])
	}

	// Check tools/list returns all 12 read-only tools
	const wantToolCount = 12
	var r2 map[string]any
	_ = json.Unmarshal([]byte(lines[1]), &r2)
	tools := r2["result"].(map[string]any)["tools"].([]any)
	if len(tools) != wantToolCount {
		t.Fatalf("expected %d MCP tools, got %d", wantToolCount, len(tools))
	}

	// Verify get_vendor_readiness returns cloudflare with real observedEndpoint
	vRes, isErr := dispatchTool("get_vendor_readiness", json.RawMessage(`{"vendor":"cloudflare"}`))
	if isErr {
		t.Fatalf("get_vendor_readiness failed: %v", vRes)
	}
	vMap := vRes.(map[string]any)
	if vMap["count"] != 1 {
		t.Fatalf("expected 1 vendor for cloudflare, got %v", vMap["count"])
	}

	// Check gm-crypto matrix query returned non-empty result
	if !strings.Contains(lines[2], "tongsuo") {
		t.Fatalf("expected tongsuo in gm-crypto matrix query: %s", lines[2])
	}
	// Check debian-13 component lookup (parse inner JSON content)
	var r4 struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &r4); err != nil || len(r4.Result.Content) == 0 {
		t.Fatalf("failed parsing r4: %s", lines[3])
	}
	if !strings.Contains(r4.Result.Content[0].Text, `"exactMatch": true`) {
		t.Fatalf("expected exactMatch for debian-13: %s", r4.Result.Content[0].Text)
	}
	// Check upgrade recipe
	if !strings.Contains(lines[4], "X25519MLKEM768") {
		t.Fatalf("expected X25519MLKEM768 in upgrade recipe: %s", lines[4])
	}
	// Check China GB/T 38636 + NGCC standard policies
	if !strings.Contains(lines[5], "china-gbt-38636-tlcp") || !strings.Contains(lines[5], "china-ngcc-pqc") {
		t.Fatalf("expected split china-gbt-38636-tlcp and china-ngcc-pqc in migration policy: %s", lines[5])
	}
	// Check evaluate_software_version 9th tool (EL9 conservative possible_backport)
	if !strings.Contains(lines[6], "possible_backport") || !strings.Contains(lines[6], "openssl-el9-possible-backport") {
		t.Fatalf("expected evaluate_software_version possible_backport verdict: %s", lines[6])
	}
	// Check get_config_recipe 10th tool (Traefik strict pqc-required in ZH with canonical artifactHash)
	if !strings.Contains(lines[7], "traefik-dynamic-yaml") || !strings.Contains(lines[7], "sha256:") {
		t.Fatalf("expected get_config_recipe traefik artifact + sha256 hash: %s", lines[7])
	}
	// Check get_miping_checklist 11th tool (GB/T 39786 & GM/T 0115 + NGCC)
	if !strings.Contains(lines[8], "GB/T 39786-2021") || !strings.Contains(lines[8], "NET-01") || !strings.Contains(lines[8], "round1PublicKeyCount") {
		t.Fatalf("expected get_miping_checklist GB/T 39786 + NET-01 + NGCC: %s", lines[8])
	}
}

func TestMCPRejectsInvalidRPCAndInvalidToolArgTypes(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":2}`,                                                                                   // missing method -> -32600
		`{"foo":"bar"}`,                                                                                              // invalid object without id -> -32600 with id:null
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_pqc_matrix","arguments":{"verifiedOnly":"true"}}}`, // wrong bool type -> isError:true
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_upgrade_recipe","arguments":{"policy":12}}}`,       // wrong string type -> isError:true
	}, "\n") + "\n"

	var out bytes.Buffer
	srv := NewServer("v2.5.0-test")
	if err := srv.ServeStdio(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 responses, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `-32600`) {
		t.Fatalf("missing method must return -32600, got: %s", lines[0])
	}
	if !strings.Contains(lines[1], `-32600`) || !strings.Contains(lines[1], `"id":null`) {
		t.Fatalf("invalid object without id must return -32600 with id:null, got: %s", lines[1])
	}
	if !strings.Contains(lines[2], `"isError":true`) {
		t.Fatalf("verifiedOnly='true' string must return isError:true, got: %s", lines[2])
	}
	if !strings.Contains(lines[3], `"isError":true`) {
		t.Fatalf("policy=12 number must return isError:true, got: %s", lines[3])
	}
}

func TestMCPCompareReportsRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.json")
	_ = os.WriteFile(realFile, []byte(`{}`), 0o600)
	linkFile := filepath.Join(dir, "link.json")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}

	res, isErr := dispatchTool("compare_reports", json.RawMessage(`{"beforePath":"`+linkFile+`","afterPath":"`+realFile+`"}`))
	if !isErr {
		t.Fatalf("expected symlink path to be rejected, got: %+v", res)
	}
}
