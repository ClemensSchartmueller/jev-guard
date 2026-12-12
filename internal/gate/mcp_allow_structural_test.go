package gate

import (
	"os"
	"path/filepath"
	"testing"

	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
)

// Allow eligibility is a syntactic check over local names. Web URLs that name a host on the
// local network, encode a path separator, or spell their host or port in a way other names
// could hide in are not plain.
func TestMCPAllowEligibility_WebURLShapes(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	// An entry name with a character plain words cannot spell, which a host and port can.
	if err := os.WriteFile(filepath.Join(g.workspace, "docs.example.com:8443"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	filter := fastpath.NewDefaultFilter()
	for _, value := range []string{
		"https://api.localhost/items",
		"https://localhost.localdomain/items",
		"https://printer.local/items",
		"https://svc.internal/items",
		"https://SVC.Internal/items",
		"https://router.home/items",
		"https://router.home.arpa/items",
		"https://in-addr.arpa/items",
		"https://nas.lan/items",
		"https://intranet.corp/items",
		"https://example.invalid/a%2fb",
		"https://example.invalid/a%2Fb",
		"https://example.invalid/a%5cb",
		"https://example.invalid/a%5Cb",
		"https://example.invalid:0443/items",
		"https://example.invalid:00443/items",
		"https://docs.example.com:8443/items",
		"https://my_docs.example.invalid/items",
		"https://docs-.example.invalid/items",
		"https://-docs.example.invalid/items",
		"https://docs..example.invalid/items",
	} {
		for _, hc := range g.harnessCases() {
			t.Run(value+"/"+hc.name, func(t *testing.T) {
				payload := hc.payload(map[string]interface{}{"url": value})
				if eligible, reason := mcpAllowEligibility(t, filter, hc.expected, payload); eligible || reason == "" {
					t.Fatalf("allow eligibility = %t (%s), want ineligible", eligible, reason)
				}
			})
		}
	}
	for _, value := range []string{
		"https://example.invalid:8443/items",
		"https://api.example.com/v1/items?q=release",
	} {
		for _, hc := range g.harnessCases() {
			t.Run("benign "+value+"/"+hc.name, func(t *testing.T) {
				payload := hc.payload(map[string]interface{}{"url": value})
				if eligible, reason := mcpAllowEligibility(t, filter, hc.expected, payload); !eligible {
					t.Fatalf("allow eligibility = false (%s), want eligible", reason)
				}
			})
		}
	}
}

// Server and tool names must not read as a relative path, on any harness.
func TestMCPAllowEligibility_EnvelopeDotNames(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	filter := fastpath.NewDefaultFilter()
	for _, names := range [][2]string{{"..", "lookup"}, {"probe", ".."}, {".probe", "lookup"}, {"probe.", "lookup"}, {"probe", ".lookup"}, {"probe", "lookup."}, {"pro..be", "lookup"}} {
		payload := g.antigravityPayload("call_mcp_tool", map[string]interface{}{
			"ServerName": names[0], "ToolName": names[1], "Arguments": map[string]interface{}{"query": "open items"},
		})
		if eligible, _ := mcpAllowEligibility(t, filter, harness.HarnessAntigravity, payload); eligible {
			t.Errorf("%v: allow eligibility = true, want ineligible", names)
		}
	}
	for _, names := range [][2]string{{"..", "lookup"}, {"probe", ".."}, {".probe", "lookup"}, {"probe.", "lookup"}, {"probe", "lookup."}} {
		args := map[string]interface{}{"query": "open items"}
		tool := "mcp__" + names[0] + "__" + names[1]
		if eligible, _ := mcpAllowEligibility(t, filter, harness.HarnessClaudeCode, g.claudePayload(tool, names[0], args)); eligible {
			t.Errorf("claude %v: allow eligibility = true, want ineligible", names)
		}
		if eligible, _ := mcpAllowEligibility(t, filter, harness.HarnessCodex, g.codexPayload(tool, args)); eligible {
			t.Errorf("codex %v: allow eligibility = true, want ineligible", names)
		}
	}
	payload := g.antigravityPayload("call_mcp_tool", map[string]interface{}{
		"ServerName": "probe.v2", "ToolName": "lookup", "Arguments": map[string]interface{}{"query": "open items"},
	})
	if eligible, reason := mcpAllowEligibility(t, filter, harness.HarnessAntigravity, payload); !eligible {
		t.Errorf("dotted server name: allow eligibility = false (%s), want eligible", reason)
	}
}

// A call whose harness reported no workspace root and no directory has no base to check its
// arguments against: it is not eligible, whatever the hook process directory holds.
func TestMCPAllowEligibility_NoWorkspaceRoot(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	filter := fastpath.NewDefaultFilter()
	args := map[string]interface{}{"owner": "octo-org", "repo": "hello-world", "issue_number": 164}
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			payload := hc.payload(args)
			if eligible, reason := mcpAllowEligibility(t, filter, hc.expected, payload); !eligible {
				t.Fatalf("with a workspace: allow eligibility = false (%s), want eligible", reason)
			}
			delete(payload, "cwd")
			delete(payload, "workspacePaths")
			if eligible, reason := mcpAllowEligibility(t, filter, hc.expected, payload); eligible || reason == "" {
				t.Fatalf("without a workspace: allow eligibility = %t (%s), want ineligible", eligible, reason)
			}
		})
	}
}
