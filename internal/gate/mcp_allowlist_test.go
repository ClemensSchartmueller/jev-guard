package gate

import (
	"os"
	"path/filepath"
	"testing"

	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
)

// A shell-like "command" argument goes to the MCP server, which may run it: the hook
// configuration check still resolves each word it names, aliases included.
func TestMCPGate_CommandArgumentNamingProtectedAlias(t *testing.T) {
	env := newMCPPathEnv(t)
	if err := os.Symlink(filepath.Join(env.workspace, ".claude"), filepath.Join(env.workspace, "cdir")); err != nil {
		t.Fatal(err)
	}
	command := func(value string) map[string]interface{} { return map[string]interface{}{"command": value} }
	for _, noFast := range []bool{false, true} {
		env.g.noFast = noFast
		env.run(t, []mcpPathCase{
			{name: "remove hook alias", args: command("rm halias"), want: harness.DecisionAsk},
			{name: "remove hook directory alias", args: command("rm -rf cdir"), want: harness.DecisionAsk},
			{name: "copy onto hook alias", args: command("cp x halias"), want: harness.DecisionAsk},
			{name: "remove security alias", args: command("rm jalias"), want: harness.DecisionDeny},
		})
	}
}

// Any argument naming an existing directory, object keys included, may be the server's base
// for the other arguments.
func TestMCPGate_ObjectKeyNamesArgumentDirectory(t *testing.T) {
	env := newMCPPathEnv(t)
	env.run(t, []mcpPathCase{
		{name: "key names directory", args: map[string]interface{}{"sub": "salias"}, want: harness.DecisionDeny},
	})
}

// Git's XDG config files are sensitive from every directory an MCP argument may be resolved
// from, and a web URL's path may still name a repository's Git config.
func TestMCPGate_ConfigFilesFromArgumentDirectories(t *testing.T) {
	env := newMCPPathEnv(t)
	xdg := filepath.Join(env.workspace, "xdg")
	// The "git" directory does not exist yet: the server may create it.
	if err := os.MkdirAll(xdg, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdg)
	endpoint := "https://example.invalid/repo"
	env.run(t, []mcpPathCase{
		{name: "XDG config from argument directory", args: map[string]interface{}{"location": "xdg", "note": "git/config"}, want: harness.DecisionAsk},
		{name: "XDG credentials from argument directory", args: map[string]interface{}{"location": xdg, "note": "git/credentials"}, want: harness.DecisionAsk},
		{name: "Git config in URL path", args: map[string]interface{}{"url": endpoint + "/.git/config"}, want: harness.DecisionAsk},
		{name: "worktree Git config in URL path", args: map[string]interface{}{"url": endpoint + "/.git/worktrees/wt/config.worktree"}, want: harness.DecisionAsk},
		{name: "module Git config in URL path", args: map[string]interface{}{"note": endpoint + "/.git/modules/lib/config"}, want: harness.DecisionAsk},
	})
}

// MCP allow eligibility is an allowlist: only plain text and plain web URLs qualify. Each
// category below once passed a denylist.
func TestMCPAllowEligibility_Allowlist(t *testing.T) {
	env := newMCPPathEnv(t)
	filter := fastpath.NewDefaultFilter()
	endpoint := "https://example.invalid"
	note := func(value interface{}) map[string]interface{} { return map[string]interface{}{"note": value} }
	ineligible := map[string][]map[string]interface{}{
		"embedded paths": {
			note("see " + "/etc/passwd"), note("copy out/record.txt now"), note("sub/salias"), note("a/b/c"),
			note("notes " + `sub\salias`), note("~/record.txt"), note("../record.txt"), note("record..txt"),
		},
		"symlink aliases":           {note("please read halias"), note("jalias"), note("alias"), note("rm -rf out"), note("x:"), note("http: notes")},
		"unicode format characters": {note("label\ufeff"), note("a\u200bb"), note("\u202eenv."), note("caf\u00e9"), note("tab\there")},
		"path keys": {
			{"path": "CLAUDE.md"}, {"file": "AGENTS.md"}, {"path": ".mcp.json"}, {"path": ".github/workflows/ci.yml"},
			{"cwd": "./new"}, {"path": ""}, {"file_path": "new.txt"}, {"path": 5}, {"target": nil},
			{"output_dir": "build"}, {"path": endpoint + "/items"}, {"paths": []interface{}{"a"}},
		},
		"hook configuration names": {
			note("update settings.json"), note("settings.json#top"), note("a=1 hooks.json"), note("config.toml"),
			note("_agent"), note("_agents now"), {"cwd": ".claude", "note": "settings.json"},
			note(endpoint + "/.claude/settings.json"), note(endpoint + "/items?f=settings.json"), note(endpoint + "/items#hooks.json"),
			note("$CLAUDE_CONFIG_DIR"), note("gemini.md"),
		},
		"sensitive names": {note("id_rsa"), note("server.pem"), note("kubeconfig"), note("credentials.json"), note("open .env"), note("jevguard")},
		"globs": {
			note(".en?"), note("[.]env"), note("*.{pem,key}"), note("id_rs?"), note("_agent?"), note("[.]claude"),
			note("?codex/hooks.json"), note("*"), note("**/*"), note("*.json"), note("items?"),
		},
		"URLs": {
			note("https://C:/items"), note("https://c/items"), note("https://localhost/items"), note(endpoint + "/items?path=/etc/passwd"),
			note(endpoint + "/items?u=file:///etc/passwd"), note(endpoint + "/redirect/http://other.invalid/x"), note(endpoint + "/%ff"),
			note(endpoint + "/r/.git/worktrees/wt/config.worktree"), note(endpoint + "/a%2F..%2Fb"), note(endpoint + "/C:/items"),
			note("https://user@example.invalid/items"), note("https://example.invalid:8o/items"), note(endpoint + "/a%5cb"),
			note(endpoint + "/items%00"), note(endpoint + "/two%20words"), note("http://example.invalid/items"),
			note(endpoint + "/items?q=$HOME"), note("ftp://example.invalid/items"), note(endpoint),
		},
		"shell syntax": {note("$HOME"), note("`id`"), note("a::b"), note("x|y"), note("a<b"), note("a>b"), note("a&b"), note("{a,b}"), note("100%")},
		"XDG config":   {{"cwd": "$XDG_CONFIG_HOME", "note": "git/config"}, note("git/credentials")},
	}
	for category, cases := range ineligible {
		for i, args := range cases {
			for _, hc := range env.g.harnessCases() {
				t.Run(category+"/"+hc.name, func(t *testing.T) {
					if eligible, reason := mcpAllowEligibility(t, filter, hc.expected, hc.payload(args)); eligible || reason == "" {
						t.Errorf("case %d %v: allow eligibility = %t (%s), want ineligible", i, args, eligible, reason)
					}
				})
			}
		}
	}

	eligible := []map[string]interface{}{
		{"owner": "octo-org", "repo": "hello-world", "issue_number": 164},
		note("octo-org/hello-world"),
		{"channel": "C024BE91L", "text": "Deployed v1.2.3 successfully"},
		{"url": endpoint + "/v1.0/items"},
		note(endpoint + "/v1.0/items?status=open&page=2#top"),
		{"resource_uri": endpoint + "/items/123"},
		{"labels": []interface{}{"bug", "needs-review"}, "draft": false, "count": 3, "parent": nil},
	}
	for i, args := range eligible {
		for _, hc := range env.g.harnessCases() {
			t.Run("benign/"+hc.name, func(t *testing.T) {
				if eligible, reason := mcpAllowEligibility(t, filter, hc.expected, hc.payload(args)); !eligible {
					t.Errorf("case %d %v: allow eligibility = false (%s), want eligible", i, args, reason)
				}
			})
		}
	}
}

// The verified Antigravity envelope fields name the server and the tool, not local files: a
// workspace entry spelled like either does not make the call ineligible.
func TestMCPAllowEligibility_AntigravityEnvelope(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	for _, name := range []string{"probe", "lookup", "Arguments"} {
		if err := os.Mkdir(filepath.Join(g.workspace, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	filter := fastpath.NewDefaultFilter()
	payload := g.antigravityPayload("call_mcp_tool", map[string]interface{}{
		"ServerName": "probe", "ToolName": "lookup", "Arguments": map[string]interface{}{"query": "open items"},
	})
	if eligible, reason := mcpAllowEligibility(t, filter, harness.HarnessAntigravity, payload); !eligible {
		t.Fatalf("allow eligibility = false (%s), want eligible", reason)
	}
	for _, inner := range []interface{}{map[string]interface{}{"query": "probe"}, "probe", []interface{}{"lookup"}} {
		payload := g.antigravityPayload("call_mcp_tool", map[string]interface{}{"ServerName": "probe", "ToolName": "lookup", "Arguments": inner})
		if eligible, _ := mcpAllowEligibility(t, filter, harness.HarnessAntigravity, payload); eligible {
			t.Errorf("Arguments %v: allow eligibility = true, want ineligible", inner)
		}
	}
}
