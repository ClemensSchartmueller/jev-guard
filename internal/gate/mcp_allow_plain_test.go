package gate

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
)

// MCP allow eligibility accepts plain text and strict https URLs only. Each case below once
// passed the allowlist.
func TestMCPAllowEligibility_PlainOnly(t *testing.T) {
	env := newMCPPathEnv(t)
	for _, name := range []string{"my notes", "secret file", "a+b", "a=b", "x,y", "Report #1"} {
		if err := os.WriteFile(filepath.Join(env.workspace, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	filter := fastpath.NewDefaultFilter()
	note := func(value interface{}) map[string]interface{} { return map[string]interface{}{"note": value} }
	ineligible := map[string][]map[string]interface{}{
		"guard names": {note("jev-guard"), note("run jev_guard now"), note("JEV-GUARD state"), note("Jev_Guard")},
		"command keys": {
			{"command": "ls"}, {"cmd": "ls"}, {"script": "ls"}, {"shell": "ls"}, {"exec": "ls"}, {"CommandLine": "ls"},
			{"code": "ls"}, {"args": []interface{}{"ls"}}, {"argv": []interface{}{"ls"}}, {"run_command": "ls"},
			{"Command": "ls"}, {"opts": map[string]interface{}{"cmd": "ls"}}, {"command": nil}, {"shellScript": "ls"},
		},
		"quoting and chaining": {
			note("cat 'id_''rsa'"), note(`"a""lias"`), note("a; rm b"), note("(x)"), note("wow!"), note(`say "hi"`), note("it's"),
		},
		"entries with other characters": {
			note("read my notes"), note("secret file"), note("a+b"), note("a=b"), note("x,y"), note("open report #1"),
			{"url": "https://example.com/v1/my%20notes"},
		},
		"URLs": {
			note("http://example.com/items"), {"url": "http://example.com/items"},
			note("https://127.0.0.1/x"), note("https://169.254.169.254/latest"), note("https://0177.0.0.1/x"),
			note("https://0x7f.0.0.1/x"), note("https://0x7f.0x0.0x0.0x1/x"), note("https://2130706433/x"),
			note("https://[::1]/x"), note("https://[fe80::1]:443/x"), note("https://example.123/x"), note("https://1.2.3.4/x"),
			note("https://example.com:/x"), note("https://example.com:0/x"), note("https://example.com:65536/x"),
			note("https://example.com:99999999999999999999/x"), note("https://example.com/items?q=a+b"),
			note("https://example.com//etc/passwd"), note("https://example.com/a//b"), note("https://example.com/items./x"),
		},
		"trailing dots": {
			note("settings.json."), note("CLAUDE.md."), note("id_rsa."), note("owner./repo"), note("owner/repo."),
			note("hooks.json. now"), note("Done."), note("config.worktree"), note("https://example.com/r/.git/config.worktree."),
		},
		"key context": {
			{"url": map[string]interface{}{"https://example.com/x": "y"}}, {"url": map[string]interface{}{}},
			{"target_url": "notes"}, {"file_url": "notes"}, {"urls": []interface{}{"notes"}}, {"url": []interface{}{map[string]interface{}{"a": "b"}}},
			{"path": []interface{}{}}, {"path": map[string]interface{}{}}, {"output_dir": []interface{}{}},
			{"files": []interface{}{map[string]interface{}{"name": "x"}}}, {"paths": []interface{}{[]interface{}{"a"}}},
			{"source": map[string]interface{}{"path": map[string]interface{}{"inner": map[string]interface{}{}}}},
		},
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
		{"url": "https://example.com/v1.0/items"},
		{"url": "https://Example.COM:8443/v1.0/items?status=open&page=2#top"},
		{"urls": []interface{}{"https://example.com/a", "https://docs.example.org/b"}},
		{"target_url": "https://example.com/v1/items"},
		note("note with my and notes apart"),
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

// A directory whose entries cannot be read makes every call ineligible: the check cannot
// tell whether an argument names one of them.
func TestMCPAllowEligibility_UnreadableDirectory(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix directory permission bits")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	g := newMCPGate(t)
	locked := filepath.Join(g.workspace, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	filter := fastpath.NewDefaultFilter()
	for _, hc := range g.harnessCases() {
		t.Run(hc.name, func(t *testing.T) {
			payload := hc.payload(map[string]interface{}{"query": "open items"})
			payload["cwd"] = locked
			if eligible, _ := mcpAllowEligibility(t, filter, hc.expected, payload); eligible {
				t.Fatal("allow eligibility = true, want ineligible")
			}
		})
	}
}

// Antigravity's call_mcp_tool must carry its arguments as an object for an allow rule to apply.
func TestMCPAllowEligibility_AntigravityArgumentsShape(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	filter := fastpath.NewDefaultFilter()
	for name, args := range map[string]map[string]interface{}{
		"missing": {"ServerName": "probe", "ToolName": "lookup"},
		"string":  {"ServerName": "probe", "ToolName": "lookup", "Arguments": "open items"},
		"list":    {"ServerName": "probe", "ToolName": "lookup", "Arguments": []interface{}{"open items"}},
		"null":    {"ServerName": "probe", "ToolName": "lookup", "Arguments": nil},
	} {
		t.Run(name, func(t *testing.T) {
			payload := g.antigravityPayload("call_mcp_tool", args)
			if eligible, _ := mcpAllowEligibility(t, filter, harness.HarnessAntigravity, payload); eligible {
				t.Fatal("allow eligibility = true, want ineligible")
			}
		})
	}
}

// The verified envelope's server and tool names identify the call; like Claude Code and
// Codex names they are not matched against protected file names.
func TestMCPAllowEligibility_AntigravityEnvelopeNames(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	filter := fastpath.NewDefaultFilter()
	for _, names := range [][2]string{{"git", "config"}, {"settings", "hooks"}, {"credentials", "read"}} {
		payload := g.antigravityPayload("call_mcp_tool", map[string]interface{}{
			"ServerName": names[0], "ToolName": names[1], "Arguments": map[string]interface{}{"query": "open items"},
		})
		if eligible, reason := mcpAllowEligibility(t, filter, harness.HarnessAntigravity, payload); !eligible {
			t.Errorf("%v: allow eligibility = false (%s), want eligible", names, reason)
		}
	}
	for _, names := range [][2]string{{"probe", "look up"}, {"pro$be", "lookup"}, {"probe", "a;b"}} {
		payload := g.antigravityPayload("call_mcp_tool", map[string]interface{}{
			"ServerName": names[0], "ToolName": names[1], "Arguments": map[string]interface{}{"query": "open items"},
		})
		if eligible, _ := mcpAllowEligibility(t, filter, harness.HarnessAntigravity, payload); eligible {
			t.Errorf("%v: allow eligibility = true, want ineligible", names)
		}
	}
}
