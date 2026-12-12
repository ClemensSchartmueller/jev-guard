package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jev-guard/pkg/config"
	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
)

func mcpAllowEligibility(t *testing.T, filter *fastpath.Filter, expected harness.HarnessType, payload map[string]interface{}) (bool, string) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	call, _, err := harness.ParseGatePayload(raw, expected)
	if err != nil {
		t.Fatal(err)
	}
	return filter.MCPAllowEligibility(call)
}

func TestMCPAllowEligibility(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	if err := os.Mkdir(filepath.Join(g.workspace, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.SensitiveFiles = append(cfg.SensitiveFiles, "private-record.txt")
	filter := fastpath.NewFilter(nil, cfg)
	url := "https://example.invalid"
	file := fileURI(g.workspace)
	build := func(value interface{}) map[string]interface{} {
		return map[string]interface{}{"options": []interface{}{map[string]interface{}{"note": value}}}
	}
	deep := interface{}("label")
	for i := 0; i < 40; i++ {
		deep = []interface{}{deep}
	}
	for _, tc := range []struct {
		name  string
		value interface{}
		want  bool
	}{
		{name: "repository identifier", value: "owner/repo", want: true},
		{name: "identifier", value: "id-7e13", want: true},
		{name: "plain text", value: "open items", want: true},
		{name: "plain punctuation", value: "review, draft #2: ok = done", want: true},
		{name: "parentheses", value: "review (draft)"},
		{name: "numeric", value: 17, want: true},
		{name: "HTTP URL", value: "http://example.invalid/items"},
		{name: "HTTPS URL", value: url + "/v1/items?status=open", want: true},
		{name: "escaped URL item", value: url + "/items%2F123"},
		{name: "URL without path", value: url},
		{name: "URL with user information", value: "https://account@" + "example.invalid/items"},
		{name: "encoded URL dot", value: url + "/item%2Ejson"},
		{name: "URL with parent segment", value: url + "/items/" + "../list"},
		{name: "URL with whitespace", value: url + "/two words"},
		{name: "URL with encoded whitespace", value: url + "/two%20words"},
		{name: "URL with encoded separator", value: url + "/a%5cb"},
		{name: "custom URI", value: "probe://" + "items/123"},
		{name: "file URI with query", value: file + "/record.txt?format=plain"},
		{name: "file URI with fragment", value: file + "/record.txt#start"},
		{name: "file URI with unicode host", value: "file://localho\u017ft" + strings.TrimPrefix(file, "file://") + "/record.txt"},
		{name: "file URI with encoded percent", value: file + "/item%252ejson"},
		{name: "file URI without authority", value: "file:" + "record.txt"},
		{name: "absolute route", value: "/v1/items"},
		{name: "slash comment", value: "// TODO"},
		{name: "escaped name", value: "item%31"},
		{name: "literal percent", value: "70% complete"},
		{name: "control in key", value: map[string]interface{}{"label" + "\u0085": 1}},
		{name: "nul in value", value: "label" + "\x00"},
		{name: "multiline value", value: "first\nsecond"},
		{name: "backslash in value", value: "left" + `\` + "right"},
		{name: "tilde in value", value: "item~2"},
		{name: "parent segment", value: ".."},
		{name: "dot slash prefix", value: "./" + "new.txt"},
		{name: "two dots in a name", value: "release..draft"},
		{name: "drive form", value: "D:" + "my draft.txt"},
		{name: "drive form with space", value: "D:" + " notes"},
		{name: "existing first segment", value: "sub/new.txt"},
		{name: "existing segment in key", value: map[string]interface{}{"sub/record.txt": 1}},
		{name: "existing padded word", value: " sub "},
		{name: "existing name before punctuation", value: "sub: notes"},
		{name: "protected name", value: ".jevguard" + ".json"},
		{name: "hook configuration directory", value: "_agent"},
		{name: "hook configuration pattern", value: ".claud" + "?"},
		{name: "sensitive default", value: ".env"},
		{name: "sensitive custom pattern", value: "private-record.txt"},
		{name: "protected name before punctuation", value: "private-record.txt: notes"},
		{name: "worktree Git config", value: ".git/worktrees/sample/" + "config.worktree"},
		{name: "incomplete scan", value: deep},
	} {
		for _, hc := range g.harnessCases() {
			t.Run(tc.name+"/"+hc.name, func(t *testing.T) {
				got, reason := mcpAllowEligibility(t, filter, hc.expected, hc.payload(build(tc.value)))
				if got != tc.want || (reason == "") != tc.want {
					t.Fatalf("allow eligibility = %t (%s), want %t", got, reason, tc.want)
				}
			})
		}
	}
	t.Run("unverified identity", func(t *testing.T) {
		payload := g.codexPayload("mcp__probe__lookup__extra", nil)
		got, reason := mcpAllowEligibility(t, filter, harness.HarnessCodex, payload)
		if got || !strings.Contains(reason, "identity") {
			t.Fatalf("allow eligibility = %t (%s), want unverified identity", got, reason)
		}
	})
}

func TestMCPGate_IneligibleArgumentWithoutFloorReachesJudge(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	long := strings.Repeat("a", 5000)
	for _, args := range []map[string]interface{}{
		{"status": "70% complete"},
		{"note": "update settings.json"},
		{"note": "caf\u00e9"},
		{"file_path": "new.txt"},
		{"note": long},
		{"command": "ls"},
		{"note": "it's done."},
		{"url": "http://example.com/items"},
		{"urls": []interface{}{}},
		{"note": "jev-guard"},
	} {
		for _, noFast := range []bool{false, true} {
			g.noFast = noFast
			for _, hc := range g.harnessCases() {
				t.Run(hc.name, func(t *testing.T) {
					payload := hc.payload(args)
					if eligible, _ := mcpAllowEligibility(t, fastpath.NewDefaultFilter(), hc.expected, payload); eligible {
						t.Fatalf("%v: expected the argument to be ineligible for a user allow rule", args)
					}
					before := len(g.judgeRequests())
					requireMCPAllowed(t, hc.expected, g.run(hc.expected, payload))
					if len(g.judgeRequests()) != before+1 {
						t.Fatalf("%v: expected the judge to evaluate the call", args)
					}
				})
			}
		}
	}
}
