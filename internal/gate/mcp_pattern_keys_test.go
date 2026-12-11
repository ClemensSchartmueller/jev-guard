package gate

import (
	"strings"
	"testing"

	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
)

// isoTimestamp is an ISO-8601 timestamp regex with seven {n,m} quantifiers.
const isoTimestamp = `^\d{4,4}-\d{1,2}-\d{1,2}T\d{1,2}:\d{1,2}:\d{1,2}(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?$`

// A pattern key often holds a regex: ordinary regexes are not file-name patterns that single
// out a protected file, so they reach the judge.
func TestMCPGate_RegexPatternsReachJudge(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	for _, pattern := range []string{`[^\s]*`, `[^\d]*`, `[\w.]*`, isoTimestamp, `\.go$`, `.*TODO.*`, `^func\s+\w+`, `\s+\w+`, `\d{1,}x`, `\b(foo|bar)\b`} {
		for _, args := range []map[string]interface{}{
			{"pattern": pattern},
			{"patterns": []interface{}{pattern}},
			{"search": map[string]interface{}{"pattern": pattern, "path": "."}},
		} {
			for _, hc := range g.harnessCases() {
				t.Run(hc.name+"/"+pattern, func(t *testing.T) {
					before := len(g.judgeRequests())
					requireMCPAllowed(t, hc.expected, g.run(hc.expected, freshSession(hc.payload(args), "regex")))
					if len(g.judgeRequests()) != before+1 {
						entries := g.auditEntries()
						t.Fatalf("%v: did not reach the judge (%v)", args, entries[len(entries)-1])
					}
				})
			}
		}
	}
}

// Patterns that single out the security directory are still denied under glob and pattern keys.
func TestMCPGate_ProtectedPatternsStillDenied(t *testing.T) {
	env := newMCPPathEnv(t)
	var cases []mcpPathCase
	for _, key := range []string{"glob", "pattern", "patterns", "filePattern"} {
		for _, pattern := range []string{".jev*", ".jevguard/*", "jevguard.json", "**/.jev{g,x}uard/*"} {
			cases = append(cases, mcpPathCase{name: key + "/" + pattern, args: map[string]interface{}{key: pattern}, want: harness.DecisionDeny})
		}
	}
	env.run(t, cases)
}

// A pattern too large to check holds the call for the user rather than denying it.
func TestMCPGate_OversizedPatternAsksAsLimit(t *testing.T) {
	t.Parallel()
	g := newMCPGate(t)
	for _, args := range []map[string]interface{}{
		{"pattern": strings.Repeat("a", 4097)},
		{"glob": strings.Repeat("{a,b}", 7)},
	} {
		for _, hc := range g.harnessCases() {
			t.Run(hc.name, func(t *testing.T) {
				got := g.run(hc.expected, freshSession(hc.payload(args), "oversized"))
				entries := g.auditEntries()
				last := entries[len(entries)-1]
				if last["decision"] != string(harness.DecisionAsk) || last["source"] != fastpath.SourceAntiTamperingLimit {
					t.Fatalf("decision = %v (%v: %v), want ask from %s", last["decision"], last["source"], last["reason"], fastpath.SourceAntiTamperingLimit)
				}
				requireMCPBlocked(t, hc.expected, got, "force_ask")
			})
		}
	}
}

// freshSession gives a payload its own session, so a user prompt another test recorded for the
// shared test session ids does not reach this test's judge request.
func freshSession(payload map[string]interface{}, id string) map[string]interface{} {
	for _, key := range []string{"session_id", "conversationId"} {
		if _, ok := payload[key]; ok {
			payload[key] = "mcp-" + id
		}
	}
	return payload
}
