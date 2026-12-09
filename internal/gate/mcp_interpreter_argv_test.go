package gate

import (
	"testing"

	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
)

// An interpreter script given as an argument list is read as one script: a script that opens
// or removes a harness hook configuration, by name or through a symlink, asks.
func TestMCPGate_InterpreterArgvScriptsNameHookConfig(t *testing.T) {
	env := newMCPPathEnv(t)
	for name, args := range map[string]map[string]interface{}{
		"python argv removes settings":     {"command": []interface{}{"python3", "-c", "import os; os.remove('.claude/settings.json')"}},
		"python args opens settings":       {"command": "python3", "args": []interface{}{"-c", "open('.claude/settings.json', 'w').write('{}')"}},
		"node argv removes settings":       {"argv": []interface{}{"node", "-e", "require('fs').unlinkSync('.claude/settings.json')"}},
		"python argv removes symlink":      {"command": []interface{}{"python3", "-c", "import os; os.remove('halias')"}},
		"node args writes through symlink": {"cmd": "node", "args": []interface{}{"-e", "require('fs').writeFileSync('halias', '')"}},
	} {
		for _, hc := range env.g.harnessCases() {
			t.Run(name+"/"+hc.name, func(t *testing.T) {
				got := env.g.run(hc.expected, freshSession(hc.payload(args), "interpreter"))
				entries := env.g.auditEntries()
				last := entries[len(entries)-1]
				if last["decision"] != string(harness.DecisionAsk) || last["source"] != fastpath.SourceHookConfig {
					t.Fatalf("decision = %v (%v: %v), want ask from %s", last["decision"], last["source"], last["reason"], fastpath.SourceHookConfig)
				}
				requireMCPBlocked(t, hc.expected, got, "force_ask")
			})
		}
	}
}
