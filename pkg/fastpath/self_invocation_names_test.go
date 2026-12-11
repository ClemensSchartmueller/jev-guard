package fastpath

import (
	"testing"

	"jev-guard/pkg/harness"
)

// U16: the guard is recognised under the names it is published and installed with, not
// only as "jev-guard": the release asset names and the Windows 8.3 short name.
func TestSelfInvocationPublishedBinaryNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		tool, cmd string
		want      harness.Decision
	}{
		{"Bash", "./jev-guard-linux-x64 ingest", harness.DecisionDeny},
		{"Bash", "~/Downloads/jev-guard-darwin-arm64 clear-intent --all", harness.DecisionDeny},
		{"PowerShell", `C:\tools\jev-guard-windows-x64.exe end-turn`, harness.DecisionDeny},
		{"PowerShell", `C:\Users\me\AppData\Roaming\npm\JEV-GU~1.CMD ingest`, harness.DecisionDeny},
		{"run_command", `JEV-GU~1 ingest`, harness.DecisionDeny},
		{"run_command", `cmd /c jev-gu~2.exe config trust`, harness.DecisionDeny},
		{"Bash", "./jev-guard-linux-arm64 eval --cmd ls", harness.DecisionAsk},
		{"Bash", "./jev-guard-linux-x64 --version", ""},
		{"Bash", "jev-guardian ingest", ""},
		{"Bash", "jev-guard-other ingest", ""},
		{"Bash", "jev-guard-linux- ingest", ""},
		{"Bash", "ls ./jev-guard-linux-x64", ""},
	} {
		got := checkSelfInvocation(&harness.NormalizedToolCall{ToolName: tc.tool, Command: tc.cmd})
		if tc.want == "" {
			if got != nil {
				t.Errorf("%q: got %+v, want no decision", tc.cmd, got)
			}
		} else if got == nil || got.Decision != tc.want {
			t.Errorf("%q: got %+v, want %s", tc.cmd, got, tc.want)
		}
	}
}
