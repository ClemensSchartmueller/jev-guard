package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
)

func TestCommandsWithoutAccountHome(t *testing.T) {
	testprofile.UseStateDir(t, "")
	originalLoadConfig, originalHome := loadConfig, userHomeDir
	loadConfig = func(...string) *config.Config { return config.LoadConfigWithPaths(nil, "", "") }
	userHomeDir = func() (string, error) { return "", errors.New("harness home unavailable") }
	t.Cleanup(func() { loadConfig, userHomeDir = originalLoadConfig, originalHome })

	for _, tc := range []struct {
		name        string
		args        []string
		code        int
		out, errOut string
	}{
		{"doctor", []string{"doctor", "--offline"}, 1, "[FAIL] User config: OS account home unavailable", ""},
		{"status", []string{"status"}, 1, "", "Error reading sessions: session state unavailable: cannot resolve the OS account home"},
		{"cache status", []string{"cache", "status"}, 1, "", "Error reading sessions: session state unavailable: cannot resolve the OS account home"},
		{"help", []string{"help"}, 0, "Usage:", ""},
		{"help flag", []string{"--help"}, 0, "Usage:", ""},
		{"version", []string{"version"}, 0, "jev-guard version", ""},
		{"version flag", []string{"--version"}, 0, "jev-guard version", ""},
		{"ingest", []string{"ingest", "--prompt", "review the README"}, 1, "", "OS account home unavailable"},
		{"end-turn", []string{"end-turn", "--session", "example"}, 1, "", "OS account home unavailable"},
		{"end_turn", []string{"end_turn", "--session", "example"}, 1, "", "OS account home unavailable"},
		{"config", []string{"config", "show"}, 2, "", "OS account home unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			runner := NewRunner(&stdout, &stderr, func() bool { return false })
			runner.EnsureUserConfig = func() error { return config.ErrAccountHomeUnavailable }
			action, code := runner.EvaluateArgs(tc.args)
			if action != ActionHandled || code != tc.code ||
				!matchesStartupOutput(stdout.String(), tc.out) || !matchesStartupOutput(stderr.String(), tc.errOut) {
				t.Fatalf("action = %v, exit = %d, stdout = %q, stderr = %q", action, code, &stdout, &stderr)
			}
		})
	}
}

func matchesStartupOutput(got, want string) bool {
	if want == "" {
		return got == ""
	}
	return strings.Contains(got, want)
}

func TestHookCommandsNeverBlockOnOtherStartupErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"ingest"}, 1},
		{[]string{"end-turn"}, 1},
		{[]string{"INGEST"}, 1},
		{[]string{"eval"}, 2},
		{[]string{"cache", "clear"}, 2},
		{[]string{"doctor"}, 2},
	} {
		var stdout, stderr bytes.Buffer
		runner := NewRunner(&stdout, &stderr, func() bool { return false })
		runner.EnsureUserConfig = func() error { return errors.New("user config path is unsafe") }
		if action, code := runner.EvaluateArgs(tc.args); action != ActionHandled || code != tc.code {
			t.Errorf("%v: action = %v, exit = %d, want %d", tc.args, action, code, tc.code)
		}
	}
}
