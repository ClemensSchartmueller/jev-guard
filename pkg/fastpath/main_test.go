package fastpath

import (
	"errors"
	"os"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
)

// errHomeNotStubbed is returned by the default userHomeDir seam in tests.
var errHomeNotStubbed = errors.New("userHomeDir not stubbed for this test")

// TestMain clears XDG_CONFIG_HOME so NewFilter never derives sensitive
// patterns from the host environment. Tests that need it use t.Setenv.
//
// It also replaces the userHomeDir seam with one that fails, so the Claude
// tool-result matcher never resolves the real user home. Tests that exercise
// it install a temp profile through setupToolResultEnv. testprofile.Run makes
// config's account-backed loaders fail fast, as in every package that links
// pkg/config.
//
// It also disables the 250ms anti-tampering wall-clock deadline by default, as
// internal/gate's TestMain does, so parallel tests do not flake under CI CPU
// contention while the deterministic work budgets stay active. Tests that exercise
// deadline expiry inject one explicitly (useRealAntiTamperingDeadline, or an
// expired deadline through SetAntiTamperingDeadlineForTesting).
func TestMain(m *testing.M) {
	os.Exit(testprofile.Run(m, func(string) {
		os.Unsetenv("XDG_CONFIG_HOME")
		userHomeDir = func() (string, error) { return "", errHomeNotStubbed }
		SetAntiTamperingDeadlineForTesting(time.Time{})
	}))
}

// useRealAntiTamperingDeadline restores the production per-call deadline for one
// test. The deadline is a package variable, so the test must not run in parallel.
func useRealAntiTamperingDeadline(t *testing.T) {
	t.Helper()
	old := newAntiTamperingDeadline
	newAntiTamperingDeadline = func() time.Time { return time.Now().Add(antiTamperingReadBudget) }
	t.Cleanup(func() { newAntiTamperingDeadline = old })
}
