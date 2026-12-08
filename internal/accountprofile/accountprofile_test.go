package accountprofile

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestStateDirUsesAccountHome(t *testing.T) {
	home := HomeDir()
	if home == "" {
		t.Skip("test requires an OS account home")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("JEV_GUARD_HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	if got, want := StateDir(), filepath.Join(home, ".jevguard"); got != want {
		t.Fatalf("StateDir = %q, want %q", got, want)
	}
}

func TestHomeDirIgnoresEnvironment(t *testing.T) {
	decoy := t.TempDir()
	t.Setenv("HOME", decoy)
	t.Setenv("USER", "jevguard-test")
	t.Setenv("USERPROFILE", decoy)
	if got := HomeDir(); got == decoy {
		t.Fatalf("HomeDir accepted an environment-provided home: %q", got)
	}
}

func TestStateDirForUnavailableHome(t *testing.T) {
	if got := stateDirForHome(""); got != "" {
		t.Fatalf("state directory for unavailable home = %q, want empty", got)
	}
}

func TestForbidForTestingMakesHomeDirPanic(t *testing.T) {
	// Before the guard, HomeDir only looks up the account; it opens no files.
	_ = HomeDir()

	ForbidForTesting()
	t.Cleanup(func() { forbidden.Store(false) })
	defer func() {
		message := fmt.Sprint(recover())
		if !strings.Contains(message, "accountprofile.TestForbidForTestingMakesHomeDirPanic") {
			t.Fatalf("expected the panic to name the caller, got %q", message)
		}
	}()
	HomeDir()
}

// The state directory seam is in-process only: environment overrides never move it,
// and a test that sets it gets it back without touching the account profile.
func TestStateDirForTestingOverridesAndRestores(t *testing.T) {
	t.Setenv("JEV_GUARD_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	outer := t.TempDir()
	restoreOuter := SetStateDirForTesting(outer)
	inner := t.TempDir()
	restoreInner := SetStateDirForTesting(inner)
	if got := StateDir(); got != inner {
		t.Fatalf("StateDir = %q, want %q", got, inner)
	}
	restoreInner()
	if got := StateDir(); got != outer {
		t.Fatalf("StateDir after restore = %q, want %q", got, outer)
	}
	restoreOuter()
}
