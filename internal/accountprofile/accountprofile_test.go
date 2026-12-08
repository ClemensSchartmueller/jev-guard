package accountprofile

import (
	"fmt"
	"strings"
	"testing"
)

func TestForbidForTestingMakesHomeDirPanic(t *testing.T) {
	// Before the guard, HomeDir only looks up the account; it opens no files.
	_ = HomeDir()

	ForbidForTesting()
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
