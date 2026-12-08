package gate

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"jev-guard/internal/testprofile"
)

// Runtime session state lives in the jev-guard directory under the OS account home,
// like the user config and trust registry. A repository or hook process that sets
// JEV_GUARD_HOME or HOME cannot move it: ingest writes, and the gate reads, the same
// session file either way.
func TestSessionStateIgnoresEnvironmentHome(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), ".jevguard")
	testprofile.UseStateDir(t, stateDir)
	decoyGuardHome := t.TempDir()
	decoyHome := t.TempDir()
	t.Setenv("JEV_GUARD_HOME", decoyGuardHome)
	t.Setenv("HOME", decoyHome)
	t.Setenv("USERPROFILE", decoyHome)

	ingest(t, `{"session_id":"cx","turn_id":"turn-A","prompt":"delete the build folder"}`)

	if _, err := os.Stat(filepath.Join(stateDir, "sessions", "cx.json")); err != nil {
		t.Fatalf("session not stored in the account state directory: %v", err)
	}
	for _, decoy := range []string{decoyGuardHome, decoyHome} {
		entries, err := os.ReadDir(decoy)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("session state written under environment override %s: %v", decoy, entries)
		}
	}

	call, cfg := toolCall(t, "cx", "turn-A")
	if hold := applySessionContext(call, cfg, io.Discard); hold != nil {
		t.Fatalf("unexpected hold: %+v", hold)
	}
	if call.UserIntent != "delete the build folder" {
		t.Fatalf("gate did not read the ingested intent from the account state directory: %q", call.UserIntent)
	}
}
