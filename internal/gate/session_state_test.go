package gate

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/cli"
	"jev-guard/pkg/session"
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

	if _, err := os.Stat(filepath.Join(stateDir, "sessions", "cx", "state.json")); err != nil {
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

func TestSessionStateUnavailableHoldsToolCall(t *testing.T) {
	testprofile.UseStateDir(t, "")
	call, cfg := toolCall(t, "cx", "turn-A")
	var stderr bytes.Buffer
	if hold := applySessionContext(call, cfg, &stderr); hold == nil || hold.Source != sourceSessionReadError {
		t.Fatalf("expected the session-read hold, got %+v", hold)
	}
	if !strings.Contains(stderr.String(), "OS account home") {
		t.Fatalf("expected an account home diagnostic, got %q", stderr.String())
	}
}

// ingestFails runs ingest with args and stdin and requires it to fail.
func ingestFails(t *testing.T, stdin string, args ...string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	runner := cli.NewRunner(&stdout, &stderr, func() bool { return false })
	runner.Stdin = strings.NewReader(stdin)
	if _, code := runner.EvaluateArgs(append([]string{"ingest"}, args...)); code == 0 {
		t.Fatalf("ingest %v with stdin %q succeeded; want failure", args, stdin)
	}
}

// requireNoPositiveIntent checks that the session keeps no prompt or turn, and that the
// gate sees no intent for a call in the turn that was recorded.
func requireNoPositiveIntent(t *testing.T, sessionID, turn string) {
	t.Helper()
	state, err := session.LoadSession(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if state != nil && (state.Prompt != "" || state.TurnID != 0 || state.TurnKey != "") {
		t.Fatalf("stale intent kept after a failed ingest: %+v", state)
	}
	call, cfg := toolCall(t, sessionID, turn)
	if hold := applySessionContext(call, cfg, io.Discard); hold != nil {
		t.Fatalf("unexpected hold: %+v", hold)
	}
	if call.UserIntent != "" {
		t.Fatalf("gate still approves with stale intent %q", call.UserIntent)
	}
}

// A failed or empty ingest for a known session clears the previous prompt, so approval
// intent from an earlier prompt never carries over to the next one.
func TestFailedIngestClearsStaleIntentForKnownSession(t *testing.T) {
	for name, tc := range map[string]struct {
		session, stdin string
		args           []string
	}{
		"empty prompt flag":          {"cx", "", []string{"-s", "cx", "--prompt", ""}},
		"flag session, empty stdin":  {"cx", "", []string{"-s", "cx"}},
		"flag session, invalid JSON": {"cx", "{not json", []string{"--session", "cx"}},
		"payload session, no prompt": {"cx", `{"session_id":"cx","turn_id":"turn-A"}`, nil},
		"payload session, blank":     {"cx", `{"session_id":"cx","turn_id":"turn-A","prompt":"   "}`, nil},
		"payload without session ID": {"default", `{"turn_id":"turn-A","prompt":""}`, nil},
		"hashed session ID":          {"Session-CX", `{"session_id":"Session-CX","turn_id":"turn-A"}`, nil},
		"flag wins over payload":     {"cx", `{"session_id":"other","turn_id":"turn-A"}`, []string{"-s", "cx"}},
	} {
		t.Run(name, func(t *testing.T) {
			testprofile.UseStateDir(t, t.TempDir())
			ingest(t, `{"session_id":`+jsonString(tc.session)+`,"turn_id":"turn-A","prompt":"delete the build folder"}`)
			ingestFails(t, tc.stdin, tc.args...)
			requireNoPositiveIntent(t, tc.session, "turn-A")
		})
	}
}

// Without a known session ID (stdin that is not JSON and no -s flag), a failed ingest
// changes nothing, not even the default session.
func TestFailedIngestWithoutKnownSessionChangesNothing(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ingest(t, `{"session_id":"default","turn_id":"turn-A","prompt":"delete the build folder"}`)
	before, err := os.ReadFile(session.SessionFilePath("default"))
	if err != nil {
		t.Fatal(err)
	}
	ingestFails(t, "{not json")
	after, err := os.ReadFile(session.SessionFilePath("default"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("session changed by an ingest that named no session:\nbefore %s\nafter  %s", before, after)
	}
}

// A failed ingest clears only positive intent: an abort still holds, a taint still
// reaches the judge, and an unreadable session file is left as it is, so the gate keeps
// failing closed for it.
func TestFailedIngestPreservesSafetyState(t *testing.T) {
	t.Run("aborted", func(t *testing.T) {
		testprofile.UseStateDir(t, t.TempDir())
		ingest(t, `{"session_id":"cx","turn_id":"turn-A","prompt":"stop"}`)
		ingestFails(t, `{"session_id":"cx","turn_id":"turn-B"}`)
		call, cfg := toolCall(t, "cx", "turn-B")
		if hold := applySessionContext(call, cfg, io.Discard); hold == nil || hold.Source != sourceSessionAborted {
			t.Fatalf("abort lost after a failed ingest: %+v", hold)
		}
	})
	t.Run("tainted", func(t *testing.T) {
		testprofile.UseStateDir(t, t.TempDir())
		ingest(t, `{"session_id":"cx","turn_id":"turn-A","prompt":"delete the build folder"}`)
		if err := session.MarkTainted("cx", "WebFetch", time.Now()); err != nil {
			t.Fatal(err)
		}
		ingestFails(t, `{"session_id":"cx","turn_id":"turn-A"}`)
		requireNoPositiveIntent(t, "cx", "turn-A")
		call, cfg := toolCall(t, "cx", "turn-A")
		applySessionContext(call, cfg, io.Discard)
		if call.Taint == nil || call.Taint.ToolName != "WebFetch" {
			t.Fatalf("taint lost after a failed ingest: %+v", call.Taint)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		testprofile.UseStateDir(t, t.TempDir())
		if err := os.MkdirAll(session.SessionDirPath("cx"), 0o700); err != nil {
			t.Fatal(err)
		}
		corrupt := []byte("{not json")
		if err := os.WriteFile(session.SessionFilePath("cx"), corrupt, 0o600); err != nil {
			t.Fatal(err)
		}
		ingestFails(t, `{"session_id":"cx","turn_id":"turn-A"}`)
		if got, err := os.ReadFile(session.SessionFilePath("cx")); err != nil || !bytes.Equal(got, corrupt) {
			t.Fatalf("unreadable session file changed: %q, %v", got, err)
		}
		call, cfg := toolCall(t, "cx", "turn-A")
		if hold := applySessionContext(call, cfg, io.Discard); hold == nil || hold.Source != sourceSessionReadError {
			t.Fatalf("expected the read-error hold, got %+v", hold)
		}
	})
}
