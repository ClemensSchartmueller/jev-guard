package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"jev-guard/internal/testprofile"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jev-guard/pkg/session"
)

func TestDefaultVersionMatchesNPMPackage(t *testing.T) {
	t.Parallel()
	manifest, err := os.ReadFile(filepath.Join("..", "..", "npm", "jev-guard", "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifest, &pkg); err != nil {
		t.Fatal(err)
	}
	if Version != pkg.Version {
		t.Fatalf("CLI default version %q differs from npm package version %q", Version, pkg.Version)
	}
}

func TestEvaluateArgs_Version(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
	}{
		{"DoubleDash", []string{"--version"}},
		{"SingleDash", []string{"-v"}},
		{"SingleDashLong", []string{"-version"}},
		{"CommandName", []string{"version"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			runner := NewRunner(&stdout, &stderr, func() bool { return true })

			action, code := runner.EvaluateArgs(tt.args)
			if action != ActionHandled {
				t.Fatalf("expected ActionHandled, got %v", action)
			}
			if code != 0 {
				t.Fatalf("expected exit code 0, got %d", code)
			}
			if !strings.Contains(stdout.String(), "jev-guard version") {
				t.Fatalf("expected output to contain 'jev-guard version', got %q", stdout.String())
			}
		})
	}
}

func TestEvaluateArgs_Help(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
	}{
		{"DoubleDash", []string{"--help"}},
		{"SingleDash", []string{"-h"}},
		{"SingleDashLong", []string{"-help"}},
		{"CommandName", []string{"help"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			runner := NewRunner(&stdout, &stderr, func() bool { return false })

			action, code := runner.EvaluateArgs(tt.args)
			if action != ActionHandled {
				t.Fatalf("expected ActionHandled, got %v", action)
			}
			if code != 0 {
				t.Fatalf("expected exit code 0, got %d", code)
			}
			if !strings.Contains(stdout.String(), "Usage:") {
				t.Fatalf("expected output to contain 'Usage:', got %q", stdout.String())
			}
		})
	}
}

func TestEvaluateArgs_UnknownArg(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	action, code := runner.EvaluateArgs([]string{"--invalid-flag"})
	if action != ActionHandled {
		t.Fatalf("expected ActionHandled, got %v", action)
	}
	if code != 1 {
		t.Fatalf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(stderr.String(), "unrecognized flag") {
		t.Fatalf("expected stderr to contain 'unrecognized flag', got %q", stderr.String())
	}
}

func TestEvaluateArgs_TerminalNoArgs(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return true })

	action, code := runner.EvaluateArgs([]string{})
	if action != ActionHandled {
		t.Fatalf("expected ActionHandled, got %v", action)
	}
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d", code)
	}
	if !strings.Contains(stdout.String(), "Notice:") {
		t.Fatalf("expected output to contain terminal Notice, got %q", stdout.String())
	}
}

func TestEvaluateArgs_PipeNoArgs(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	action, code := runner.EvaluateArgs([]string{})
	if action != ActionExecuteGate {
		t.Fatalf("expected ActionExecuteGate, got %v", action)
	}
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d", code)
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("expected no stdout/stderr output for gate execution, got out=%q, err=%q", stdout.String(), stderr.String())
	}
}

func TestEvaluateArgs_IngestFlags(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	action, code := runner.EvaluateArgs([]string{"ingest", "--session", "test-sess", "--turn", "2", "--prompt", "Delete build artifacts"})
	if action != ActionHandled {
		t.Fatalf("expected ActionHandled, got %v", action)
	}
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d, stderr: %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("expected stdout to be empty to prevent prompt pollution, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "Session intent recorded") {
		t.Errorf("expected stderr to mention session intent recorded, got %q", stderr.String())
	}
}

func TestEvaluateArgs_IngestEqualsSyntax(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	action, code := runner.EvaluateArgs([]string{"ingest", "--session=equals-sess", "--turn=3", "--prompt=Clean up cache directory"})
	if action != ActionHandled {
		t.Fatalf("expected ActionHandled, got %v", action)
	}
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d, stderr: %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("expected stdout to be empty to prevent prompt pollution, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "equals-sess") || !strings.Contains(stderr.String(), "turn: 3") {
		t.Errorf("expected stderr to mention equals-sess and turn 3, got %q", stderr.String())
	}
}

func TestEvaluateArgs_IngestStdin(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	runner.Stdin = strings.NewReader(`{"session_id": "piped-sess", "turn_id": 1, "prompt": "Compile app"}`)

	action, code := runner.EvaluateArgs([]string{"ingest"})
	if action != ActionHandled {
		t.Fatalf("expected ActionHandled, got %v", action)
	}
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d, stderr: %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("expected stdout to be empty to prevent prompt pollution, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "piped-sess") {
		t.Errorf("expected stderr to mention piped-sess, got %q", stderr.String())
	}
}

func TestEvaluateArgs_IngestAbort(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	action, code := runner.EvaluateArgs([]string{"ingest", "--session", "abort-sess", "--prompt", "Stop! Cancel all operations"})
	if action != ActionHandled {
		t.Fatalf("expected ActionHandled, got %v", action)
	}
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d, stderr: %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("expected stdout to be empty to prevent prompt pollution, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "Abort signal recorded") {
		t.Errorf("expected abort signal notice in stderr, got %q", stderr.String())
	}
}

func TestEvaluateArgs_IngestTerminalWithoutPrompt(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return true }) // interactive terminal

	action, code := runner.EvaluateArgs([]string{"ingest"})
	if action != ActionHandled {
		t.Fatalf("expected ActionHandled, got %v", action)
	}
	if code != 1 {
		t.Fatalf("expected exit code 1, got %d", code)
	}
	if !strings.Contains(stderr.String(), "requires a non-empty prompt") {
		t.Errorf("expected error message about non-empty prompt, got %q", stderr.String())
	}
}

func TestEvaluateArgs_ClearIntent(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	// First ingest
	_, _ = runner.EvaluateArgs([]string{"ingest", "--session", "to-clear", "--prompt", "Test"})
	stdout.Reset()

	// Clear specific
	action, code := runner.EvaluateArgs([]string{"clear-intent", "--session", "to-clear"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("expected ActionHandled with code 0, got %v, %d", action, code)
	}
	if !strings.Contains(stdout.String(), "Session intent cleared") {
		t.Errorf("expected clear output, got %q", stdout.String())
	}
}

func TestEvaluateArgs_ClearIntentEqualsSyntax(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	// First ingest
	_, _ = runner.EvaluateArgs([]string{"ingest", "--session=to-clear-eq", "--prompt=Test"})
	stdout.Reset()

	// Clear specific using equals syntax
	action, code := runner.EvaluateArgs([]string{"clear-intent", "--session=to-clear-eq"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("expected ActionHandled with code 0, got %v, %d", action, code)
	}
	if !strings.Contains(stdout.String(), "Session intent cleared for session 'to-clear-eq'") {
		t.Errorf("expected clear output for to-clear-eq, got %q", stdout.String())
	}
}

func TestEvaluateArgs_CacheClearAlias(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	action, code := runner.EvaluateArgs([]string{"cache", "clear", "--all"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("expected ActionHandled with code 0, got %v, %d", action, code)
	}
	if !strings.Contains(stdout.String(), "cleared") {
		t.Errorf("expected clear output, got %q", stdout.String())
	}
}

func TestEvaluateArgs_CacheNoArgs(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	action, code := runner.EvaluateArgs([]string{"cache"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("expected ActionHandled with code 0, got %v, %d", action, code)
	}
	if !strings.Contains(stdout.String(), "jev-guard status:") {
		t.Errorf("expected status output, got %q", stdout.String())
	}
}

func TestEvaluateArgs_CacheStatus(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	action, code := runner.EvaluateArgs([]string{"cache", "status"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("expected ActionHandled with code 0, got %v, %d", action, code)
	}
	if !strings.Contains(stdout.String(), "jev-guard status:") {
		t.Errorf("expected status output, got %q", stdout.String())
	}
}

func TestEvaluateArgs_CacheUnknown(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	action, code := runner.EvaluateArgs([]string{"cache", "invalid"})
	if action != ActionHandled || code != 1 {
		t.Fatalf("expected ActionHandled with code 1, got %v, %d", action, code)
	}
	if !strings.Contains(stderr.String(), "unrecognized flag or command") {
		t.Errorf("expected error output, got %q", stderr.String())
	}
}

func TestEvaluateArgs_Status(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })

	// Ingest one session
	_, _ = runner.EvaluateArgs([]string{"ingest", "--session", "status-sess", "--prompt", "Working on tests"})
	stdout.Reset()

	action, code := runner.EvaluateArgs([]string{"status"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("expected ActionHandled with code 0, got %v, %d", action, code)
	}
	if !strings.Contains(stdout.String(), "status-sess") {
		t.Errorf("expected status output to list status-sess, got %q", stdout.String())
	}
}

func TestEvaluateArgs_StatusReportsUnreadableSessions(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	if err := os.MkdirAll(session.GetSessionsDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := session.SaveSession(&session.SessionState{SessionID: "ok", Prompt: "Working", UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	badPath := session.SessionFilePath("bad")
	if err := os.MkdirAll(filepath.Dir(badPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	action, code := runner.EvaluateArgs([]string{"status"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("expected ActionHandled with code 0, got %v, %d (stderr %q)", action, code, stderr.String())
	}

	lines := strings.Split(stdout.String(), "\n")
	hasLine := func(want string) bool {
		for _, line := range lines {
			if line == want {
				return true
			}
		}
		return false
	}
	if !hasLine("  Active Sessions:    1") {
		t.Errorf("expected exact line %q, got %q", "  Active Sessions:    1", stdout.String())
	}
	if !hasLine("  Unreadable Sessions: 1 (tool calls in these sessions are held)") {
		t.Errorf("expected unreadable count line, got %q", stdout.String())
	}
	foundBad := false
	for _, line := range lines {
		if strings.HasPrefix(line, "  - [bad/state.json] Status: Unreadable, Error: ") {
			foundBad = true
		}
	}
	if !foundBad {
		t.Errorf("expected a per-file unreadable line for bad.json, got %q", stdout.String())
	}
	if _, err := os.Stat(badPath); err != nil {
		t.Fatalf("status must not remove unreadable session file: %v", err)
	}
}

func TestHandleDoctorUsesHomeSeam(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	fakeHome := t.TempDir()
	called := false
	originalHome := userHomeDir
	userHomeDir = func() (string, error) {
		called = true
		return fakeHome, nil
	}
	t.Cleanup(func() { userHomeDir = originalHome })

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	action, _ := runner.EvaluateArgs([]string{"doctor", "--offline"})
	if action != ActionHandled {
		t.Fatalf("expected ActionHandled, got %v (stderr %q)", action, stderr.String())
	}
	if !called {
		t.Fatal("doctor did not use the userHomeDir seam")
	}
}

func newStdinRunner(stdin string) (*Runner, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	runner.Stdin = strings.NewReader(stdin)
	return runner, &stdout, &stderr
}

func TestEndTurn_ClearsOnlyNamedSession(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	for _, id := range []string{"a", "b"} {
		if err := session.SaveSession(&session.SessionState{SessionID: id, Prompt: "do it"}); err != nil {
			t.Fatal(err)
		}
	}
	runner, stdout, _ := newStdinRunner(`{"session_id":"a","hook_event_name":"Stop"}`)
	action, code := runner.EvaluateArgs([]string{"end-turn"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("got %v, %d", action, code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout must be empty, got %q", stdout.String())
	}
	if s, _ := session.LoadSession("a"); s != nil {
		t.Fatal("session a should be cleared")
	}
	if s, _ := session.LoadSession("b"); s == nil {
		t.Fatal("session b must survive")
	}
}

func TestEndTurn_ExplicitSessionFlagKeepsAbort(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	_ = session.SaveSession(&session.SessionState{SessionID: "x", Prompt: "stop"})
	_ = session.SaveSession(&session.SessionState{SessionID: "y", Prompt: "keep"})
	runner, stdout, _ := newStdinRunner("")
	if _, code := runner.EvaluateArgs([]string{"end-turn", "--session", "x"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout must be empty, got %q", stdout.String())
	}
	if s, _ := session.LoadSession("x"); s == nil || !s.Aborted {
		t.Fatal("aborted session x must survive end-turn")
	}
	if s, _ := session.LoadSession("y"); s == nil {
		t.Fatal("session y must survive")
	}

	_ = session.SaveSession(&session.SessionState{SessionID: "z", Prompt: "do it"})
	runner, _, _ = newStdinRunner("")
	if _, code := runner.EvaluateArgs([]string{"end-turn", "--session", "z"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if s, _ := session.LoadSession("z"); s != nil {
		t.Fatal("non-aborted session z should be cleared")
	}
}

func TestEndTurn_PayloadWithoutSessionIDUsesDefault(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	_ = session.SaveSession(&session.SessionState{SessionID: "default", Prompt: "p"})
	_ = session.SaveSession(&session.SessionState{SessionID: "other", Prompt: "p"})
	runner, stdout, _ := newStdinRunner(`{"hook_event_name":"Stop"}`)
	action, code := runner.EvaluateArgs([]string{"end-turn"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("got %v, %d", action, code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout must be empty, got %q", stdout.String())
	}
	if s, _ := session.LoadSession("default"); s != nil {
		t.Fatal("session default should be cleared")
	}
	if s, _ := session.LoadSession("other"); s == nil {
		t.Fatal("session other must survive")
	}
}

// neverClosedStdinRunner returns a runner whose stdin never delivers data or
// EOF, with a short read timeout restored after the test.
func neverClosedStdinRunner(t *testing.T) (*Runner, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	testprofile.UseStateDir(t, t.TempDir())
	oldTimeout := stdinReadTimeout
	stdinReadTimeout = 50 * time.Millisecond
	t.Cleanup(func() { stdinReadTimeout = oldTimeout })
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	runner.Stdin = pr
	return runner, &stdout, &stderr
}

func TestEndTurn_NeverClosedStdinDoesNotHang(t *testing.T) {
	runner, _, _ := neverClosedStdinRunner(t)
	_ = session.SaveSession(&session.SessionState{SessionID: "default", Prompt: "p"})
	done := make(chan int, 1)
	go func() {
		_, code := runner.EvaluateArgs([]string{"end-turn"})
		done <- code
	}()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hung")
	}
	if s, _ := session.LoadSession("default"); s == nil {
		t.Fatal("session default must survive when stdin times out")
	}
}

func TestClearIntent_NeverClosedStdinDoesNotHang(t *testing.T) {
	runner, _, stderr := neverClosedStdinRunner(t)
	done := make(chan int, 1)
	go func() {
		_, code := runner.EvaluateArgs([]string{"clear-intent"})
		done <- code
	}()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if !strings.Contains(stderr.String(), "--all") {
			t.Fatalf("expected --all usage on stderr, got %q", stderr.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hung")
	}
}

func TestEndTurn_EmptyStdinIsNoOp(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	_ = session.SaveSession(&session.SessionState{SessionID: "keep", Prompt: "p"})
	_ = session.SaveSession(&session.SessionState{SessionID: "default", Prompt: "p"})
	for _, in := range []string{"", "  \n", "not json"} {
		runner, stdout, _ := newStdinRunner(in)
		action, code := runner.EvaluateArgs([]string{"end-turn"})
		if action != ActionHandled || code != 0 {
			t.Fatalf("input %q: got %v, %d", in, action, code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout must be empty, got %q", stdout.String())
		}
	}
	for _, id := range []string{"keep", "default"} {
		if s, _ := session.LoadSession(id); s == nil {
			t.Fatalf("session %s must survive a no-op end-turn", id)
		}
	}
}

func TestClearIntent_NoFlagsDoesNotClearAll(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	_ = session.SaveSession(&session.SessionState{SessionID: "s1", Prompt: "p"})
	runner, stdout, stderr := newStdinRunner("")
	_, code := runner.EvaluateArgs([]string{"clear-intent"})
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "--all") {
		t.Fatalf("expected usage on stderr only, stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	runner, _, _ = newStdinRunner("")
	if _, code := runner.EvaluateArgs([]string{"cache", "clear"}); code != 1 {
		t.Fatalf("cache clear without flags: expected exit 1, got %d", code)
	}
	if s, _ := session.LoadSession("s1"); s == nil {
		t.Fatal("session must survive clear-intent without flags")
	}
	runner, _, _ = newStdinRunner("")
	if _, code := runner.EvaluateArgs([]string{"clear-intent", "--all"}); code != 0 {
		t.Fatalf("--all: exit %d", code)
	}
	if s, _ := session.LoadSession("s1"); s != nil {
		t.Fatal("--all should clear everything")
	}
}

func TestLegacySessionFilesAreIgnoredAndCleared(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	const legacyHash = "06d90109c8cce34ec0c776950465421e"
	dir := session.GetSessionsDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(dir, legacyHash+".json")
	if err := os.WriteFile(legacyPath, []byte(`{"session_id":"Abc","aborted":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	legacyMarker := legacyPath + ".taint.1"
	if err := os.WriteFile(legacyMarker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"Abc", legacyHash} {
		if state, err := session.LoadSession(id); state != nil || err != nil {
			t.Errorf("LoadSession(%q) = %+v, %v, want no state", id, state, err)
		}
	}
	runner, stdout, stderr := newStdinRunner("")
	if _, code := runner.EvaluateArgs([]string{"status"}); code != 0 || !strings.Contains(stdout.String(), "Active Sessions:    0") {
		t.Errorf("status reported legacy state, exit=%d, stdout=%q, stderr=%q", code, stdout.String(), stderr.String())
	}
	if err := session.SaveSession(&session.SessionState{SessionID: legacyHash, Prompt: "current prompt"}); err != nil {
		t.Fatal(err)
	}
	if state, err := session.LoadSession(legacyHash); err != nil || state == nil || state.Prompt != "current prompt" || state.Aborted || state.Tainted {
		t.Errorf("the current session did not round-trip: %+v, %v", state, err)
	}
	if _, code := runner.EvaluateArgs([]string{"clear-intent", "--all"}); code != 0 {
		t.Fatalf("clear-intent --all: exit=%d, stderr=%q", code, stderr.String())
	}
	for _, path := range []string{legacyPath, legacyMarker} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("legacy file survived clear-intent --all: %s (%v)", path, err)
		}
	}
}

func TestEndTurn_UnreadableSessionIsKept(t *testing.T) {
	cases := map[string]func(t *testing.T, path string){
		"corrupt json": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			testprofile.UseStateDir(t, t.TempDir())
			if err := os.MkdirAll(session.GetSessionsDir(), 0700); err != nil {
				t.Fatal(err)
			}
			const id = "u1"
			path := session.SessionFilePath(id)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			setup(t, path)

			runner, stdout, stderr := newStdinRunner("")
			action, code := runner.EvaluateArgs([]string{"end-turn", "--session", id})
			if action != ActionHandled || code != 0 {
				t.Fatalf("got %v, %d; want ActionHandled, 0", action, code)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout must be empty, got %q", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Fatal("expected stderr diagnostic")
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("session path should still exist: %v", err)
			}
		})
	}
}

func TestEvaluateArgs_EvalAndExplainDelegate(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	var calls []string
	runner.Eval = func(args []string, _ io.Reader, _, _ io.Writer) int {
		calls = append(calls, "eval "+strings.Join(args, " "))
		return 3
	}
	runner.Explain = func(args []string, _ io.Reader, _, _ io.Writer) int {
		calls = append(calls, "explain "+strings.Join(args, " "))
		return 4
	}
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"eval", "--cmd", "ls"}, 3},
		{[]string{"explain", "--cmd", "ls"}, 4},
	} {
		if action, code := runner.EvaluateArgs(tc.args); action != ActionHandled || code != tc.code {
			t.Fatalf("%v: action=%v code=%d", tc.args, action, code)
		}
	}
	if got := strings.Join(calls, "|"); got != "eval --cmd ls|explain --cmd ls" {
		t.Fatalf("calls = %q", got)
	}

	runner.Explain = nil
	if action, code := runner.EvaluateArgs([]string{"explain"}); action != ActionHandled || code != 1 {
		t.Fatalf("explain without implementation: action=%v code=%d", action, code)
	}
}

func TestIngestCodexStringTurnID(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	runner.Stdin = strings.NewReader(`{"session_id":"codex-s","turn_id":"turn-abc","hook_event_name":"UserPromptSubmit","prompt":"Delete the build folder","cwd":"/w","model":"gpt","permission_mode":"default","transcript_path":null}`)

	action, code := runner.EvaluateArgs([]string{"ingest"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("ingest failed: action=%v code=%d stderr=%q", action, code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("ingest must not write to stdout (Codex injects it into context), got %q", stdout.String())
	}
	state, err := session.LoadSession("codex-s")
	if err != nil || state == nil {
		t.Fatalf("session not stored: %v", err)
	}
	if state.TurnKey != "turn-abc" || state.TurnID != 0 || state.Prompt != "Delete the build folder" {
		t.Fatalf("unexpected state: %+v", state)
	}
	if !strings.Contains(stderr.String(), "(turn: turn-abc)") {
		t.Fatalf("expected stderr to contain turn key, got %q", stderr.String())
	}
}

func TestIngestTurnKeyFlag(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	_, code := runner.EvaluateArgs([]string{"ingest", "--session", "s", "--turn-key", "k1", "--prompt", "build it"})
	if code != 0 {
		t.Fatalf("code %d: %s", code, stderr.String())
	}
	state, _ := session.LoadSession("s")
	if state == nil || state.TurnKey != "k1" {
		t.Fatalf("turn key not stored: %+v", state)
	}
}

func TestIngestClaudeNumericPayloadUnchanged(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	runner.Stdin = strings.NewReader(`{"session_id":"claude-s","prompt":"hello there","turn_id":5}`)
	_, code := runner.EvaluateArgs([]string{"ingest"})
	if code != 0 {
		t.Fatalf("code %d: %s", code, stderr.String())
	}
	state, _ := session.LoadSession("claude-s")
	if state == nil || state.TurnID != 5 || state.TurnKey != "" {
		t.Fatalf("unexpected state: %+v", state)
	}
}

func TestEndTurnCodexPayloadPrintsNothing(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	if err := session.SaveSession(&session.SessionState{SessionID: "codex-s", TurnKey: "t1", Prompt: "do it"}); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	runner.Stdin = strings.NewReader(`{"session_id":"codex-s","turn_id":"t1","hook_event_name":"Stop","stop_hook_active":false}`)
	_, code := runner.EvaluateArgs([]string{"end-turn"})
	if code != 0 || stdout.Len() != 0 {
		t.Fatalf("end-turn code=%d stdout=%q", code, stdout.String())
	}
	if state, _ := session.LoadSession("codex-s"); state != nil {
		t.Fatalf("session should be cleared: %+v", state)
	}
}

func TestEndTurn_SweepsAbandonedSessionFiles(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	_ = session.SaveSession(&session.SessionState{SessionID: "cur", Prompt: "p"})
	dir := session.GetSessionsDir()
	old := time.Now().Add(-30 * 24 * time.Hour)
	abandoned := []string{"gone.json.lock", "gone.json.taint.1", "gone.json.abort.2"}
	for _, name := range abandoned {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	runner, _, _ := newStdinRunner("")
	if _, code := runner.EvaluateArgs([]string{"end-turn", "--session", "cur"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, name := range abandoned {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s not swept: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "cur", "session.lock")); err != nil {
		t.Errorf("active session lock removed: %v", err)
	}
}
