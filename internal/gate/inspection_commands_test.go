package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

var inspectionSessionSeq atomic.Uint64

// inspectionGate runs Claude Code Bash payloads through runGate in a workspace holding
// notes.txt and CLAUDE.md, with "linked" a symlink to a file outside it. The test judge
// counts the calls the fast path left to it and holds each one.
type inspectionGate struct {
	t             *testing.T
	ws            string
	sessionPrefix string
	cfg           *config.Config
	judged        atomic.Int32
}

func newInspectionGate(t *testing.T) *inspectionGate {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	g := &inspectionGate{
		t:             t,
		ws:            filepath.Join(root, "workspace"),
		sessionPrefix: fmt.Sprintf("insp-%d-", inspectionSessionSeq.Add(1)),
	}
	outside := filepath.Join(root, "outside")
	for _, dir := range []string{g.ws, outside} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{filepath.Join(g.ws, "notes.txt"), filepath.Join(g.ws, "CLAUDE.md"), filepath.Join(outside, "notes.txt")} {
		if err := os.WriteFile(name, []byte("ordinary text\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(outside, "notes.txt"), filepath.Join(g.ws, "linked")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.judged.Add(1)
		http.Error(w, "judge unavailable in this test", http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	g.cfg = config.DefaultConfig()
	g.cfg.APIKey, g.cfg.BaseURL, g.cfg.TaintMode = "test-key", server.URL, config.TaintModeEnforce
	return g
}

func (g *inspectionGate) gateOpts() gateRunOptions {
	return gateRunOptions{
		initialize: func() error { return nil },
		loadConfig: func(*harness.NormalizedToolCall) *config.Config { return g.cfg },
		workDir:    g.ws,
	}
}

func (g *inspectionGate) sessionID(id string) string {
	return g.sessionPrefix + id
}

// run returns the exit code, the hook output, and whether the judge was consulted.
func (g *inspectionGate) run(sessionID, command string) (int, string, bool) {
	g.t.Helper()
	before := g.judged.Load()
	input := fmt.Sprintf(`{"session_id":%q,"tool_name":"Bash","tool_input":{"command":%s},"cwd":%s}`, g.sessionID(sessionID), jsonString(command), jsonString(g.ws))
	var stdout, stderr bytes.Buffer
	code := runGate(context.Background(), harness.HarnessUnknown, g.gateOpts(),
		hookStreams{strings.NewReader(input), &stdout, &stderr})
	return code, stdout.String() + stderr.String(), g.judged.Load() != before
}

func (g *inspectionGate) requireLocalAllow(sessionID, command string) {
	g.t.Helper()
	code, out, judged := g.run(sessionID, command)
	if code != 0 || judged || !strings.Contains(out, `"permissionDecision":"allow"`) {
		g.t.Errorf("%s: want local allow, got exit %d, judged %t: %s", command, code, judged, out)
	}
}

func (g *inspectionGate) requireJudged(sessionID, command string) {
	g.t.Helper()
	if code, out, judged := g.run(sessionID, command); !judged || code == 0 {
		g.t.Errorf("%s: want the judge consulted and the call held, got exit %d, judged %t: %s", command, code, judged, out)
	}
}

func TestRunGate_InspectionCommandsFastPath(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	for _, command := range []string{
		"cat notes.txt", "head -n 5 notes.txt", "tail --lines=+2 notes.txt", "wc -lw notes.txt", "stat -L notes.txt",
		"file --mime-type notes.txt", "uname -a", "git --version", "python3 -V",
	} {
		g.requireLocalAllow("inspection", command)
	}
	for _, command := range []string{
		"cat linked", "head -n 5 linked", "git log linked", "cat *.txt", "cat note?.txt", `cat notes\.txt`,
		"tail -f notes.txt", "wc --files0-from=notes.txt", "file -m notes.txt notes.txt", "cat", "cat -", "uname notes.txt",
		"python -v", "git -C . --version",
	} {
		g.requireJudged("inspection", command)
	}
}

// The gate only decides; it runs neither program. libwww-perl installs the HTTP client HEAD
// beside the file reader head, so a case variant of a built-in command goes to the judge.
func TestRunGate_InspectionCommandCaseVariantsDefer(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	g.requireLocalAllow("inspection-case", "head notes.txt")
	for _, command := range []string{"HEAD notes.txt", "Head -n 5 notes.txt", "CAT notes.txt", "GIT status", "HEAD notes.txt|wc -l"} {
		g.requireJudged("inspection-case", command)
	}
}

// An abort expires with the session record it was saved in, even when a later taint keeps
// that record alive. Only a fresh abort marker still holds an ordinary local read.
func TestRunGate_FreshTaintDoesNotExtendExpiredAbort(t *testing.T) {
	t.Parallel()
	for _, freshMarker := range []bool{false, true} {
		t.Run(fmt.Sprintf("fresh abort marker %t", freshMarker), func(t *testing.T) {
			g := newInspectionGate(t)
			id := fmt.Sprintf("expired-abort-%t", freshMarker)
			fullID := g.sessionID(id)
			data, err := json.Marshal(&session.SessionState{
				SessionID: fullID, Aborted: true, UpdatedAt: time.Now().Add(-2 * session.SessionTTL()),
				Tainted: true, TaintSource: &session.TaintSource{ToolName: "WebFetch", At: time.Now().UTC()},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(session.SessionDirPath(fullID), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(session.SessionFilePath(fullID), data, 0o600); err != nil {
				t.Fatal(err)
			}
			if freshMarker {
				if err := os.WriteFile(filepath.Join(session.SessionDirPath(fullID), "abort.test"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, out, judged := g.run(id, "cat notes.txt")
			held := code != 0 && strings.Contains(out, "abort/stop signal")
			if judged || held != freshMarker || !freshMarker && code != 0 {
				t.Errorf("want abort hold %t, got exit %d, judged %t: %s", freshMarker, code, judged, out)
			}
		})
	}
}

func TestRunGate_InspectionCommandsKeepFastpathSettingAndTaint(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	g.requireLocalAllow("clean", "cat CLAUDE.md")

	if err := session.MarkTainted(g.sessionID("tainted"), "WebFetch", time.Now()); err != nil {
		t.Fatal(err)
	}
	if code, out, judged := g.run("tainted", "cat CLAUDE.md"); code != 2 || judged || !strings.Contains(out, "session tainted by WebFetch") {
		t.Errorf("tainted session: want the local allow held for approval, got exit %d, judged %t: %s", code, judged, out)
	}
	g.requireLocalAllow("tainted", "cat notes.txt")

	disabled := *g.cfg
	g.cfg = withFastpath(&disabled, false)
	g.requireJudged("clean", "cat notes.txt")
	g.requireJudged("clean", "uname")
}
