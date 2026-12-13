package gate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/boundary"
	"jev-guard/pkg/config"
	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
)

func TestOversizedRotationNameDoesNotBlockUnrelatedCalls(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	checkOversizedLock(t, ws, filepath.Join(ws, strings.Repeat("a", 252)))
}

func TestOversizedRotationPathDoesNotBlockUnrelatedCalls(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	dir := ws
	// Leave room for .1 and the terminating NUL, but not .lock.
	liveLength := boundary.MaxResolvePathLength() - 3
	for liveLength-len(dir) > 250 {
		dir = filepath.Join(dir, strings.Repeat("d", 200))
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	checkOversizedLock(t, ws, filepath.Join(dir, strings.Repeat("a", liveLength-len(dir)-1)))
}

func checkOversizedLock(t *testing.T, ws, live string) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.AuditLogPath = live
	if err := os.WriteFile(cfg.AuditLogPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.AuditLogPath + ".lock"); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Skipf("filesystem did not reject long lock name: %v", err)
	}
	for _, limit := range []int64{1, -1} {
		cfg.AuditLogMaxBytes = limit
		call := &harness.NormalizedToolCall{ToolName: "Bash", Command: "ls", Cwd: ws}
		if got := traceGateEvaluation(call, cfg, true).Final; fastpath.IsTamperingDenial(got) {
			t.Fatalf("limit %d: unrelated call denied: %+v", limit, got)
		}
		for _, name := range []string{cfg.AuditLogPath, cfg.AuditLogPath + ".1"} {
			read := &harness.NormalizedToolCall{ToolName: "Read", TargetPath: name, Cwd: ws}
			if !fastpath.IsTamperingDenial(traceGateEvaluation(read, cfg, true).Final) {
				t.Fatalf("limit %d: unprotected %s", limit, name)
			}
		}
	}
}

func TestAuditFiltersRespectDistinctLinuxNames(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	logs := filepath.Join(ws, "logs")
	other := filepath.Join(ws, "Logs")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(other, 0700); errors.Is(err, os.ErrExist) {
		t.Skip("case insensitive filesystem")
	} else if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.AuditLogPath = filepath.Join(logs, "history.jsonl")
	for _, tc := range []struct {
		dir, pattern string
		deny         bool
	}{
		{logs, "history.jsonl", true}, {other, "history.jsonl", false}, {logs, "History.jsonl", false},
		{ws, "l*gs/hist?ry.jsonl", true}, {ws, "L*gs/hist?ry.jsonl", false},
	} {
		call := &harness.NormalizedToolCall{ToolName: "Grep", Cwd: ws, TargetPath: tc.dir, RawArgs: map[string]interface{}{"path": tc.dir, "glob": tc.pattern, "pattern": "text"}}
		if got := fastpath.IsTamperingDenial(traceGateEvaluation(call, cfg, true).Final); got != tc.deny {
			t.Errorf("%s in %s: deny=%t", tc.pattern, tc.dir, got)
		}
	}
}
