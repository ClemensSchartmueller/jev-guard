package gate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
)

func TestOversizedRotationNameDoesNotBlockUnrelatedCalls(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.AuditLogPath = filepath.Join(ws, strings.Repeat("a", 252))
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
