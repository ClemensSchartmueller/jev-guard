package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

var auditSessionSeq atomic.Uint64

// runGateAudited runs one trusted Claude Code tool call through the hook
// entry point with the audit log at logPath, and returns stderr.
func runGateAudited(t *testing.T, logPath string) string {
	t.Helper()
	ws := t.TempDir()
	loadConfig := func(*harness.NormalizedToolCall) *config.Config {
		cfg := config.DefaultConfig()
		cfg.AuditLogPath = logPath
		return cfg
	}
	payload, err := json.Marshal(map[string]interface{}{
		"session_id": fmt.Sprintf("audit-test-%d", auditSessionSeq.Add(1)), "hook_event_name": "PreToolUse", "cwd": ws,
		"tool_name": "Bash", "tool_input": map[string]interface{}{"command": "ls"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	opts := gateRunOptions{
		initialize: func() error { return nil },
		loadConfig: loadConfig,
	}
	runGate(context.Background(), harness.HarnessUnknown, opts, hookStreams{bytes.NewReader(payload), &stdout, &stderr})
	return stderr.String()
}

func requireMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %#o, want %#o", path, got, want)
	}
}

func requireAuditEntries(t *testing.T, path string, want int) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "\n"); got != want {
		t.Fatalf("audit log has %d lines, want %d:\n%s", got, want, data)
	}
}

// The gate creates missing audit log directories as 0700 and the log as 0600.
func TestGateAuditLogCreatesPrivateDirectoriesAndFile(t *testing.T) {
	t.Parallel()
	shared := t.TempDir()
	if err := os.Chmod(shared, 0755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(shared, "logs", "jev", "audit.jsonl")
	if stderr := runGateAudited(t, logPath); strings.Contains(stderr, "audit") {
		t.Fatalf("unexpected audit warning: %s", stderr)
	}
	requireAuditEntries(t, logPath, 1)
	if runtime.GOOS == "windows" {
		return
	}
	requireMode(t, shared, 0755)
	requireMode(t, filepath.Join(shared, "logs"), 0700)
	requireMode(t, filepath.Join(shared, "logs", "jev"), 0700)
	requireMode(t, logPath, 0600)
}

// An existing audit log is appended to and clamped to 0600; its directory
// keeps its permissions.
func TestGateAuditLogClampsExistingFile(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	shared := t.TempDir()
	if err := os.Chmod(shared, 0755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(shared, "audit.jsonl")
	if err := os.WriteFile(logPath, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(logPath, 0666); err != nil {
		t.Fatal(err)
	}
	if stderr := runGateAudited(t, logPath); strings.Contains(stderr, "audit") {
		t.Fatalf("unexpected audit warning: %s", stderr)
	}
	requireAuditEntries(t, logPath, 2)
	requireMode(t, logPath, 0600)
	requireMode(t, shared, 0755)
}

// The gate never writes the audit log through a symlink.
func TestGateAuditLogRefusesSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(victim, logPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	stderr := runGateAudited(t, logPath)
	if !strings.Contains(stderr, "failed to write audit entry") {
		t.Fatalf("expected an audit warning, got stderr %q", stderr)
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "original\n" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
}
