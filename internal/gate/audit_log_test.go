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
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

var auditSessionSeq atomic.Uint64

// runGateAudited runs one trusted Claude Code tool call through the hook
// entry point with the audit log at logPath, and returns stderr.
func runGateAudited(t *testing.T, logPath string) string {
	t.Helper()
	return runGateLogged(t, logPath, "enforcing", map[string]interface{}{
		"session_id": fmt.Sprintf("audit-test-%d", auditSessionSeq.Add(1)), "hook_event_name": "PreToolUse", "cwd": t.TempDir(),
		"tool_name": "Bash", "tool_input": map[string]interface{}{"command": "ls"},
	})
}

// runGateLogged runs payload through the hook entry point in mode with the audit
// log at logPath, and returns stderr.
func runGateLogged(t *testing.T, logPath, mode string, payload map[string]interface{}) string {
	t.Helper()
	_, stderr := runGateConfigured(t, func(cfg *config.Config) {
		cfg.AuditLogPath = logPath
		cfg.Mode = mode
	}, payload)
	return stderr
}

// runGateConfigured runs payload through the hook entry point with the
// default config changed by configure, and returns the reply and stderr.
func runGateConfigured(t *testing.T, configure func(*config.Config), payload map[string]interface{}) (stdout, stderr string) {
	t.Helper()
	loadConfig := func(*harness.NormalizedToolCall) *config.Config {
		cfg := config.DefaultConfig()
		configure(cfg)
		return cfg
	}
	opts := gateRunOptions{initialize: func() error { return nil }, loadConfig: loadConfig}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	runGate(context.Background(), harness.HarnessUnknown, opts, hookStreams{bytes.NewReader(raw), &out, &errOut})
	return out.String(), errOut.String()
}

// gateAuditEntry runs payload through the hook in mode and returns its one audit entry.
func gateAuditEntry(t *testing.T, mode string, payload map[string]interface{}) map[string]interface{} {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	if stderr := runGateLogged(t, logPath, mode, payload); strings.Contains(stderr, "audit") {
		t.Fatalf("unexpected audit warning: %s", stderr)
	}
	requireAuditEntries(t, logPath, 1)
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]interface{}
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatal(err)
	}
	return entry
}

// sensitiveCommand reads a credential file, which the fast path never allows.
const sensitiveCommand = "git diff .env"

func claudePayload(ws, command string) map[string]interface{} {
	return map[string]interface{}{
		"session_id": "entry-claude", "hook_event_name": "PreToolUse", "cwd": ws,
		"tool_name": "Bash", "tool_input": map[string]interface{}{"command": command},
	}
}

func codexPayload(ws, command string) map[string]interface{} {
	return map[string]interface{}{
		"session_id": "entry-codex", "turn_id": "turn-7", "hook_event_name": "PreToolUse", "cwd": ws,
		"tool_name": "Bash", "tool_input": map[string]interface{}{"command": command},
	}
}

func antigravityPayload(ws, command string) map[string]interface{} {
	return map[string]interface{}{
		"conversationId": "entry-antigravity", "hookEventName": "PreToolUse", "cwd": ws, "invocationNum": 3,
		"toolCall": map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": command, "Cwd": ws}},
	}
}

// Each harness's hook call records who made it, where, in which mode, and how long it took.
func TestGateAuditEntryRecordsHarnessContext(t *testing.T) {
	cases := []struct {
		name    string
		payload func(ws, command string) map[string]interface{}
		want    map[string]interface{}
	}{
		{"claude code", claudePayload, map[string]interface{}{
			"harness": "claude-code", "session_id": "entry-claude", "hook_event": "PreToolUse"}},
		{"codex", codexPayload, map[string]interface{}{
			"harness": "codex", "session_id": "entry-codex", "turn_id": "turn-7", "hook_event": "PreToolUse"}},
		{"antigravity", antigravityPayload, map[string]interface{}{
			"harness": "antigravity", "session_id": "entry-antigravity", "turn_id": "3", "hook_event": "PreToolUse"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			testprofile.UseStateDir(t, t.TempDir())
			ws := t.TempDir()
			entry := gateAuditEntry(t, "enforcing", c.payload(ws, sensitiveCommand))
			c.want["cwd"] = ws
			c.want["mode"] = "enforcing"
			for key, want := range c.want {
				if entry[key] != want {
					t.Errorf("%s = %v, want %v", key, entry[key], want)
				}
			}
			if c.want["turn_id"] == nil {
				if _, ok := entry["turn_id"]; ok {
					t.Errorf("turn_id = %v for a payload without a turn", entry["turn_id"])
				}
			}
			if ms, ok := entry["duration_ms"].(float64); !ok || ms <= 0 {
				t.Errorf("duration_ms = %v, want a positive number", entry["duration_ms"])
			}
			if entry["decision"] == "allow" {
				t.Errorf("decision = allow for a sensitive read in enforcing mode")
			}
			if _, ok := entry["original_decision"]; ok {
				t.Errorf("original_decision = %v in enforcing mode", entry["original_decision"])
			}
		})
	}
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

// In audit mode, decision is what the harness was told and original_decision is the
// verdict audit mode converted, for fast-path verdicts and for holds alike.
func TestGateAuditModeEntryRecordsOriginalDecision(t *testing.T) {
	cases := []struct {
		name     string
		command  string
		aborted  bool
		original string
		source   string
	}{
		{"fast-path verdict", sensitiveCommand, false, "", "fastpath_sensitive"},
		{"session hold", "ls", true, "force_ask", sourceSessionAborted},
		{"anti-tampering denial", escapedTamperingCommands[0], false, "deny", "fastpath_tampering"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			testprofile.UseStateDir(t, t.TempDir())
			payload := claudePayload(t.TempDir(), c.command)
			if c.aborted {
				if err := session.SaveSession(&session.SessionState{SessionID: payload["session_id"].(string), Aborted: true}); err != nil {
					t.Fatal(err)
				}
			}
			enforced := gateAuditEntry(t, "enforcing", payload)
			if c.original != "" && enforced["decision"] != c.original {
				t.Fatalf("enforcing decision = %v, want %s", enforced["decision"], c.original)
			}
			original, _ := enforced["decision"].(string)

			entry := gateAuditEntry(t, "audit", payload)
			if entry["decision"] != "allow" || entry["original_decision"] != original || original == "allow" {
				t.Errorf("decision = %v, original_decision = %v; want allow and %s", entry["decision"], entry["original_decision"], original)
			}
			if entry["source"] != c.source {
				t.Errorf("source = %v, want %s", entry["source"], c.source)
			}
			if reason, _ := entry["reason"].(string); !strings.HasPrefix(reason, "[AUDIT-MODE: "+original+"] ") {
				t.Errorf("reason = %q, want the [AUDIT-MODE: %s] prefix", reason, original)
			}
			if entry["mode"] != "audit" {
				t.Errorf("mode = %v, want audit", entry["mode"])
			}
		})
	}
}

// A rotation that fails (here a directory sits at <log>.1) changes neither the
// hook reply nor whether the entry is written: the entry goes to the current
// log and stderr says only that the log was not rotated.
func TestGateAuditLogFailedRotationKeepsReplyAndEntry(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	payload := claudePayload(t.TempDir(), sensitiveCommand)
	baseline, _ := runGateConfigured(t, func(cfg *config.Config) {
		cfg.AuditLogPath = filepath.Join(t.TempDir(), "audit.jsonl")
	}, payload)

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(logPath, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(logPath+".1", 0700); err != nil {
		t.Fatal(err)
	}
	reply, stderr := runGateConfigured(t, func(cfg *config.Config) {
		cfg.AuditLogPath = logPath
		cfg.AuditLogMaxBytes = 1
	}, payload)

	if reply != baseline {
		t.Errorf("reply changed by a failed rotation:\n got %s\nwant %s", reply, baseline)
	}
	requireAuditEntries(t, logPath, 2)
	if !strings.Contains(stderr, "not rotated") || strings.Contains(stderr, "failed to write") {
		t.Errorf("stderr = %q, want a rotation warning that does not claim the entry was lost", stderr)
	}
}

// A judge verdict converted by audit mode records the verdict it replaced, as
// fast-path verdicts and holds do.
func TestGateAuditModeEntryRecordsOriginalJudgeDecision(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"answers":{
			"is_workspace_contained":{"type":"noul","noul":0.1},
			"destructive_potential":{"type":"score","score":0.45,"confidence":0.91},
			"violation_category":{"type":"choice","choice":"none","confidence":0.96}
		}}`)
	}))
	defer server.Close()

	entryIn := func(mode string) map[string]interface{} {
		testprofile.UseStateDir(t, t.TempDir())
		logPath := filepath.Join(t.TempDir(), "audit.jsonl")
		runGateConfigured(t, func(cfg *config.Config) {
			cfg.APIKey, cfg.BaseURL, cfg.AuditLogPath, cfg.Mode = "test-key", server.URL, logPath, mode
		}, claudePayload(t.TempDir(), "touch result.txt"))
		requireAuditEntries(t, logPath, 1)
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		var entry map[string]interface{}
		if err := json.Unmarshal(data, &entry); err != nil {
			t.Fatal(err)
		}
		return entry
	}

	enforced := entryIn("enforcing")
	if source, _ := enforced["source"].(string); enforced["decision"] != "ask" || !strings.HasPrefix(source, "policy_jev_") {
		t.Fatalf("enforcing entry = %v, want a judge ask", enforced)
	}
	entry := entryIn("audit")
	if entry["decision"] != "allow" || entry["original_decision"] != "ask" || entry["source"] != enforced["source"] {
		t.Errorf("audit entry = %v, want allow with original_decision ask from %v", entry, enforced["source"])
	}
	if reason, _ := entry["reason"].(string); !strings.HasPrefix(reason, "[AUDIT-MODE: ask] ") {
		t.Errorf("reason = %q, want the [AUDIT-MODE: ask] prefix", reason)
	}
}
