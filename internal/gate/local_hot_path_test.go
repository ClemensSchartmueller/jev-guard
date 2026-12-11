package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jev-guard/internal/accountprofile"
	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

func TestHookKeepsToolInputAcrossRepeatedFields(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	original := gateLoadConfig
	t.Cleanup(func() { gateLoadConfig = original })
	gateLoadConfig = func(*harness.NormalizedToolCall) *config.Config { return cfg }

	payload := fmt.Sprintf(`{"tool_name":"Read","tool_input":{"file_path":"notes.txt"},"TOOL_INPUT":{},"cwd":%q}`, dir)
	var stdout, stderr bytes.Buffer
	code := runGate(context.Background(), harness.HarnessUnknown, func() error { return nil },
		hookStreams{strings.NewReader(payload), &stdout, &stderr})
	var reply harness.ClaudeHookOutput
	if err := json.Unmarshal(stdout.Bytes(), &reply); code != 0 || err != nil || reply.HookSpecificOutput.PermissionDecision != "allow" {
		t.Fatalf("exit %d, stdout %q, stderr %q, decode error %v", code, &stdout, &stderr, err)
	}
}

func TestHookRechecksMissingPathOnNextInvocation(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	original := gateLoadConfig
	t.Cleanup(func() { gateLoadConfig = original })
	gateLoadConfig = func(*harness.NormalizedToolCall) *config.Config { return cfg }

	payload := fmt.Sprintf(`{"tool_name":"Read","tool_input":{"file_path":"draft/notes.txt"},"cwd":%q}`, dir)
	run := func() (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runGate(context.Background(), harness.HarnessUnknown, func() error { return nil },
			hookStreams{strings.NewReader(payload), &stdout, &stderr})
		return code, stdout.String(), stderr.String()
	}
	if code, out, errOut := run(); code != 0 || !strings.Contains(out, `"permissionDecision":"allow"`) {
		t.Fatalf("missing draft: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if err := os.WriteFile(filepath.Join(dir, "draft"), []byte("ordinary file"), 0600); err != nil {
		t.Fatal(err)
	}
	// Claude sends both ASK and DENY as an exit-2 block with the reason on stderr.
	if code, out, errOut := run(); code != 2 || out != "" || !strings.Contains(errOut, "workspace") {
		t.Fatalf("non-directory draft: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestHookPostToolUseRecordsTaintAfterConfigStartupFailure(t *testing.T) {
	home := t.TempDir()
	t.Cleanup(accountprofile.SetHomeDirForTesting(home))
	configDir := filepath.Join(home, ".jevguard")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	userPath := filepath.Join(configDir, ".jevguard.json")
	payload := fmt.Sprintf(`{"hook_event_name":"PostToolUse","session_id":"config-failure","tool_name":"WebFetch","tool_input":{"url":"https://example.com"},"cwd":%q}`, t.TempDir())
	for _, tc := range []struct {
		name        string
		policy      string
		wantFailure bool
		wantTaint   bool
	}{
		{name: "valid policy disables taint", policy: `{"taint_mode":"off"}`},
		{name: "invalid policy falls back to audit taint", policy: `{"taint_mode":"off","timeout_ms":"invalid"}`, wantFailure: true, wantTaint: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testprofile.UseStateDir(t, t.TempDir())
			if err := session.SaveSession(&session.SessionState{SessionID: "config-failure", Prompt: "summarize the page"}); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(userPath, []byte(tc.policy), 0600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := runGate(context.Background(), harness.HarnessUnknown, nil,
				hookStreams{strings.NewReader(payload), &stdout, &stderr})
			if code != 0 || stdout.Len() != 0 || strings.Contains(stderr.String(), "cannot load user taint settings") != tc.wantFailure {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
			}
			state, err := session.LoadSession("config-failure")
			if err != nil || state == nil || state.Tainted != tc.wantTaint {
				t.Fatalf("session = %+v, error = %v, want tainted = %t", state, err, tc.wantTaint)
			}
		})
	}
}

func BenchmarkOfflineGateBraceGroups(b *testing.B) {
	for _, size := range []int{128, 512, 1536} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			call := &harness.NormalizedToolCall{
				ToolName: "Glob",
				RawArgs: map[string]interface{}{
					"pattern": strings.Repeat("{", size) + "notes,docs" + strings.Repeat("}", size),
				},
			}
			cfg := config.DefaultConfig()
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				trace := traceGateEvaluation(call, cfg, true)
				if trace.Tampering != nil || trace.TamperingLimit != nil {
					b.Fatalf("benign glob produced an anti-tampering verdict: %+v", trace)
				}
			}
		})
	}
}

func BenchmarkGateLocalPaths(b *testing.B) {
	original := gateLoadConfig
	b.Cleanup(func() { gateLoadConfig = original })
	cfg := config.DefaultConfig()
	gateLoadConfig = func(*harness.NormalizedToolCall) *config.Config { return cfg }
	dir := b.TempDir()
	cases := map[string]string{
		"TrustedCommand": fmt.Sprintf(`{"tool_name":"Bash","tool_input":{"command":"ls -la missing.txt"},"cwd":%q}`, dir),
		"Read":           fmt.Sprintf(`{"tool_name":"Read","tool_input":{"file_path":"notes.txt"},"cwd":%q}`, dir),
		"PostToolUse":    fmt.Sprintf(`{"hook_event_name":"PostToolUse","tool_name":"Read","tool_input":{"text":%q},"cwd":%q}`, strings.Repeat("ordinary text ", 4096), dir),
	}
	for name, payload := range cases {
		b.Run(name, func(b *testing.B) {
			data := []byte(payload)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				code := runGate(context.Background(), harness.HarnessUnknown, func() error { return nil },
					hookStreams{bytes.NewReader(data), io.Discard, io.Discard})
				if code != 0 {
					b.Fatalf("gate returned %d for %s", code, name)
				}
			}
		})
	}
}

func BenchmarkGateSessionMarkerLookup(b *testing.B) {
	testprofile.UseStateDir(b, b.TempDir())
	dir := session.GetSessionsDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 2048; i++ {
		sessDir := filepath.Join(dir, fmt.Sprintf("other-%04d", i))
		if err := os.MkdirAll(sessDir, 0700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sessDir, "taint.fixture"), nil, 0600); err != nil {
			b.Fatal(err)
		}
	}
	original := gateLoadConfig
	b.Cleanup(func() { gateLoadConfig = original })
	cfg := config.DefaultConfig()
	gateLoadConfig = func(*harness.NormalizedToolCall) *config.Config { return cfg }
	payload := []byte(fmt.Sprintf(`{"tool_name":"Read","tool_input":{"file_path":"notes.txt"},"session_id":"active","cwd":%q}`, b.TempDir()))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		code := runGate(context.Background(), harness.HarnessUnknown, func() error { return nil },
			hookStreams{bytes.NewReader(payload), io.Discard, io.Discard})
		if code != 0 {
			b.Fatalf("gate returned %d for the active session", code)
		}
	}
}
