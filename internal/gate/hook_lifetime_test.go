package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

func TestReadStandardInputAtLimit(t *testing.T) {
	t.Parallel()
	data, err := readStandardInput(strings.NewReader(strings.Repeat(" ", maxHookInput)))
	if err != nil || len(data) != maxHookInput {
		t.Fatalf("read %d bytes, err = %v", len(data), err)
	}
}

func TestRunGateHoldsOnFailures(t *testing.T) {
	t.Parallel()
	const antigravityInput = `{"toolCall":{"name":"view_file","args":{}}}`
	const claudeInput = `{"tool_name":"Read","tool_input":{}}`
	const codexInput = `{"tool_name":"Read","turn_id":"t1","tool_input":{}}`

	for _, tc := range []struct {
		name, input, reason string
		protocol            harness.HarnessType
		initialize          func() error
		deadline            time.Duration
	}{
		{
			name: "oversized Antigravity input", input: strings.Repeat(" ", maxHookInput+1),
			reason: "hook payload exceeds", protocol: harness.HarnessAntigravity,
		},
		{
			name: "invalid Antigravity input", input: "{",
			reason: "Failed to parse", protocol: harness.HarnessAntigravity,
		},
		{
			name: "Antigravity account home unavailable", input: antigravityInput,
			reason: "Cannot initialize user config: OS account home unavailable", protocol: harness.HarnessAntigravity,
			initialize: func() error { return config.ErrAccountHomeUnavailable },
		},
		{
			name: "Claude account home unavailable", input: claudeInput,
			reason: "Cannot initialize user config: OS account home unavailable", protocol: harness.HarnessUnknown,
			initialize: func() error { return config.ErrAccountHomeUnavailable },
		},
		{
			name: "panic in Antigravity evaluation", input: antigravityInput,
			reason: hookInternalError, protocol: harness.HarnessAntigravity,
			initialize: func() error { panic("internal detail") },
		},
		{
			name: "panic in Claude evaluation", input: claudeInput,
			reason: hookInternalError, protocol: harness.HarnessUnknown,
			initialize: func() error { panic("internal detail") },
		},
		{
			name: "Antigravity deadline", input: antigravityInput,
			reason: "exceeded its evaluation deadline", protocol: harness.HarnessAntigravity,
			deadline: 30 * time.Millisecond,
		},
		{
			name: "Claude deadline", input: claudeInput,
			reason: "exceeded its evaluation deadline", protocol: harness.HarnessUnknown,
			deadline: 30 * time.Millisecond,
		},
		{
			name: "oversized Codex input", input: strings.Repeat(" ", maxHookInput+1),
			reason: "hook payload exceeds", protocol: harness.HarnessCodex,
		},
		{
			name: "empty Codex input", input: "",
			reason: "Failed to parse", protocol: harness.HarnessCodex,
		},
		{
			name: "invalid Codex input", input: "{",
			reason: "Failed to parse", protocol: harness.HarnessCodex,
		},
		{
			name: "Antigravity payload under the Codex flag", input: antigravityInput,
			reason: "Unexpected hook payload format", protocol: harness.HarnessCodex,
		},
		{
			name: "panic in Codex evaluation", input: codexInput,
			reason: hookInternalError, protocol: harness.HarnessCodex,
			initialize: func() error { panic("internal detail") },
		},
		{
			name: "Codex deadline", input: codexInput,
			reason: "exceeded its evaluation deadline", protocol: harness.HarnessCodex,
			deadline: 30 * time.Millisecond,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			initialize := tc.initialize
			if tc.deadline != 0 {
				deadlineCtx, cancel := context.WithTimeout(ctx, tc.deadline)
				defer cancel()
				ctx = deadlineCtx
				release := make(chan struct{})
				defer close(release)
				initialize = func() error {
					<-release
					return errors.New("late initialization error")
				}
			} else if initialize == nil {
				initialize = func() error { return errors.New("invalid input reached config initialization") }
			}

			var stdout bytes.Buffer
			var stderr bytes.Buffer
			code := runGate(ctx, tc.protocol, gateRunOptions{initialize: initialize}, hookStreams{strings.NewReader(tc.input), &stdout, &stderr})
			if tc.protocol == harness.HarnessAntigravity {
				var verdict struct {
					Decision, Reason string
				}
				err := json.Unmarshal(stdout.Bytes(), &verdict)
				if code != 0 || err != nil || verdict.Decision != "force_ask" || !strings.Contains(verdict.Reason, tc.reason) {
					t.Fatalf("exit = %d, verdict = %q, err = %v", code, stdout.String(), err)
				}
				return
			}
			if tc.protocol == harness.HarnessCodex {
				requireCodexDeny(t, code, stdout.Bytes(), tc.reason)
				return
			}
			if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.reason) {
				t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRunGateRecoversPanicDuringReplyDelivery(t *testing.T) {
	t.Parallel()
	for _, protocol := range []harness.HarnessType{harness.HarnessAntigravity, harness.HarnessCodex, harness.HarnessUnknown} {
		var output bytes.Buffer
		sink := &panicOnceWriter{Writer: &output}
		code := runGate(context.Background(), protocol, gateRunOptions{initialize: func() error { return nil }}, hookStreams{
			input: strings.NewReader("{"), output: sink, stderr: sink,
		})
		want := 2
		if protocol != harness.HarnessUnknown {
			want = 0
		}
		if code != want {
			t.Fatalf("%s exit = %d, want %d", protocol, code, want)
		}
		if !strings.Contains(output.String(), hookInternalError) {
			t.Fatalf("%s reply = %q, want internal error hold", protocol, output.String())
		}
	}
}

// requireCodexDeny checks a Codex PreToolUse block on the wire: a JSON deny on
// stdout with exit 0 whose reason mentions want.
func requireCodexDeny(t *testing.T, code int, stdout []byte, want string) {
	t.Helper()
	var reply struct {
		HookSpecificOutput struct {
			HookEventName, PermissionDecision, PermissionDecisionReason string
		}
	}
	err := json.Unmarshal(stdout, &reply)
	got := reply.HookSpecificOutput
	if code != 0 || err != nil || got.HookEventName != "PreToolUse" || got.PermissionDecision != "deny" ||
		strings.TrimSpace(got.PermissionDecisionReason) == "" || !strings.Contains(got.PermissionDecisionReason, want) {
		t.Fatalf("exit = %d, stdout = %q, err = %v; want a Codex JSON deny mentioning %q", code, stdout, err, want)
	}
}

// Under --codex-hook a Claude-style payload without a usable turn_id is still
// answered in the Codex protocol, so a block exits 0 with a JSON deny.
func TestRunGateCodexHookTreatsPayloadsWithoutTurnIDAsCodex(t *testing.T) {
	t.Parallel()
	for name, turn := range map[string]string{"missing": "", "unusable": `,"turn_id":{"x":1}`, "empty": `,"turn_id":""`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			profile := t.TempDir()
			loadConfig := func(call *harness.NormalizedToolCall) *config.Config {
				return config.LoadConfigForCallWithPaths(call, filepath.Join(profile, ".jevguard.json"), filepath.Join(profile, "trusted-project-configs.json"))
			}
			ws := t.TempDir()
			input := `{"session_id":"cx-` + name + `","hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":` +
				jsonString(filepath.Join(ws, ".env")) + `},"cwd":` + jsonString(ws) + turn + `}`
			var stdout, stderr bytes.Buffer
			opts := gateRunOptions{
				initialize: func() error { return nil },
				loadConfig: loadConfig,
				workDir:    ws,
			}
			code := runGate(context.Background(), harness.HarnessCodex, opts, hookStreams{strings.NewReader(input), &stdout, &stderr})
			requireCodexDeny(t, code, stdout.Bytes(), ".env")
		})
	}
}

func TestRunGateCodexHookUsesProcessRootWithoutTurnID(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	processDir, outside := t.TempDir(), t.TempDir()
	chdirForTest(t, processDir)

	auditLog := filepath.Join(t.TempDir(), "audit.jsonl")
	loadConfig := func(*harness.NormalizedToolCall) *config.Config {
		cfg := config.DefaultConfig()
		cfg.AuditLogPath = auditLog
		return cfg
	}

	input := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"cwd":` +
		jsonString(outside) + `}`
	var stdout, stderr bytes.Buffer
	opts := gateRunOptions{
		initialize: func() error { return nil },
		loadConfig: loadConfig,
	}
	code := runGate(context.Background(), harness.HarnessCodex, opts, hookStreams{strings.NewReader(input), &stdout, &stderr})
	requireCodexDeny(t, code, stdout.Bytes(), "Working directory escapes workspace boundaries")

	logged, err := os.ReadFile(auditLog)
	if err != nil {
		t.Fatal(err)
	}
	var verdict config.AuditEntry
	if err := json.Unmarshal(logged, &verdict); err != nil {
		t.Fatal(err)
	}
	if verdict.Decision != harness.DecisionAsk || verdict.Source != "fastpath_boundary" {
		t.Fatalf("got %s from %s, want a boundary ASK", verdict.Decision, verdict.Source)
	}
}

type panicOnceWriter struct {
	io.Writer
	panicked bool
}

func (w *panicOnceWriter) Write(data []byte) (int, error) {
	if !w.panicked {
		w.panicked = true
		panic("write failure")
	}
	return w.Writer.Write(data)
}

type cancelOnAuditWarning struct{ cancel context.CancelFunc }

func (w cancelOnAuditWarning) Write(data []byte) (int, error) {
	if bytes.Contains(data, []byte("failed to write audit entry")) {
		w.cancel()
	}
	return len(data), nil
}

func TestDenialSurvivesAuditCancellation(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Mode = "enforcing"
	cfg.AuditLogPath = t.TempDir() // A directory forces an audit warning.
	input := `{"toolCall":{"name":"view_file","args":{"AbsolutePath":` + jsonString(cfg.AuditLogPath) + `}},"workspacePaths":[` + jsonString(ws) + `]}`
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out bytes.Buffer
	runGate(ctx, harness.HarnessAntigravity, gateRunOptions{loadConfig: func(*harness.NormalizedToolCall) *config.Config { return cfg }}, hookStreams{strings.NewReader(input), &out, cancelOnAuditWarning{cancel}})
	var reply struct{ Decision string }
	if ctx.Err() == nil || json.Unmarshal(out.Bytes(), &reply) != nil || reply.Decision != "deny" {
		t.Fatalf("context=%v reply=%s", ctx.Err(), out.String())
	}
}

func TestAntigravityDeadlineDuringConfigCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out bytes.Buffer
	opts := gateRunOptions{loadConfig: func(*harness.NormalizedToolCall) *config.Config {
		cancel()
		panic("configuration interrupted")
	}}
	runGate(ctx, harness.HarnessAntigravity, opts, hookStreams{strings.NewReader(`{"toolCall":{"name":"view_file","args":{}}}`), &out, io.Discard})
	var reply struct{ Decision string }
	if json.Unmarshal(out.Bytes(), &reply) != nil || reply.Decision != "deny" {
		t.Fatalf("reply=%s", out.String())
	}
}
