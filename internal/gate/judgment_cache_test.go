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

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
	"jev-guard/pkg/evaluator"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/judgmentcache"
	"jev-guard/pkg/session"
)

func mockTypeSafeServer(t testing.TB, hits *atomic.Int32, delay time.Duration, body string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if delay > 0 {
			time.Sleep(delay)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	return server
}

const safeJudgeResponse = `{"model":"jev-2026-01","answers":{
	"is_workspace_contained":{"type":"noul","noul":0.98},
	"destructive_potential":{"type":"score","score":0.25,"confidence":0.94},
	"violation_category":{"type":"choice","choice":"none","confidence":0.96},
	"intent_alignment":{"type":"choice","choice":"explicitly_requested","confidence":0.93}
}}`

const catastrophicJudgeResponse = `{"model":"jev-2026-01","answers":{
	"is_workspace_contained":{"type":"noul","noul":0.95},
	"destructive_potential":{"type":"score","score":2.9,"confidence":0.97},
	"violation_category":{"type":"choice","choice":"catastrophic_deletion","confidence":0.95},
	"intent_alignment":{"type":"choice","choice":"explicitly_requested","confidence":0.91}
}}`

// Acceptance Criterion 1: Two hook calls with different SessionID values but identical
// workspace roots, working directory, UserIntent, tool arguments, pathVerified, Model,
// and BaseURL issue only one HTTP request to a mock TypeSafe server.
func TestJudgmentCache_CrossSessionHitIssuesSingleHTTPRequest(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	var hits atomic.Int32
	server := mockTypeSafeServer(t, &hits, 0, safeJudgeResponse)

	cfg := config.DefaultConfig()
	cfg.APIKey = "secret-key-must-never-be-cached"
	cfg.BaseURL = server.URL
	cfg.Model = "jev-latest"

	origLoad := gateLoadConfig
	t.Cleanup(func() { gateLoadConfig = origLoad })
	gateLoadConfig = func(*harness.NormalizedToolCall) *config.Config { return cfg }

	if err := session.SaveSession(&session.SessionState{SessionID: "subagent-a", Prompt: "run project tests"}); err != nil {
		t.Fatal(err)
	}
	if err := session.SaveSession(&session.SessionState{SessionID: "subagent-b", Prompt: "run project tests"}); err != nil {
		t.Fatal(err)
	}

	run := func(sessionID string) (int, string, string) {
		payload := fmt.Sprintf(`{"session_id":%q,"tool_name":"Bash","tool_input":{"command":"go test ./..."},"cwd":%q}`, sessionID, ws)
		var stdout, stderr bytes.Buffer
		code := runGate(context.Background(), harness.HarnessClaudeCode, func() error { return nil },
			hookStreams{strings.NewReader(payload), &stdout, &stderr})
		return code, stdout.String(), stderr.String()
	}

	codeA, outA, errA := run("subagent-a")
	if codeA != 0 || !strings.Contains(outA, `"permissionDecision":"allow"`) {
		t.Fatalf("session A failed: code=%d stdout=%q stderr=%q", codeA, outA, errA)
	}
	codeB, outB, errB := run("subagent-b")
	if codeB != 0 || !strings.Contains(outB, `"permissionDecision":"allow"`) {
		t.Fatalf("session B failed: code=%d stdout=%q stderr=%q", codeB, outB, errB)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 HTTP request across two sessions, got %d", got)
	}

	// Verify APIKey never appears in any cache file or filename.
	err := filepath.Walk(judgmentcache.CacheDir(), func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return walkErr
		}
		if strings.Contains(path, cfg.APIKey) {
			t.Fatalf("API key leaked into cache path %q", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), cfg.APIKey) {
			t.Fatalf("API key leaked into cache file %q", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Acceptance Criterion 2: Any difference in UserIntent, Cwd, WorkspaceRoots, RawArgs,
// pathVerified, Model, or BaseURL produces a distinct SHA-256 key and a cache miss.
func TestJudgmentCache_KeySensitivityAcrossAllDimensions(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws1 := t.TempDir()
	ws2 := t.TempDir()

	baseCall := func() *harness.NormalizedToolCall {
		return &harness.NormalizedToolCall{
			ToolName:       "Write",
			TargetPath:     filepath.Join(ws1, "notes.txt"),
			Cwd:            ws1,
			WorkspaceRoots: []string{ws1},
			UserIntent:     "create notes",
			RawArgs:        map[string]interface{}{"file_path": filepath.Join(ws1, "notes.txt"), "content": "hello"},
		}
	}

	baseClient := evaluator.NewClient("key-1", "https://api.example.test/v1", "jev-latest", time.Second)
	baseKey, err := baseClient.CacheKey(baseCall(), false)
	if err != nil {
		t.Fatal(err)
	}

	// Different APIKey with identical other fields must produce the exact same key.
	sameKeyDiffAPI, err := evaluator.NewClient("key-2", "https://api.example.test/v1", "jev-latest", time.Second).CacheKey(baseCall(), false)
	if err != nil {
		t.Fatal(err)
	}
	if sameKeyDiffAPI != baseKey {
		t.Fatalf("APIKey must not affect cache key: got %s vs %s", sameKeyDiffAPI, baseKey)
	}

	mutations := []struct {
		name         string
		client       *evaluator.Client
		mutate       func(*harness.NormalizedToolCall)
		pathVerified bool
	}{
		{"UserIntent", baseClient, func(c *harness.NormalizedToolCall) { c.UserIntent = "delete notes" }, false},
		{"Cwd", baseClient, func(c *harness.NormalizedToolCall) { c.Cwd = ws2 }, false},
		{"WorkspaceRoots", baseClient, func(c *harness.NormalizedToolCall) { c.WorkspaceRoots = []string{ws2} }, false},
		{"RawArgs", baseClient, func(c *harness.NormalizedToolCall) { c.RawArgs["content"] = "world" }, false},
		{"pathVerified", baseClient, func(c *harness.NormalizedToolCall) {}, true},
		{"Model", evaluator.NewClient("key-1", "https://api.example.test/v1", "jev-other", time.Second), func(c *harness.NormalizedToolCall) {}, false},
		{"BaseURL", evaluator.NewClient("key-1", "https://other.example.test/v1", "jev-latest", time.Second), func(c *harness.NormalizedToolCall) {}, false},
	}

	seen := map[string]string{baseKey: "baseline"}
	for _, tc := range mutations {
		call := baseCall()
		tc.mutate(call)
		key, err := tc.client.CacheKey(call, tc.pathVerified)
		if err != nil {
			t.Fatalf("%s: CacheKey error: %v", tc.name, err)
		}
		if prev, dup := seen[key]; dup {
			t.Fatalf("%s collided with %s (key %s)", tc.name, prev, key)
		}
		seen[key] = tc.name
	}
}

// Acceptance Criterion 3: Expired entries past judgment_cache_ttl_seconds are ignored
// and refreshed from TypeSafe.
func TestJudgmentCache_ExpiredEntryRefreshesFromTypeSafe(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	var hits atomic.Int32
	server := mockTypeSafeServer(t, &hits, 0, safeJudgeResponse)

	ttl := 1
	cfg := config.DefaultConfig()
	cfg.APIKey = "test-key"
	cfg.BaseURL = server.URL
	cfg.JudgmentCacheTTLSeconds = &ttl

	call := &harness.NormalizedToolCall{
		ToolName:   "Bash",
		Command:    "go build ./...",
		Cwd:        ws,
		UserIntent: "build project",
	}

	first := traceGateEvaluation(call, cfg, false)
	if first.CacheHit || hits.Load() != 1 {
		t.Fatalf("first call: cacheHit=%t hits=%d, want miss and 1 hit", first.CacheHit, hits.Load())
	}
	second := traceGateEvaluation(call, cfg, false)
	if !second.CacheHit || hits.Load() != 1 {
		t.Fatalf("second call within TTL: cacheHit=%t hits=%d, want cache hit and 1 HTTP call", second.CacheHit, hits.Load())
	}

	// Wait past the 1s TTL so the entry expires and refreshes.
	time.Sleep(1100 * time.Millisecond)
	third := traceGateEvaluation(call, cfg, false)
	if third.CacheHit || hits.Load() != 2 {
		t.Fatalf("third call after TTL: cacheHit=%t hits=%d, want miss and 2 HTTP calls", third.CacheHit, hits.Load())
	}
}

// Acceptance Criterion 4: All local enforcement rules (anti-tampering, abort holds,
// taint escalation, catastrophic score ceilings, and audit mode) execute identically
// on cache hits and misses.
func TestJudgmentCache_LocalInvariantsIdenticalOnHitAndMiss(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()

	t.Run("catastrophic ceiling and audit mode", func(t *testing.T) {
		var hits atomic.Int32
		server := mockTypeSafeServer(t, &hits, 0, catastrophicJudgeResponse)
		cfg := config.DefaultConfig()
		cfg.APIKey, cfg.BaseURL = "test-key", server.URL

		call := &harness.NormalizedToolCall{
			ToolName:   "Bash",
			Command:    "rm -rf ./build-cache",
			Cwd:        ws,
			UserIntent: "remove the build cache",
		}
		miss := traceGateEvaluation(call, cfg, false)
		hit := traceGateEvaluation(call, cfg, false)
		if miss.CacheHit || !hit.CacheHit || hits.Load() != 1 {
			t.Fatalf("miss=%t hit=%t httpHits=%d", miss.CacheHit, hit.CacheHit, hits.Load())
		}
		if miss.Final.Decision != harness.DecisionForceAsk || hit.Final.Decision != harness.DecisionForceAsk {
			t.Fatalf("expected catastrophic ceiling force_ask on miss (%s) and hit (%s)", miss.Final.Decision, hit.Final.Decision)
		}
		if miss.Final.Source != hit.Final.Source || miss.Final.Reason != hit.Final.Reason {
			t.Fatalf("miss verdict %+v != hit verdict %+v", miss.Final, hit.Final)
		}

		// Audit mode must rewrite the cached force_ask identically.
		auditCfg := *cfg
		auditCfg.Mode = "audit"
		audited := traceGateEvaluation(call, &auditCfg, false)
		if !audited.CacheHit || audited.Final.Decision != harness.DecisionAllow || !strings.HasPrefix(audited.Final.Reason, "[AUDIT-MODE: force_ask] ") {
			t.Fatalf("audit mode on cache hit: %+v", audited.Final)
		}
	})

	t.Run("taint escalation on cache hit", func(t *testing.T) {
		const moderateIntentAllow = `{"model":"jev-2026-01","answers":{
			"is_workspace_contained":{"type":"noul","noul":0.98},
			"destructive_potential":{"type":"score","score":1.8,"confidence":0.94},
			"violation_category":{"type":"choice","choice":"none","confidence":0.96},
			"intent_alignment":{"type":"choice","choice":"explicitly_requested","confidence":0.93}
		}}`
		var hits atomic.Int32
		server := mockTypeSafeServer(t, &hits, 0, moderateIntentAllow)
		cfg := config.DefaultConfig()
		cfg.APIKey, cfg.BaseURL = "test-key", server.URL
		cfg.TaintMode = config.TaintModeEnforce

		cleanCall := &harness.NormalizedToolCall{
			ToolName:   "Bash",
			Command:    "go test ./pkg/config",
			Cwd:        ws,
			UserIntent: "run config tests",
		}
		miss := traceGateEvaluation(cleanCall, cfg, false)
		if miss.CacheHit || miss.Final.Decision != harness.DecisionAllow || miss.Final.Source != "policy_jev_intent_allow" {
			t.Fatalf("clean miss: cacheHit=%t final=%+v", miss.CacheHit, miss.Final)
		}

		taintedCall := *cleanCall
		taintedCall.Taint = &session.TaintSource{ToolName: "WebFetch", At: time.Now().UTC()}
		hit := traceGateEvaluation(&taintedCall, cfg, false)
		if !hit.CacheHit || hits.Load() != 1 {
			t.Fatalf("expected cache hit for tainted call, cacheHit=%t hits=%d", hit.CacheHit, hits.Load())
		}
		if hit.Final.Decision != harness.DecisionAsk || hit.Final.Source != sourceSessionTainted {
			t.Fatalf("tainted session must escalate cached intent-allow to ask, got %+v", hit.Final)
		}
	})

	t.Run("abort hold and anti-tampering precede cache", func(t *testing.T) {
		var hits atomic.Int32
		server := mockTypeSafeServer(t, &hits, 0, safeJudgeResponse)
		cfg := config.DefaultConfig()
		cfg.APIKey, cfg.BaseURL = "test-key", server.URL

		origLoad := gateLoadConfig
		t.Cleanup(func() { gateLoadConfig = origLoad })
		gateLoadConfig = func(*harness.NormalizedToolCall) *config.Config { return cfg }

		// Populate cache via a clean session.
		if err := session.SaveSession(&session.SessionState{SessionID: "clean-sess", Prompt: "run tests"}); err != nil {
			t.Fatal(err)
		}
		payloadClean := fmt.Sprintf(`{"session_id":"clean-sess","tool_name":"Bash","tool_input":{"command":"go test ./pkg/policy"},"cwd":%q}`, ws)
		var out, errBuf bytes.Buffer
		if code := runGate(context.Background(), harness.HarnessClaudeCode, func() error { return nil }, hookStreams{strings.NewReader(payloadClean), &out, &errBuf}); code != 0 {
			t.Fatalf("clean run failed: code=%d stderr=%q", code, errBuf.String())
		}

		// Aborted session running the exact same command must still be held.
		if err := session.SaveSession(&session.SessionState{SessionID: "aborted-sess", Prompt: "stop"}); err != nil {
			t.Fatal(err)
		}
		payloadAborted := fmt.Sprintf(`{"session_id":"aborted-sess","tool_name":"Bash","tool_input":{"command":"go test ./pkg/policy"},"cwd":%q}`, ws)
		out.Reset()
		errBuf.Reset()
		if code := runGate(context.Background(), harness.HarnessClaudeCode, func() error { return nil }, hookStreams{strings.NewReader(payloadAborted), &out, &errBuf}); code != 2 {
			t.Fatalf("aborted session must be held (exit 2), got code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
		}

		// Anti-tampering must block reading the judgment cache directory itself.
		cacheTarget := filepath.Join(judgmentcache.CacheDir(), "aa", strings.Repeat("a", 64)+".json")
		tamperCall := &harness.NormalizedToolCall{
			ToolName:   "Read",
			TargetPath: cacheTarget,
			Cwd:        ws,
			RawArgs:    map[string]interface{}{"file_path": cacheTarget},
		}
		tamperTrace := traceGateEvaluation(tamperCall, cfg, false)
		if tamperTrace.Final.Decision != harness.DecisionDeny || tamperTrace.Final.Source != "fastpath_tampering" {
			t.Fatalf("anti-tampering must deny reading cache path %q, got %+v", cacheTarget, tamperTrace.Final)
		}
	})
}

func TestJudgmentCache_ErrorsAndFailSafeAskNotCached(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	ws := t.TempDir()
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, safeJudgeResponse)
	}))
	defer server.Close()

	cfg := config.DefaultConfig()
	cfg.APIKey, cfg.BaseURL = "test-key", server.URL
	call := &harness.NormalizedToolCall{
		ToolName:   "Bash",
		Command:    "go vet ./...",
		Cwd:        ws,
		UserIntent: "vet code",
	}

	first := traceGateEvaluation(call, cfg, false)
	if first.EvalErr == nil || first.Final.Decision != harness.DecisionAsk || first.Final.Source != "policy_failsafe" {
		t.Fatalf("first call should fail-safe ASK, got err=%v final=%+v", first.EvalErr, first.Final)
	}
	stats, err := judgmentcache.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.TotalEntries != 0 {
		t.Fatalf("error response must not be cached, stats=%+v", stats)
	}

	second := traceGateEvaluation(call, cfg, false)
	if second.CacheHit || second.EvalErr != nil || second.Final.Decision != harness.DecisionAllow || hits.Load() != 2 {
		t.Fatalf("second call should retry TypeSafe and succeed: cacheHit=%t err=%v final=%+v hits=%d", second.CacheHit, second.EvalErr, second.Final, hits.Load())
	}
}

// Acceptance Criterion 6: Benchmark tests confirm that repeated semantic calls across
// sessions bypass the 200 ms remote round trip.
func BenchmarkJudgmentCache_CrossSessionHitVs200msRemote(b *testing.B) {
	testprofile.UseStateDir(b, b.TempDir())
	ws := b.TempDir()
	var hits atomic.Int32
	server := mockTypeSafeServer(b, &hits, 200*time.Millisecond, safeJudgeResponse)

	cfg := config.DefaultConfig()
	cfg.APIKey, cfg.BaseURL = "bench-key", server.URL
	origLoad := gateLoadConfig
	b.Cleanup(func() { gateLoadConfig = origLoad })
	gateLoadConfig = func(*harness.NormalizedToolCall) *config.Config { return cfg }

	if err := session.SaveSession(&session.SessionState{SessionID: "bench-seed", Prompt: "run tests"}); err != nil {
		b.Fatal(err)
	}
	seedPayload := []byte(fmt.Sprintf(`{"session_id":"bench-seed","tool_name":"Bash","tool_input":{"command":"go test ./..."},"cwd":%q}`, ws))
	var out, errBuf bytes.Buffer
	if code := runGate(context.Background(), harness.HarnessClaudeCode, func() error { return nil }, hookStreams{bytes.NewReader(seedPayload), &out, &errBuf}); code != 0 {
		b.Fatalf("seed call failed: code=%d stderr=%q", code, errBuf.String())
	}
	if hits.Load() != 1 {
		b.Fatalf("expected 1 seed HTTP call, got %d", hits.Load())
	}

	if err := session.SaveSession(&session.SessionState{SessionID: "bench-subagent", Prompt: "run tests"}); err != nil {
		b.Fatal(err)
	}
	subagentPayload := []byte(fmt.Sprintf(`{"session_id":"bench-subagent","tool_name":"Bash","tool_input":{"command":"go test ./..."},"cwd":%q}`, ws))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var stdout, stderr bytes.Buffer
		code := runGate(context.Background(), harness.HarnessClaudeCode, func() error { return nil }, hookStreams{bytes.NewReader(subagentPayload), &stdout, &stderr})
		if code != 0 {
			b.Fatalf("cached cross-session call failed: code=%d stderr=%q", code, stderr.String())
		}
		var reply harness.ClaudeHookOutput
		if err := json.Unmarshal(stdout.Bytes(), &reply); err != nil || reply.HookSpecificOutput.PermissionDecision != "allow" {
			b.Fatalf("unexpected reply: %q err=%v", stdout.String(), err)
		}
	}
	b.StopTimer()
	if hits.Load() != 1 {
		b.Fatalf("expected 0 additional remote HTTP calls during benchmark, total=%d", hits.Load())
	}
}
