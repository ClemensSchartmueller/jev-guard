package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/evaluator"
	"jev-guard/pkg/judgmentcache"
	"jev-guard/pkg/session"
)

func TestCLI_CacheStatsAndClearJudgments(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	if err := session.SaveSession(&session.SessionState{SessionID: "keep-me", Prompt: "active prompt"}); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("cli-cache-test"))
	key := hex.EncodeToString(h[:])
	j := &evaluator.JevJudgments{
		IsWorkspaceContained:  0.98,
		DestructivePotential:  0.2,
		DestructiveConfidence: 0.9,
		ViolationCategory:     "none",
		ViolationConfidence:   0.95,
		Model:                 "jev-2026-01",
	}
	if err := judgmentcache.Store(key, j, 5*time.Minute, time.Now(), 0); err != nil {
		t.Fatal(err)
	}

	// cache stats reports 1 active entry.
	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	action, code := runner.EvaluateArgs([]string{"cache", "stats"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("cache stats failed: action=%v code=%d stderr=%q", action, code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Active Entries:  1") || !strings.Contains(stdout.String(), "jev-guard judgment cache:") {
		t.Fatalf("unexpected cache stats output:\n%s", stdout.String())
	}

	// cache clear --judgments removes cached judgments but leaves active sessions intact.
	stdout.Reset()
	stderr.Reset()
	action, code = runner.EvaluateArgs([]string{"cache", "clear", "--judgments"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("cache clear --judgments failed: action=%v code=%d stderr=%q", action, code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Judgment cache cleared (1 entries removed)") {
		t.Fatalf("unexpected clear output: %q", stdout.String())
	}
	if stats, err := judgmentcache.Stats(judgmentcache.MaxTTL); err != nil || stats.TotalEntries != 0 {
		t.Fatalf("expected 0 cached entries after clear --judgments, got stats=%+v err=%v", stats, err)
	}
	if s, err := session.LoadSession("keep-me"); err != nil || s == nil {
		t.Fatalf("cache clear --judgments must preserve active sessions, got s=%+v err=%v", s, err)
	}

	// cache clear --all removes both sessions and cached judgments.
	if err := judgmentcache.Store(key, j, 5*time.Minute, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	action, code = runner.EvaluateArgs([]string{"cache", "clear", "--all"})
	if action != ActionHandled || code != 0 {
		t.Fatalf("cache clear --all failed: action=%v code=%d stderr=%q", action, code, stderr.String())
	}
	if stats, err := judgmentcache.Stats(judgmentcache.MaxTTL); err != nil || stats.TotalEntries != 0 {
		t.Fatalf("expected 0 cached entries after clear --all, got stats=%+v err=%v", stats, err)
	}
	if s, err := session.LoadSession("keep-me"); err != nil || s != nil {
		t.Fatalf("expected session cleared after clear --all, got s=%+v err=%v", s, err)
	}
}

func TestCLI_CacheClearRejectsUnknownAndConflictingFlags(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"unknown flag", []string{"cache", "clear", "--bogus"}, "unknown flag"},
		{"conflicting judgments and all", []string{"cache", "clear", "--judgments", "--all"}, "cannot be combined"},
		{"conflicting judgments and session", []string{"cache", "clear", "--judgments", "--session", "s1"}, "cannot be combined"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			runner := NewRunner(&stdout, &stderr, func() bool { return false })
			action, code := runner.EvaluateArgs(tc.args)
			if action != ActionHandled || code != 1 {
				t.Fatalf("%s: got action=%v code=%d stderr=%q, want exit 1", tc.name, action, code, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("%s: stderr = %q, want substring %q", tc.name, stderr.String(), tc.want)
			}
		})
	}
}
