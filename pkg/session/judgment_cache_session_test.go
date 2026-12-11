package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jev-guard/internal/testprofile"
)

func TestClearAllSessionsClearsJudgmentCache(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	cacheDir := GetJudgmentCacheDir()
	shard := filepath.Join(cacheDir, "ab")
	if err := os.MkdirAll(shard, 0700); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(shard, strings.Repeat("a", 64)+".json")
	if err := os.WriteFile(entry, []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}

	// ClearAllSessions must clear cached judgments even when sessions/ does not exist yet.
	if err := ClearAllSessions(); err != nil {
		t.Fatalf("ClearAllSessions failed: %v", err)
	}
	if _, err := os.Lstat(entry); !os.IsNotExist(err) {
		t.Fatalf("expected judgment cache entry to be removed, lstat err=%v", err)
	}
}

func TestIsJevguardPathProtectsJudgmentCacheDir(t *testing.T) {
	testprofile.UseStateDir(t, t.TempDir())
	cacheFile := filepath.Join(GetJudgmentCacheDir(), "cd", strings.Repeat("c", 64)+".json")
	if !IsJevguardPath(cacheFile) {
		t.Fatalf("expected IsJevguardPath(%q) = true", cacheFile)
	}
}
