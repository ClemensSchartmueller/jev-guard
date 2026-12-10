package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJudgmentCacheConfigDefaultsAndOverrides(t *testing.T) {
	defaults := DefaultConfig()
	if !defaults.IsJudgmentCacheEnabled() {
		t.Fatal("expected judgment cache enabled by default")
	}
	if defaults.JudgmentCacheTTL() != 300*time.Second {
		t.Fatalf("default TTL = %v, want 300s", defaults.JudgmentCacheTTL())
	}
	if defaults.JudgmentCacheMaxEntriesLimit() != 512 {
		t.Fatalf("default max entries = %d, want 512", defaults.JudgmentCacheMaxEntriesLimit())
	}
	if defaults.JudgmentCacheMaxBytesLimit() != 4<<20 {
		t.Fatalf("default max bytes = %d, want %d", defaults.JudgmentCacheMaxBytesLimit(), 4<<20)
	}

	dir := t.TempDir()
	userPath := filepath.Join(dir, ".jevguard.json")
	raw := `{
		"judgment_cache_enabled": false,
		"judgment_cache_ttl_seconds": 120,
		"judgment_cache_max_entries": 256,
		"judgment_cache_max_bytes": 1048576
	}`
	if err := os.WriteFile(userPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := LoadConfigWithPaths(nil, userPath, filepath.Join(dir, "trusted.json"))
	if len(cfg.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics: %v", cfg.Diagnostics)
	}
	if cfg.IsJudgmentCacheEnabled() {
		t.Fatal("expected judgment_cache_enabled=false from user config")
	}
	if cfg.JudgmentCacheTTL() != 120*time.Second {
		t.Fatalf("TTL = %v, want 120s", cfg.JudgmentCacheTTL())
	}
	if cfg.JudgmentCacheMaxEntriesLimit() != 256 {
		t.Fatalf("max entries = %d, want 256", cfg.JudgmentCacheMaxEntriesLimit())
	}
	if cfg.JudgmentCacheMaxBytesLimit() != 1048576 {
		t.Fatalf("max bytes = %d, want 1048576", cfg.JudgmentCacheMaxBytesLimit())
	}
}

func TestJudgmentCacheConfigRejectsOutOfRangeValues(t *testing.T) {
	dir := t.TempDir()
	userPath := filepath.Join(dir, ".jevguard.json")
	raw := `{
		"judgment_cache_ttl_seconds": 0,
		"judgment_cache_max_entries": -5,
		"judgment_cache_max_bytes": 100
	}`
	if err := os.WriteFile(userPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := LoadConfigWithPaths(nil, userPath, filepath.Join(dir, "trusted.json"))
	if cfg.JudgmentCacheTTL() != 300*time.Second {
		t.Fatalf("out-of-range TTL should fall back to 300s, got %v", cfg.JudgmentCacheTTL())
	}
	if cfg.JudgmentCacheMaxEntriesLimit() != 512 {
		t.Fatalf("out-of-range max entries should fall back to 512, got %d", cfg.JudgmentCacheMaxEntriesLimit())
	}
	if cfg.JudgmentCacheMaxBytesLimit() != 4<<20 {
		t.Fatalf("out-of-range max bytes should fall back to 4 MiB, got %d", cfg.JudgmentCacheMaxBytesLimit())
	}
	joined := strings.Join(cfg.Diagnostics, "\n")
	for _, key := range []string{"judgment_cache_ttl_seconds", "judgment_cache_max_entries", "judgment_cache_max_bytes"} {
		if !strings.Contains(joined, key) {
			t.Fatalf("expected diagnostic mentioning %s, got %q", key, joined)
		}
	}
}
