package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jev-guard/pkg/harness"
)

func loadUserConfigOnly(t *testing.T, userConfig string) *Config {
	t.Helper()
	clearConfigEnvironment(t)
	root := t.TempDir()
	userConfigPath := filepath.Join(root, "user", ".jevguard.json")
	writeConfig(t, userConfigPath, userConfig)
	return LoadConfigWithPaths(nil, userConfigPath, filepath.Join(root, "user", "trusted-project-configs.json"))
}

func TestAuditLogMaxBytesFromUserConfig(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		want         int64
		source       string
	}{
		{"unset uses the 25 MiB default", `{"audit_log_path":"audit.jsonl"}`, 26214400, "built-in default"},
		{"zero turns rotation off", `{"audit_log_max_bytes":0}`, 0, "user config"},
		{"positive sets the limit", `{"audit_log_max_bytes":1048576}`, 1048576, "user config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := loadUserConfigOnly(t, tc.config)
			if cfg.AuditLogMaxBytes != tc.want || cfg.Sources["audit_log_max_bytes"] != tc.source {
				t.Fatalf("AuditLogMaxBytes = %d (%s), want %d (%s)", cfg.AuditLogMaxBytes, cfg.Sources["audit_log_max_bytes"], tc.want, tc.source)
			}
			if len(cfg.Diagnostics) != 0 {
				t.Fatalf("unexpected diagnostics: %q", cfg.Diagnostics)
			}
		})
	}
}

// A negative or non-integer limit is a user config error: doctor reports the
// diagnostic, and the default limit stays in effect. The rest of the file
// still applies.
func TestAuditLogMaxBytesInvalidIsConfigError(t *testing.T) {
	for _, value := range []string{`-1`, `1.5`, `"10MB"`, `true`} {
		t.Run(value, func(t *testing.T) {
			cfg := loadUserConfigOnly(t, `{"audit_log_path":"audit.jsonl","audit_log_max_bytes":`+value+`}`)
			if cfg.AuditLogMaxBytes != 26214400 {
				t.Errorf("AuditLogMaxBytes = %d, want the default", cfg.AuditLogMaxBytes)
			}
			if !strings.HasPrefix(cfg.Sources["audit_log_max_bytes"], "safe fallback") {
				t.Errorf("source = %q, want a safe fallback", cfg.Sources["audit_log_max_bytes"])
			}
			if !diagnosticsMention(cfg.Diagnostics, "user config audit_log_max_bytes ignored") {
				t.Errorf("diagnostics = %q, want a user config error", cfg.Diagnostics)
			}
			if cfg.AuditLogPath == "" {
				t.Errorf("the rest of the user config was dropped")
			}
		})
	}
}

// A trusted project config cannot shrink or turn off trimming of the user's
// log: the key is ignored and reported like any other unsupported key.
func TestAuditLogMaxBytesIgnoredInProjectConfig(t *testing.T) {
	clearConfigEnvironment(t)
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	projectConfig := filepath.Join(workspace, ".jevguard.json")
	writeConfig(t, projectConfig, `{"sensitive_files":[".project-secret"],"audit_log_max_bytes":0}`)
	info, err := inspectProjectConfigIsolated(t, projectConfig)
	if err != nil {
		t.Fatal(err)
	}
	registry := filepath.Join(root, "user", "trusted-project-configs.json")
	writeTrustRegistryFile(t, registry, info.TrustRecord)

	for _, tc := range []struct {
		userConfig string
		want       int64
	}{
		{`{}`, 26214400},
		{`{"audit_log_max_bytes":4096}`, 4096},
	} {
		userConfigPath := filepath.Join(root, "user", ".jevguard.json")
		writeConfig(t, userConfigPath, tc.userConfig)
		cfg := LoadConfigWithPathsAndRoots([]string{workspace}, []string{workspace}, userConfigPath, registry)
		if cfg.ProjectConfig == nil || !cfg.ProjectConfig.Trusted || !containsConfigValue(cfg.SensitiveFiles, ".project-secret") {
			t.Fatalf("trusted project config not applied: %+v", cfg.ProjectConfig)
		}
		if cfg.AuditLogMaxBytes != tc.want {
			t.Errorf("user config %s: AuditLogMaxBytes = %d, want %d", tc.userConfig, cfg.AuditLogMaxBytes, tc.want)
		}
		if !containsConfigValue(cfg.ProjectConfig.IgnoredKeys, "audit_log_max_bytes") {
			t.Errorf("project audit_log_max_bytes not reported as ignored: %v", cfg.ProjectConfig.IgnoredKeys)
		}
	}
}

// LogAudit trims the log at the configured limit.
func TestLogAuditRotatesAtConfiguredLimit(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	cfg := DefaultConfig()
	cfg.AuditLogPath = logPath
	cfg.AuditLogMaxBytes = 1
	call := &harness.NormalizedToolCall{ToolName: "Bash", Command: "ls"}
	res := &harness.EvaluationResult{Decision: harness.DecisionAllow}
	for i := 0; i < 2; i++ {
		if err := cfg.LogAudit(call, res); err != nil {
			t.Fatalf("LogAudit: %v", err)
		}
	}
	for _, p := range []string{logPath, logPath + ".1"} {
		data, err := os.ReadFile(p)
		if err != nil || strings.Count(string(data), "\n") != 1 {
			t.Fatalf("%s = %q (err %v), want one entry", p, data, err)
		}
	}
}
