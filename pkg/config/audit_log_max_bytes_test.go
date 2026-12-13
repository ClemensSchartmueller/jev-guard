package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"jev-guard/pkg/auditlog"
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
		{"unset uses the platform default", `{"audit_log_path":"audit.jsonl"}`, auditlog.DefaultMaxBytes, "built-in default"},
		{"positive sets the limit", `{"audit_log_path":"audit.jsonl","audit_log_max_bytes":1048576}`, 1048576, "user config"},
		{"minus one never rotates", `{"audit_log_path":"audit.jsonl","audit_log_max_bytes":-1}`, -1, "user config"},
		{"a large negative never rotates", `{"audit_log_path":"audit.jsonl","audit_log_max_bytes":-9223372036854775808}`, -9223372036854775808, "user config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := loadUserConfigOnly(t, tc.config)
			if cfg.AuditLogMaxBytes != tc.want || cfg.Sources["audit_log_max_bytes"] != tc.source {
				t.Fatalf("AuditLogMaxBytes = %d (%s), want %d (%s)", cfg.AuditLogMaxBytes, cfg.Sources["audit_log_max_bytes"], tc.want, tc.source)
			}
			if len(cfg.Diagnostics) != 0 {
				t.Fatalf("unexpected diagnostics: %q", cfg.Diagnostics)
			}
			if cfg.AuditLogPath == "" || cfg.AuditLogOffReason != "" {
				t.Fatalf("audit log turned off (%q), want it on", cfg.AuditLogOffReason)
			}
		})
	}
}

// 0 turns audit logging off at load, even with audit_log_path set, and says
// why, so doctor can report it as the user's choice.
func TestAuditLogMaxBytesZeroTurnsAuditLogOff(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	quoted, err := json.Marshal(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range []string{
		`{"audit_log_path":"audit.jsonl","audit_log_max_bytes":0}`,
		`{"audit_log_max_bytes":0,"audit_log_path":` + string(quoted) + `}`,
	} {
		cfg := loadUserConfigOnly(t, config)
		if cfg.AuditLogPath != "" {
			t.Errorf("%s: AuditLogPath = %q, want empty", config, cfg.AuditLogPath)
		}
		if cfg.AuditLogOffReason != "user config sets audit_log_max_bytes to 0" {
			t.Errorf("%s: AuditLogOffReason = %q", config, cfg.AuditLogOffReason)
		}
		if cfg.Sources["audit_log_max_bytes"] != "user config" || len(cfg.Diagnostics) != 0 {
			t.Errorf("%s: source %q, diagnostics %q; want a valid user setting", config, cfg.Sources["audit_log_max_bytes"], cfg.Diagnostics)
		}
		if err := cfg.LogAudit(&harness.NormalizedToolCall{ToolName: "Bash", Command: "ls"}, &harness.EvaluationResult{Decision: harness.DecisionAllow}); err != nil {
			t.Errorf("%s: LogAudit: %v", config, err)
		}
	}
	if _, err := os.Lstat(logPath); !os.IsNotExist(err) {
		t.Fatalf("audit log written although audit_log_max_bytes is 0: %v", err)
	}
}

// A non-integer limit is a user config error: doctor reports the diagnostic,
// and the default limit stays in effect. The rest of the file still applies.
func TestAuditLogMaxBytesInvalidIsConfigError(t *testing.T) {
	for _, value := range []string{`1.5`, `-1.5`, `"10MB"`, `"0"`, `true`, `1e999`} {
		t.Run(value, func(t *testing.T) {
			cfg := loadUserConfigOnly(t, `{"audit_log_path":"audit.jsonl","audit_log_max_bytes":`+value+`}`)
			if cfg.AuditLogMaxBytes != auditlog.DefaultMaxBytes {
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

// A trusted project config cannot change the user's limit, lift it, or turn
// the log off: the key is ignored and reported like any other unsupported key.
func TestAuditLogMaxBytesIgnoredInProjectConfig(t *testing.T) {
	for _, projectValue := range []string{`0`, `-1`, `1`} {
		t.Run(projectValue, func(t *testing.T) {
			clearConfigEnvironment(t)
			root := t.TempDir()
			workspace := filepath.Join(root, "workspace")
			projectConfig := filepath.Join(workspace, ".jevguard.json")
			writeConfig(t, projectConfig, `{"sensitive_files":[".project-secret"],"audit_log_max_bytes":`+projectValue+`}`)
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
				{`{"audit_log_path":"audit.jsonl"}`, auditlog.DefaultMaxBytes},
				{`{"audit_log_path":"audit.jsonl","audit_log_max_bytes":4096}`, 4096},
			} {
				userConfigPath := filepath.Join(root, "user", ".jevguard.json")
				writeConfig(t, userConfigPath, tc.userConfig)
				cfg := LoadConfigWithPathsAndRoots([]string{workspace}, []string{workspace}, userConfigPath, registry)
				if cfg.ProjectConfig == nil || !cfg.ProjectConfig.Trusted || !containsConfigValue(cfg.SensitiveFiles, ".project-secret") {
					t.Fatalf("trusted project config not applied: %+v", cfg.ProjectConfig)
				}
				if cfg.AuditLogMaxBytes != tc.want || cfg.AuditLogPath == "" || cfg.AuditLogOffReason != "" {
					t.Errorf("user config %s: AuditLogMaxBytes = %d, path %q (%q); want %d and the log on", tc.userConfig, cfg.AuditLogMaxBytes, cfg.AuditLogPath, cfg.AuditLogOffReason, tc.want)
				}
				if !containsConfigValue(cfg.ProjectConfig.IgnoredKeys, "audit_log_max_bytes") {
					t.Errorf("project audit_log_max_bytes not reported as ignored: %v", cfg.ProjectConfig.IgnoredKeys)
				}
			}
		})
	}
}

// LogAudit trims the log at the configured limit.
func TestLogAuditRotatesAtConfiguredLimit(t *testing.T) {
	if !auditlog.RotationSupported {
		t.Skip("rotation unsupported")
	}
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

func TestAuditRotationPlatformDefault(t *testing.T) {
	want := int64(25 << 20)
	if runtime.GOOS == "windows" {
		want = -1
	}
	if got := DefaultConfig().AuditLogMaxBytes; got != want {
		t.Fatalf("default = %d, want %d", got, want)
	}
}
