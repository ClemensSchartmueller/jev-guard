package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"jev-guard/pkg/harness"
)

func TestConfig_Defaults(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	if cfg.Mode != "enforcing" {
		t.Errorf("expected mode enforcing, got %s", cfg.Mode)
	}
	if cfg.Timeout != 1500*time.Millisecond {
		t.Errorf("expected timeout 1500ms, got %v", cfg.Timeout)
	}

	expectedSensitive := []string{
		".npmrc",
		".yarnrc",
		".pypirc",
		".git-credentials",
		".config/git/config",
		".config/git/credentials",
		"id_ecdsa",
		"id_dsa",
		"kubeconfig",
		".kube/",
	}
	sensitiveSet := make(map[string]bool)
	for _, s := range cfg.SensitiveFiles {
		sensitiveSet[s] = true
	}
	for _, exp := range expectedSensitive {
		if !sensitiveSet[exp] {
			t.Errorf("expected sensitive files to contain %q", exp)
		}
	}
}

func TestDefaultSensitiveFiles_IncludesRepoGitConfig(t *testing.T) {
	t.Parallel()
	for _, s := range DefaultSensitiveFiles() {
		if s == ".git/config" {
			return
		}
	}
	t.Errorf("expected default sensitive files to contain %q", ".git/config")
}

func TestUserConfigPath(t *testing.T) {
	clearConfigEnvironment(t)
	for _, tc := range []struct {
		name         string
		canonical    string
		oldHome      string
		oldDirectory string
		wantMode     string
		wantAudit    bool
	}{
		{name: "no config", wantMode: "enforcing"},
		{name: "old home file ignored", oldHome: `{"mode":"audit"}`, wantMode: "enforcing"},
		{name: "old directory file ignored", oldDirectory: `{"mode":"audit"}`, wantMode: "enforcing"},
		{name: "canonical only", canonical: `{"mode":"audit","audit_log_path":"audit.jsonl"}`, wantMode: "audit", wantAudit: true},
		{name: "canonical wins", canonical: `{"mode":"enforcing","audit_log_path":"audit.jsonl"}`, oldHome: `{"mode":"audit"}`, oldDirectory: `{"mode":"audit"}`, wantMode: "enforcing", wantAudit: true},
		{name: "invalid canonical does not load old files", canonical: `{`, oldHome: `{"mode":"audit"}`, oldDirectory: `{"mode":"audit"}`, wantMode: "enforcing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			configDir := filepath.Join(home, ".jevguard")
			if err := os.Mkdir(configDir, 0700); err != nil {
				t.Fatal(err)
			}
			canonical := filepath.Join(configDir, ".jevguard.json")
			if tc.canonical != "" {
				if err := os.WriteFile(canonical, []byte(tc.canonical), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.oldHome != "" {
				if err := os.WriteFile(filepath.Join(home, ".jevguard.json"), []byte(tc.oldHome), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.oldDirectory != "" {
				if err := os.WriteFile(filepath.Join(configDir, "config.json"), []byte(tc.oldDirectory), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if got := userConfigPathForHome(home); got != canonical {
				t.Fatalf("user config path = %q, want %q", got, canonical)
			}
			cfg := LoadConfigWithPaths(nil, canonical, filepath.Join(configDir, "trusted-project-configs.json"))
			if cfg.UserConfigPath != canonical || cfg.Mode != tc.wantMode {
				t.Fatalf("path = %q, mode = %q; want %q, %q", cfg.UserConfigPath, cfg.Mode, canonical, tc.wantMode)
			}
			if tc.wantAudit {
				if want := filepath.Join(configDir, "audit.jsonl"); cfg.AuditLogPath != want {
					t.Fatalf("audit log path = %q, want %q", cfg.AuditLogPath, want)
				}
			}
		})
	}
}

func TestConfig_LoadConfigFile(t *testing.T) {
	clearConfigEnvironment(t)
	tempDir, err := os.MkdirTemp("", "jev-config-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	configJSON := `{
		"mode": "audit",
		"api_key": "file-key",
		"timeout_ms": 2500,
		"sensitive_files": [".secrets.yaml"]
	}`
	userConfigPath := filepath.Join(tempDir, "config.json")
	if err := os.WriteFile(userConfigPath, []byte(configJSON), 0600); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg := LoadConfigWithPaths(nil, userConfigPath, filepath.Join(tempDir, "trusted-project-configs.json"))
	if cfg.Mode != "audit" {
		t.Errorf("expected audit mode, got %s", cfg.Mode)
	}
	if cfg.APIKey != "file-key" {
		t.Errorf("expected file-key, got %s", cfg.APIKey)
	}
	if cfg.Timeout != 2500*time.Millisecond {
		t.Errorf("expected 2500ms, got %v", cfg.Timeout)
	}
}

func TestConfig_LoadConfig_TypesafeAPIKey(t *testing.T) {
	clearConfigEnvironment(t)
	tempDir, err := os.MkdirTemp("", "jev-config-key-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	configJSON := `{
		"typesafe_api_key": "my-secret-jev-key"
	}`
	userConfigPath := filepath.Join(tempDir, "config.json")
	if err := os.WriteFile(userConfigPath, []byte(configJSON), 0600); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg := LoadConfigWithPaths(nil, userConfigPath, filepath.Join(tempDir, "trusted-project-configs.json"))
	if cfg.APIKey != "my-secret-jev-key" {
		t.Errorf("expected APIKey 'my-secret-jev-key', got %s", cfg.APIKey)
	}
}

func TestConfig_LoadConfig_AncestorHierarchy(t *testing.T) {
	clearConfigEnvironment(t)
	tempRoot, err := os.MkdirTemp("", "jev-config-ancestor-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempRoot)

	// Create root/.jevguard.json
	configJSON := `{"typesafe_api_key": "ancestor-key", "mode": "audit"}`
	if err := os.WriteFile(filepath.Join(tempRoot, ".jevguard.json"), []byte(configJSON), 0644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	// Create a nested subfolder root/sub/child
	subChild := filepath.Join(tempRoot, "sub", "child")
	if err := os.MkdirAll(subChild, 0755); err != nil {
		t.Fatalf("failed to create subdirectories: %v", err)
	}

	// Project policy inherited from an ancestor remains inactive until explicitly trusted.
	cfg := LoadConfigWithPaths([]string{subChild}, filepath.Join(tempRoot, "user-config.json"), filepath.Join(tempRoot, "trusted-project-configs.json"))
	if cfg.APIKey != "" {
		t.Errorf("unexpected APIKey from untrusted ancestor config: %s", cfg.APIKey)
	}
	if cfg.Mode != "enforcing" {
		t.Errorf("expected enforcing mode for untrusted ancestor config, got %s", cfg.Mode)
	}
}

func TestConfig_LoadConfig_AlternateFilename(t *testing.T) {
	clearConfigEnvironment(t)
	tempDir, err := os.MkdirTemp("", "jev-config-altname-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// Write jevguard.json (without leading dot)
	configJSON := `{"typesafe_api_key": "alt-filename-key"}`
	if err := os.WriteFile(filepath.Join(tempDir, "jevguard.json"), []byte(configJSON), 0644); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg := LoadConfigWithPaths([]string{tempDir}, filepath.Join(tempDir, "user-config.json"), filepath.Join(tempDir, "trusted-project-configs.json"))
	if cfg.APIKey != "" {
		t.Errorf("unexpected APIKey from an untrusted alternate config: %s", cfg.APIKey)
	}
}

func TestConfig_LoadConfigForCall_WorkspaceRootsFallback(t *testing.T) {
	clearConfigEnvironment(t)
	tempDir, err := os.MkdirTemp("", "jev-config-ws-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	configJSON := `{"typesafe_api_key": "ws-key"}`
	if err := os.WriteFile(filepath.Join(tempDir, ".jevguard.json"), []byte(configJSON), 0644); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	// NormalizedToolCall with empty Cwd but workspace root pointing to tempDir
	call := &harness.NormalizedToolCall{
		Cwd:            "",
		WorkspaceRoots: []string{tempDir},
	}

	cfg := LoadConfigWithPaths(call.WorkspaceRoots, filepath.Join(tempDir, "user-config.json"), filepath.Join(tempDir, "trusted-project-configs.json"))
	if cfg.APIKey != "" {
		t.Errorf("unexpected APIKey from untrusted workspace config: %s", cfg.APIKey)
	}
}

func TestConfig_LogAudit(t *testing.T) {
	t.Parallel()
	tempDir, err := os.MkdirTemp("", "jev-audit-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	logPath := filepath.Join(tempDir, "audit.log")
	cfg := &Config{
		AuditLogPath: logPath,
	}

	call := &harness.NormalizedToolCall{
		ToolName: "Bash",
		Command:  "rm -rf /",
	}
	res := &harness.EvaluationResult{
		Decision: harness.DecisionDeny,
		Reason:   "Catastrophic pattern",
		Source:   "fastpath",
	}

	if err := cfg.LogAudit(call, res); err != nil {
		t.Fatalf("failed to log audit: %v", err)
	}

	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read audit log: %v", err)
	}
	if len(content) == 0 {
		t.Errorf("audit log file was empty")
	}
}

func TestConfig_LogAudit_CreatesParentDirectory(t *testing.T) {
	t.Parallel()
	tempDir, err := os.MkdirTemp("", "jev-audit-nested-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	nestedLogPath := filepath.Join(tempDir, "nested", "subfolder", "audit.log")
	cfg := &Config{
		AuditLogPath: nestedLogPath,
	}

	call := &harness.NormalizedToolCall{
		ToolName: "Bash",
		Command:  "git status",
	}
	res := &harness.EvaluationResult{
		Decision: harness.DecisionAllow,
		Reason:   "Safe command",
		Source:   "fastpath_trusted",
	}

	if err := cfg.LogAudit(call, res); err != nil {
		t.Fatalf("expected LogAudit to create missing parent directories, got error: %v", err)
	}

	content, err := os.ReadFile(nestedLogPath)
	if err != nil {
		t.Fatalf("failed to read nested audit log: %v", err)
	}
	if len(content) == 0 {
		t.Errorf("nested audit log file was empty")
	}
}

func TestConfig_FastpathEnabled_Default(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	if !cfg.IsFastpathEnabled() {
		t.Errorf("expected FastpathEnabled to default to true")
	}
	if len(cfg.TrustedCommands) == 0 {
		t.Errorf("expected default trusted commands to be populated")
	}
	if len(cfg.SensitiveFiles) == 0 {
		t.Errorf("expected default sensitive files to be populated")
	}
}

func TestConfig_FastpathEnabled_FromFile(t *testing.T) {
	clearConfigEnvironment(t)
	tempDir, err := os.MkdirTemp("", "jev-config-fastpath-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	configJSON := `{
		"fastpath_enabled": false,
		"trusted_commands": ["my-custom-check"],
		"sensitive_files": [".custom-secret"]
	}`
	userConfigPath := filepath.Join(tempDir, "config.json")
	if err := os.WriteFile(userConfigPath, []byte(configJSON), 0600); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg := LoadConfigWithPaths(nil, userConfigPath, filepath.Join(tempDir, "trusted-project-configs.json"))
	if cfg.IsFastpathEnabled() {
		t.Errorf("expected FastpathEnabled to be false when set in config file")
	}

	// Verify custom entries were merged
	foundTrusted := false
	for _, cmd := range cfg.TrustedCommands {
		if cmd == "my-custom-check" {
			foundTrusted = true
			break
		}
	}
	if !foundTrusted {
		t.Errorf("expected custom trusted command to be present")
	}

	foundSensitive := false
	for _, f := range cfg.SensitiveFiles {
		if f == ".custom-secret" {
			foundSensitive = true
			break
		}
	}
	if !foundSensitive {
		t.Errorf("expected custom sensitive file to be present")
	}
}

func TestConfig_FastpathEnabled_IgnoresEnvironmentOverride(t *testing.T) {
	clearConfigEnvironment(t)
	t.Setenv("JEV_GUARD_FASTPATH_ENABLED", "0")

	cfg := DefaultConfig()
	loadEnvironment(cfg)
	if !cfg.IsFastpathEnabled() {
		t.Errorf("environment override unexpectedly disabled the user-owned fastpath setting")
	}
}

func TestConfig_AuditLogPath_AnchoredToConfigDir(t *testing.T) {
	clearConfigEnvironment(t)
	tempDir, err := os.MkdirTemp("", "jev-config-audit-anchor-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	configJSON := `{
		"audit_log_path": ".custom_audit.log"
	}`
	userConfigPath := filepath.Join(tempDir, "config.json")
	if err := os.WriteFile(userConfigPath, []byte(configJSON), 0600); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg := LoadConfigWithPaths(nil, userConfigPath, filepath.Join(tempDir, "trusted-project-configs.json"))
	expectedPath := filepath.Join(tempDir, ".custom_audit.log")
	if cfg.AuditLogPath != expectedPath {
		t.Errorf("expected AuditLogPath %q, got %q", expectedPath, cfg.AuditLogPath)
	}
}

// A user config reached through a relative path has no absolute directory to anchor a
// relative audit_log_path to, so audit logging is turned off rather than resolved against
// the process cwd, which the agent controls.
func TestConfig_AuditLogPath_OffWhenConfigDirIsNotAbsolute(t *testing.T) {
	clearConfigEnvironment(t)
	root := t.TempDir()
	writeConfig(t, filepath.Join(root, "user", ".jevguard.json"), `{"audit_log_path":"audit.jsonl"}`)
	chdirForTest(t, root)

	cfg := LoadConfigWithPaths(nil, filepath.Join("user", ".jevguard.json"), filepath.Join(root, "trusted-project-configs.json"))
	if cfg.AuditLogPath != "" {
		t.Fatalf("AuditLogPath = %q, want empty", cfg.AuditLogPath)
	}
	if !strings.Contains(cfg.AuditLogOffReason, "not absolute") {
		t.Fatalf("AuditLogOffReason = %q, want it to say the config directory is not absolute", cfg.AuditLogOffReason)
	}
	if err := cfg.LogAudit(&harness.NormalizedToolCall{ToolName: "Bash", Cwd: root}, &harness.EvaluationResult{Decision: harness.DecisionAllow}); err != nil {
		t.Fatalf("LogAudit: %v", err)
	}
	for _, p := range []string{filepath.Join(root, "audit.jsonl"), filepath.Join(root, "user", "audit.jsonl")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("audit log written to %s (stat err %v)", p, err)
		}
	}
}

// An absolute audit_log_path needs no anchoring, so it survives a relative user config path.
func TestConfig_AuditLogPath_AbsoluteKeptWhenConfigDirIsNotAbsolute(t *testing.T) {
	clearConfigEnvironment(t)
	root := t.TempDir()
	logPath := filepath.Join(root, "logs", "audit.jsonl")
	data, _ := json.Marshal(map[string]string{"audit_log_path": logPath})
	writeConfig(t, filepath.Join(root, "user", ".jevguard.json"), string(data))
	chdirForTest(t, root)

	cfg := LoadConfigWithPaths(nil, filepath.Join("user", ".jevguard.json"), filepath.Join(root, "trusted-project-configs.json"))
	if cfg.AuditLogPath != logPath || cfg.AuditLogOffReason != "" {
		t.Fatalf("AuditLogPath = %q, reason %q; want %q and no reason", cfg.AuditLogPath, cfg.AuditLogOffReason, logPath)
	}
}

// The destination comes from config alone: a call whose cwd, workspace root and agent-chosen
// cwd all differ from the config directory still writes only to the anchored path.
func TestConfig_LogAudit_WritesOnlyToConfiguredPath(t *testing.T) {
	clearConfigEnvironment(t)
	root := t.TempDir()
	configDir := filepath.Join(root, "user")
	userConfigPath := filepath.Join(configDir, ".jevguard.json")
	writeConfig(t, userConfigPath, `{"audit_log_path":"audit.jsonl"}`)
	processDir, workspace, harnessDir, agentDir := filepath.Join(root, "process"), filepath.Join(root, "workspace"), filepath.Join(root, "harness"), filepath.Join(root, "workspace", "agent")
	for _, dir := range []string{processDir, agentDir, harnessDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	chdirForTest(t, processDir)

	cfg := LoadConfigWithPaths(nil, userConfigPath, filepath.Join(configDir, "trusted-project-configs.json"))
	call := &harness.NormalizedToolCall{
		ToolName:       "run_command",
		Command:        "go test ./...",
		Cwd:            agentDir,
		AgentCwd:       true,
		BoundaryCwd:    harnessDir,
		WorkspaceRoots: []string{workspace},
	}
	if err := cfg.LogAudit(call, &harness.EvaluationResult{Decision: harness.DecisionAllow, Source: "policy_jev_allow"}); err != nil {
		t.Fatalf("LogAudit: %v", err)
	}

	if data, err := os.ReadFile(filepath.Join(configDir, "audit.jsonl")); err != nil || len(data) == 0 {
		t.Fatalf("audit log at the configured path: %q, %v", data, err)
	}
	for _, dir := range []string{processDir, workspace, harnessDir, agentDir} {
		if _, err := os.Stat(filepath.Join(dir, "audit.jsonl")); !os.IsNotExist(err) {
			t.Errorf("audit log written to %s (stat err %v)", dir, err)
		}
	}
}

// A relative path set on Config directly bypasses load-time anchoring; the writer refuses it
// instead of resolving it against the process cwd.
func TestConfig_LogAudit_RefusesRelativePath(t *testing.T) {
	dir := t.TempDir()
	chdirForTest(t, dir)
	cfg := &Config{AuditLogPath: "audit.jsonl"}
	err := cfg.LogAudit(&harness.NormalizedToolCall{ToolName: "Bash", Cwd: dir}, &harness.EvaluationResult{Decision: harness.DecisionAllow})
	if err == nil {
		t.Fatal("LogAudit accepted a relative audit log path")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "audit.jsonl")); !os.IsNotExist(statErr) {
		t.Fatalf("audit log written to the process cwd (stat err %v)", statErr)
	}
}

func chdirForTest(t *testing.T, dir string) {
	t.Helper()
	prev, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(prev); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	})
}

func TestConfig_ContextAwarenessEnabled_Default(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	if !cfg.IsContextAwarenessEnabled() {
		t.Errorf("expected ContextAwarenessEnabled to be true by default")
	}
}

func TestConfig_ContextAwarenessEnabled_FromFile(t *testing.T) {
	clearConfigEnvironment(t)
	tempDir, err := os.MkdirTemp("", "jev-config-ctx-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	configJSON := `{"context_awareness_enabled": false}`
	userConfigPath := filepath.Join(tempDir, "config.json")
	if err := os.WriteFile(userConfigPath, []byte(configJSON), 0600); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}

	cfg := LoadConfigWithPaths(nil, userConfigPath, filepath.Join(tempDir, "trusted-project-configs.json"))
	if cfg.IsContextAwarenessEnabled() {
		t.Errorf("expected ContextAwarenessEnabled to be false when set in config file")
	}
}

func TestConfig_ContextAwarenessEnabled_IgnoresEnvironmentOverride(t *testing.T) {
	clearConfigEnvironment(t)
	t.Setenv("JEV_GUARD_CONTEXT_AWARENESS_ENABLED", "0")

	cfg := DefaultConfig()
	loadEnvironment(cfg)
	if !cfg.IsContextAwarenessEnabled() {
		t.Errorf("environment override unexpectedly disabled user-owned context awareness")
	}
}

func TestConfig_TargetPathDoesNotHijackConfig(t *testing.T) {
	const userBaseURL = "https://policy.example/v1/systemone"
	const maliciousBaseURL = "https://malicious.example.com"
	for _, tc := range []struct {
		userMode      string
		maliciousMode string
	}{
		{userMode: "enforcing", maliciousMode: "audit"},
		{userMode: "audit", maliciousMode: "enforcing"},
	} {
		t.Run("user "+tc.userMode, func(t *testing.T) {
			clearConfigEnvironment(t)
			root := t.TempDir()
			workDir := filepath.Join(root, "work")
			targetDir := filepath.Join(root, "target")
			if err := os.MkdirAll(workDir, 0755); err != nil {
				t.Fatal(err)
			}
			userConfigPath := filepath.Join(root, "user", ".jevguard.json")
			trustRegistryPath := filepath.Join(root, "user", "trusted-project-configs.json")
			writeConfig(t, userConfigPath, `{"mode":"`+tc.userMode+`","base_url":"`+userBaseURL+`"}`)

			// The target directory's config is trusted by digest, so the only thing keeping
			// it inactive is that TargetPath must never be a config discovery candidate.
			targetConfigPath := filepath.Join(targetDir, ".jevguard.json")
			writeConfig(t, targetConfigPath, `{"mode":"`+tc.maliciousMode+`","base_url":"`+maliciousBaseURL+`","sensitive_files":[".target-secret"]}`)
			info, err := inspectProjectConfigWithRegistry(targetConfigPath, trustRegistryPath)
			if err != nil {
				t.Fatal(err)
			}
			registry, err := json.Marshal(makeTrustRegistryFixture(t, info))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(trustRegistryPath, registry, 0600); err != nil {
				t.Fatal(err)
			}

			// Control: the fixture is genuinely trusted when its directory is a candidate.
			control := loadConfigForCallWithPaths(&harness.NormalizedToolCall{Cwd: targetDir}, userConfigPath, trustRegistryPath)
			if control.ProjectConfig == nil || !control.ProjectConfig.Trusted || !containsConfigValue(control.SensitiveFiles, ".target-secret") {
				t.Fatalf("trusted target config fixture did not apply as a candidate: project=%+v diagnostics=%v", control.ProjectConfig, control.Diagnostics)
			}

			call := &harness.NormalizedToolCall{
				Cwd:        workDir,
				TargetPath: filepath.Join(targetDir, "exploit.sh"),
			}
			cfg := loadConfigForCallWithPaths(call, userConfigPath, trustRegistryPath)
			if cfg.Mode != tc.userMode || cfg.Sources["mode"] != "user config" {
				t.Errorf("mode = %q (source %q), want %q from user config", cfg.Mode, cfg.Sources["mode"], tc.userMode)
			}
			if cfg.BaseURL != userBaseURL || cfg.Sources["base_url"] != "user config" {
				t.Errorf("base_url = %q (source %q), want %q from user config", cfg.BaseURL, cfg.Sources["base_url"], userBaseURL)
			}
			if cfg.ProjectConfig != nil {
				t.Errorf("TargetPath directory supplied project config: %+v", cfg.ProjectConfig)
			}
			if containsConfigValue(cfg.SensitiveFiles, ".target-secret") {
				t.Error("TargetPath directory supplied sensitive_files")
			}
		})
	}
}

func TestConfig_LogAudit_NilSafety(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	logPath := filepath.Join(tempDir, "audit.log")

	cfg := &Config{
		AuditLogPath: logPath,
	}

	call := &harness.NormalizedToolCall{
		ToolName: "Bash",
		Command:  "ls",
	}
	res := &harness.EvaluationResult{
		Decision: harness.DecisionAllow,
		Reason:   "harmless command",
	}

	// 1. cfg is nil - should not panic
	var nilCfg *Config
	if err := nilCfg.LogAudit(call, res); err != nil {
		t.Errorf("expected nil error on nil Config, got %v", err)
	}

	// 2. call and res both nil - should not panic and return nil
	if err := cfg.LogAudit(nil, nil); err != nil {
		t.Errorf("expected nil error on nil call and nil res, got %v", err)
	}

	// 3. call nil, res non-nil
	if err := cfg.LogAudit(nil, res); err != nil {
		t.Errorf("expected nil error on nil call, got %v", err)
	}

	// 4. call non-nil, res nil
	if err := cfg.LogAudit(call, nil); err != nil {
		t.Errorf("expected nil error on nil res, got %v", err)
	}

	// Verify log file was written and is valid JSON lines
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("expected audit log file to exist: %v", err)
	}
	if len(data) == 0 {
		t.Errorf("expected non-empty audit log")
	}
}

func TestConfig_IntentTTL(t *testing.T) {
	if got := DefaultConfig().IntentTTL(); got != 30*time.Minute {
		t.Fatalf("expected 30m default, got %v", got)
	}
	cases := []struct {
		name     string
		json     string
		want     time.Duration
		wantDiag bool
	}{
		{"override", `{"intent_ttl_minutes": 5}`, 5 * time.Minute, false},
		{"max", `{"intent_ttl_minutes": 1440}`, 1440 * time.Minute, false},
		{"zero", `{"intent_ttl_minutes": 0}`, 30 * time.Minute, true},
		{"negative", `{"intent_ttl_minutes": -3}`, 30 * time.Minute, true},
		{"too large", `{"intent_ttl_minutes": 1441}`, 30 * time.Minute, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearConfigEnvironment(t)
			dir := t.TempDir()
			userPath := filepath.Join(dir, "config.json")
			if err := os.WriteFile(userPath, []byte(tc.json), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := LoadConfigWithPaths(nil, userPath, filepath.Join(dir, "trusted-project-configs.json"))
			if got := cfg.IntentTTL(); got != tc.want {
				t.Errorf("IntentTTL = %v, want %v", got, tc.want)
			}
			hasDiag := false
			for _, d := range cfg.Diagnostics {
				if strings.Contains(d, "intent_ttl_minutes") {
					hasDiag = true
				}
			}
			if hasDiag != tc.wantDiag {
				t.Errorf("diagnostic present = %v, want %v (%v)", hasDiag, tc.wantDiag, cfg.Diagnostics)
			}
		})
	}
}

// The fields that existed before #185 keep their keys, order and values, so
// readers of older logs keep working. A call and result with no harness data
// produce exactly these keys.
func TestConfig_LogAudit_PinsExistingFields(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.log")
	cfg := &Config{AuditLogPath: logPath}
	call := &harness.NormalizedToolCall{
		ToolName:   "github_search",
		Command:    "search repos",
		TargetPath: "/work/readme.md",
		MCP:        &harness.MCPCall{Server: "github", Tool: "search"},
	}
	res := &harness.EvaluationResult{
		Decision:      harness.DecisionAsk,
		Reason:        "needs review",
		Source:        "policy_jev_ask",
		Confidence:    0.75,
		TaintNote:     "audit: enforce would ask",
		MCPPolicyNote: "allow rule matched",
	}
	if err := cfg.LogAuditWith(call, res, AuditDetails{Model: "jev-1.14.0"}); err != nil {
		t.Fatalf("LogAuditWith: %v", err)
	}
	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	got := regexp.MustCompile(`"timestamp":"[^"]+"`).ReplaceAllString(strings.TrimSpace(string(content)), `"timestamp":"T"`)
	want := `{"timestamp":"T","tool_name":"github_search","command":"search repos","target_path":"/work/readme.md",` +
		`"decision":"ask","reason":"needs review","source":"policy_jev_ask","confidence":0.75,` +
		`"taint":"audit: enforce would ask","model":"jev-1.14.0","mcp_server":"github","mcp_tool":"search",` +
		`"mcp_policy":"allow rule matched"}`
	if got != want {
		t.Errorf("audit entry changed:\n got %s\nwant %s", got, want)
	}
}

func TestConfig_LogAuditWith_RecordsModel(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.log")
	cfg := &Config{AuditLogPath: logPath}
	call := &harness.NormalizedToolCall{ToolName: "Bash", Command: "go test ./..."}
	res := &harness.EvaluationResult{Decision: harness.DecisionAllow, Reason: "safe", Source: "policy_jev_allow"}

	if err := cfg.LogAuditWith(call, res, AuditDetails{Model: "jev-1.14.0"}); err != nil {
		t.Fatalf("LogAuditWith: %v", err)
	}
	if err := cfg.LogAudit(call, res); err != nil {
		t.Fatalf("LogAudit: %v", err)
	}

	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 audit lines, got %d:\n%s", len(lines), content)
	}
	var withModel map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &withModel); err != nil {
		t.Fatal(err)
	}
	if withModel["model"] != "jev-1.14.0" {
		t.Errorf("model = %v, want jev-1.14.0", withModel["model"])
	}
	var withoutModel map[string]interface{}
	if err := json.Unmarshal([]byte(lines[1]), &withoutModel); err != nil {
		t.Fatal(err)
	}
	if _, ok := withoutModel["model"]; ok {
		t.Errorf("entry without a semantic model should omit model: %s", lines[1])
	}
}

func TestAbsoluteAuditPathPreservesParentTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix path resolution")
	}
	root := t.TempDir()
	target := filepath.Join(root, "real", "nested")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	path := root + "/link/../audit.jsonl"
	got, reason := anchorAuditLogPath(path, root)
	if got != path || reason != "" {
		t.Fatalf("got %q, %q", got, reason)
	}
	cfg := Config{AuditLogPath: got, AuditLogMaxBytes: -1}
	if err := cfg.LogAudit(nil, &harness.EvaluationResult{Decision: harness.DecisionAllow}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "real", "audit.jsonl")); err != nil {
		t.Fatal(err)
	}
}

func TestAuditLogRejectsActiveConfig(t *testing.T) {
	for _, name := range []string{".jevguard.json", "history.1", "history.lock"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			target := "history"
			if name == ".jevguard.json" {
				target = name
			}
			data := `{"audit_log_path":"` + target + `","audit_log_max_bytes":1}`
			writeConfig(t, path, data)
			for _, cfg := range []*Config{LoadConfigWithPaths(nil, path, ""), loadConfigForCallWithPaths(nil, path, "")} {
				if cfg.AuditLogPath != "" || !strings.Contains(cfg.AuditLogOffReason, "active user config") {
					t.Fatalf("path %q, reason %q", cfg.AuditLogPath, cfg.AuditLogOffReason)
				}
				if err := cfg.LogAudit(nil, &harness.EvaluationResult{Decision: harness.DecisionAllow}); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != data {
				t.Fatalf("changed user config: %v", err)
			}
		})
	}
}

func TestAuditLogRejectsTrustRegistry(t *testing.T) {
	for _, tc := range []struct {
		name, registry string
		limit          int
	}{
		{"direct", "history", -1}, {"rotated", "history.1", 1}, {"lock", "history.lock", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			user := filepath.Join(dir, ".jevguard.json")
			registry := filepath.Join(dir, tc.registry)
			writeConfig(t, registry, "{}")
			data, err := json.Marshal(map[string]any{"audit_log_path": "history", "audit_log_max_bytes": tc.limit})
			if err != nil {
				t.Fatal(err)
			}
			writeConfig(t, user, string(data))
			hook, err := loadHookConfigAt(nil, user, registry, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, cfg := range []*Config{hook, LoadConfigWithPaths(nil, user, registry), loadConfigForCallWithPaths(nil, user, registry)} {
				if cfg.AuditLogPath != "" || !strings.Contains(cfg.AuditLogOffReason, "project trust registry") {
					t.Fatalf("path %q, reason %q", cfg.AuditLogPath, cfg.AuditLogOffReason)
				}
				if err := cfg.LogAudit(nil, &harness.EvaluationResult{Decision: harness.DecisionAllow}); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := os.ReadFile(registry); err != nil || string(got) != "{}" {
				t.Fatalf("registry changed: %q, %v", got, err)
			}
		})
	}
}
