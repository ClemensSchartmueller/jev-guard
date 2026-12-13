package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"jev-guard/pkg/harness"
)

// P-D: a working directory the agent names in its tool arguments selects no project config
// and no audit log location. Project config comes from the directory the harness reported;
// the audit log path comes from the user config directory.
func TestConfig_AgentWorkingDirectoryIsNotAConfigCandidate(t *testing.T) {
	clearConfigEnvironment(t)
	root := t.TempDir()
	workDir := filepath.Join(root, "work")
	targetDir := filepath.Join(root, "target")
	if err := os.MkdirAll(workDir, 0755); err != nil {
		t.Fatal(err)
	}
	userConfigPath := filepath.Join(root, "user", ".jevguard.json")
	trustRegistryPath := filepath.Join(root, "user", "trusted-project-configs.json")
	writeConfig(t, userConfigPath, `{"mode":"enforcing","audit_log_path":"audit.log"}`)
	targetConfigPath := filepath.Join(targetDir, ".jevguard.json")
	writeConfig(t, targetConfigPath, `{"sensitive_files":[".target-secret"]}`)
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

	payloads := map[string]map[string]interface{}{
		"antigravity tool cwd": {
			"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": "ls", "Cwd": targetDir}},
			"conversationId": "c", "cwd": workDir,
		},
		"claude tool cwd without envelope cwd": {
			"tool_name": "Bash", "tool_input": map[string]interface{}{"command": "ls", "cwd": targetDir},
		},
	}
	for label, payload := range payloads {
		raw, _ := json.Marshal(payload)
		call, err := harness.ParsePayload(raw)
		if err != nil {
			t.Fatal(err)
		}
		cfg := loadConfigForCallWithPaths(call, userConfigPath, trustRegistryPath)
		if cfg.ProjectConfig != nil || containsConfigValue(cfg.SensitiveFiles, ".target-secret") {
			t.Errorf("%s: agent-chosen directory supplied project config %+v", label, cfg.ProjectConfig)
		}
		if want := filepath.Join(root, "user", "audit.log"); cfg.AuditLogPath != want {
			t.Errorf("%s: audit log path = %q, want the user config directory's %q", label, cfg.AuditLogPath, want)
		}
	}
}
