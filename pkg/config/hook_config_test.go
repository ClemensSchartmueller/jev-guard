package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
)

func TestLoadHookConfigAt(t *testing.T) {
	clearConfigEnvironment(t)
	const valid = `{"mode":"audit","taint_mode":"off","audit_log_path":"audit.jsonl","fastpath_enabled":false}`
	const invalid = `{"mode":"audit","taint_mode":"off","timeout_ms":"invalid"}`
	for _, tc := range []struct {
		name      string
		file      string
		unsafe    bool
		post      bool
		wantError string
	}{
		{name: "first launch"},
		{name: "existing policy", file: valid},
		{name: "invalid policy", file: invalid, wantError: "invalid user config"},
		{name: "unsafe path", unsafe: true, wantError: "must be a regular file"},
		{name: "post tool use after failed startup", file: invalid, post: true, wantError: "invalid user config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			userPath := userConfigPathForHome(t.TempDir())
			dir := filepath.Dir(userPath)
			registryPath := filepath.Join(dir, "trusted-project-configs.json")
			call := &harness.NormalizedToolCall{Cwd: t.TempDir()}
			switch {
			case tc.unsafe:
				if err := os.MkdirAll(userPath, 0700); err != nil {
					t.Fatal(err)
				}
			case tc.file != "":
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(userPath, []byte(tc.file), 0600); err != nil {
					t.Fatal(err)
				}
			}

			cfg, err := loadHookConfigAt(call, userPath, registryPath, new(boundary.PathLookups), tc.post)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("load error = %v, want %q", err, tc.wantError)
				}
				if !tc.post && cfg != nil {
					t.Fatal("startup failure returned a policy for PreToolUse")
				}
			} else if err != nil {
				t.Fatal(err)
			}

			if tc.wantError == "" || tc.post {
				if cfg == nil {
					t.Fatal("expected a loaded policy")
				}
				// The old hook loaded policy from disk after the startup check.
				want := loadConfigForCallWithPaths(call, userPath, registryPath)
				if tc.post {
					// The new loader reports the failure as an error instead of
					// reading the rejected file again to produce a diagnostic.
					want.Diagnostics = nil
					if cfg.Mode != "enforcing" || cfg.EffectiveTaintMode() != TaintModeAudit {
						t.Fatal("PostToolUse did not use built-in policy")
					}
				}
				if tc.file == "" && (cfg.Mode != "enforcing" || cfg.Sources["mode"] != "user config") {
					t.Fatal("first launch did not load the generated enforcing policy")
				}
				if !reflect.DeepEqual(cfg, want) {
					t.Errorf("hook policy = %+v, want %+v", cfg, want)
				}
			}
			if !tc.unsafe {
				data, readErr := os.ReadFile(userPath)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if tc.file != "" && string(data) != tc.file {
					t.Errorf("existing user config changed to %q", data)
				}
			}
		})
	}
}
