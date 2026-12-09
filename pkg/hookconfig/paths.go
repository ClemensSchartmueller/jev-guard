// Package hookconfig defines the harness files that can control jev-guard hooks.
package hookconfig

import "path/filepath"

// File is relative to a project root or the user's home directory. Install marks
// the default destination used by init; overrides are protected as well.
//
// ExactOnly marks a file protected only where a path names it, not from shell patterns: its
// directory name has no leading dot, so a broad pattern such as "*" would match it in every
// directory.
type File struct {
	Agent     string
	Project   string
	User      string
	Install   bool
	ExactOnly bool
}

// Files returns a fresh list so callers cannot change the security policy.
func Files() []File {
	return []File{
		{"claude", ".claude/settings.json", ".claude/settings.json", true, false},
		{"claude", ".claude/settings.local.json", ".claude/settings.local.json", false, false},
		{"codex", ".codex/hooks.json", ".codex/hooks.json", true, false},
		{"codex", ".codex/config.toml", ".codex/config.toml", false, false},
		{"antigravity", ".agents/hooks.json", ".gemini/config/hooks.json", true, false},
		// Antigravity also discovers customizations in these alternate directories.
		{"antigravity", ".agent/hooks.json", ".agent/hooks.json", false, false},
		{"antigravity", "_agents/hooks.json", "_agents/hooks.json", false, true},
		{"antigravity", "_agent/hooks.json", "_agent/hooks.json", false, true},
	}
}

// SettingsPath is the installer destination for the selected agent and scope.
func SettingsPath(agent, scope, cwd, home string) string {
	for _, file := range Files() {
		if file.Agent == agent && file.Install {
			if scope == "user" {
				return filepath.Join(home, filepath.FromSlash(file.User))
			}
			return filepath.Join(cwd, filepath.FromSlash(file.Project))
		}
	}
	return SettingsPath("antigravity", scope, cwd, home)
}
