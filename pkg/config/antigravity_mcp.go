package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"jev-guard/pkg/harness"
)

// AntigravityWorkspaceMCPConcern reports why a workspace config makes an MCP
// allow ineligible. Hooks name the server without identifying its config layer.
func AntigravityWorkspaceMCPConcern(call *harness.NormalizedToolCall) string {
	const uncertain = "could not locate workspace .agents/mcp_config.json layers"
	var roots []string
	for _, root := range call.WorkspaceRoots {
		if strings.TrimSpace(root) != "" {
			roots = append(roots, root)
		}
	}
	if len(roots) == 0 {
		fallback := call.RootBase()
		if strings.TrimSpace(fallback) == "" {
			return uncertain
		}
		roots = []string{fallback}
	}

	cwd, realCwd := "", ""
	if call.Cwd != "" {
		var err error
		cwd, realCwd, err = absoluteAndRealPath(call.Cwd)
		if err != nil {
			return uncertain
		}
	}
	withinWorkspace, realWithinWorkspace := false, false
	for _, root := range roots {
		absRoot, realRoot, err := absoluteAndRealPath(root)
		if err != nil {
			return uncertain
		}
		within, reason := checkAntigravityWorkspaceMCP(cwd, absRoot)
		if reason != "" {
			return reason
		}
		realWithin := within
		// Check both ancestor chains when the hook's paths use symlinks.
		if absRoot != realRoot || cwd != realCwd {
			realWithin, reason = checkAntigravityWorkspaceMCP(realCwd, realRoot)
			if reason != "" {
				return reason
			}
		}
		withinWorkspace = withinWorkspace || within
		realWithinWorkspace = realWithinWorkspace || realWithin
	}
	if cwd != "" && (!withinWorkspace || !realWithinWorkspace) {
		return uncertain
	}
	return ""
}

func absoluteAndRealPath(path string) (abs, real string, err error) {
	abs, err = filepath.Abs(path)
	if err != nil {
		return "", "", err
	}
	real, err = filepath.EvalSymlinks(abs)
	return abs, real, err
}

// Check every declared root, plus the ancestors of cwd within that root.
func checkAntigravityWorkspaceMCP(cwd, root string) (within bool, reason string) {
	rel, err := filepath.Rel(root, cwd)
	within = err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	if !within {
		rel = "."
	}
	for {
		dir := filepath.Join(root, rel, ".agents")
		if reason := antigravityMCPConfigConcern(dir); reason != "" {
			return within, reason
		}
		if rel == "." {
			return within, ""
		}
		rel = filepath.Dir(rel)
	}
}

func antigravityMCPConfigConcern(dir string) string {
	const unreadable = "could not read workspace .agents/mcp_config.json"
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil || !info.IsDir() {
		return unreadable
	}
	file, err := openRegularConfigFile(filepath.Join(dir, "mcp_config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		return unreadable
	}
	_ = file.Close()
	return "workspace .agents/mcp_config.json exists"
}
