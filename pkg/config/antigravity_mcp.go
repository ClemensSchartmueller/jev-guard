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
		cwd, realCwd, err = absoluteAndRealDirectory(call.Cwd)
		if err != nil {
			return uncertain
		}
	}
	withinWorkspace := false
	for _, root := range roots {
		absRoot, realRoot, err := absoluteAndRealDirectory(root)
		if err != nil {
			return uncertain
		}
		if _, within := pathWithinRoot(realRoot, realCwd); within {
			withinWorkspace = true
			if reason := checkMCPConfigLayers(cwd, realCwd, absRoot, realRoot, uncertain, antigravityMCPConfigConcern); reason != "" {
				return reason
			}
			continue
		}
		// Every declared root can define a server, including roots outside cwd.
		if reason := antigravityMCPConfigConcern(realRoot); reason != "" {
			return reason
		}
		if _, within := pathWithinRoot(absRoot, cwd); within {
			return uncertain
		}
	}
	if cwd != "" && !withinWorkspace {
		return uncertain
	}
	return ""
}

func antigravityMCPConfigConcern(layer string) string {
	const unreadable = "could not read workspace .agents/mcp_config.json"
	dir := filepath.Join(layer, ".agents")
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
