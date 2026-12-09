package config

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"jev-guard/pkg/boundary"
)

// CodexProjectMCPConcern reports why the project configuration makes a Codex
// MCP allow ineligible. Codex layers configs between its repo and session
// directories. The call's working directory can be farther down that tree.
func CodexProjectMCPConcern(cwd, workspace string) string {
	const uncertain = "could not locate project .codex/config.toml layers"
	workspace, realWorkspace, err := absoluteAndRealDirectory(workspace)
	if err != nil {
		return uncertain
	}
	if cwd == "" {
		cwd = workspace
	}
	cwd, realCwd, err := absoluteAndRealDirectory(cwd)
	if err != nil {
		return uncertain
	}
	realRoot := boundary.FindGitRoot(realWorkspace)
	if realRoot == "" {
		realRoot = realWorkspace
	}
	root := realRoot
	if workspace != realWorkspace {
		root = boundary.FindGitRoot(workspace)
		if root == "" {
			root = workspace
		}
		resolvedRoot, err := filepath.EvalSymlinks(root)
		if _, within := pathWithinRoot(realRoot, resolvedRoot); err != nil || !within {
			return uncertain
		}
	}
	if _, within := pathWithinRoot(realRoot, realCwd); !within {
		return uncertain
	}
	return checkMCPConfigLayers(cwd, realCwd, root, realRoot, uncertain, codexMCPConfigConcern)
}

func codexMCPConfigConcern(layer string) string {
	const unreadable = "could not read project .codex/config.toml"
	dir := filepath.Join(layer, ".codex")
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil || !info.IsDir() {
		return unreadable
	}
	data, err := readConfigFile(filepath.Join(dir, "config.toml"))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		return unreadable
	}
	return inspectCodexMCPConfig(data)
}

const codexTOMLBareKey = `([A-Za-z0-9_-]+)`
const codexTOMLComment = `[ \t]*(#[\t -~]*)?$`

var (
	codexMCPDeclaration = regexp.MustCompile(`^(\[\[?[ \t]*)?(mcp_servers|"mcp_servers"|'mcp_servers')[ \t]*(\.|=|\])`)
	codexSimpleTable    = regexp.MustCompile(`^\[[ \t]*` + codexTOMLBareKey + `[ \t]*\]` + codexTOMLComment)
	codexSimpleSetting  = regexp.MustCompile(`^` + codexTOMLBareKey + `[ \t]*=[ \t]*("[^"\\]*"|'[^']*'|true|false|[+-]?(0|[1-9][0-9]{0,8}))` + codexTOMLComment)
	codexSimpleLine     = regexp.MustCompile(`^[\t -~]*$`)
)

// Accept only a small TOML subset with unambiguous keys and values. Any other
// syntax leaves the server provenance uncertain, including quoted or dotted
// keys that this check cannot resolve.
func inspectCodexMCPConfig(data []byte) string {
	const uncertain = "could not verify project .codex/config.toml is free of mcp_servers"
	if bytes.HasSuffix(data, []byte("\r")) {
		return uncertain
	}
	keys := make(map[string]bool)
	table := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.Trim(scanner.Text(), " \t")
		if !codexSimpleLine.MatchString(line) {
			return uncertain
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if codexMCPDeclaration.MatchString(line) {
			return "project .codex/config.toml defines mcp_servers"
		}
		key := ""
		if m := codexSimpleTable.FindStringSubmatch(line); m != nil {
			key = m[1]
			table = key + "."
		} else if m := codexSimpleSetting.FindStringSubmatch(line); m != nil {
			key = table + m[1]
		}
		if key == "" || keys[key] {
			return uncertain
		}
		keys[key] = true
	}
	if scanner.Err() != nil {
		return uncertain
	}
	return ""
}
