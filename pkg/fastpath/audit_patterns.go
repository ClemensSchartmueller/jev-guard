package fastpath

import (
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
)

// Search filters without a directory component select basenames recursively.
// Resolve their base once, using the same directories as the search checks.
func (e *Evaluation) searchTargetsAuditFile(call *harness.NormalizedToolCall) bool {
	if len(e.ProtectedFiles) == 0 {
		return false
	}
	filters := searchFilters(call)
	if len(filters) == 0 {
		return false
	}
	dirs, err := searchFilterBaseDirs(call, e.Paths)
	if err != nil {
		return true
	}
	for _, filter := range filters {
		if filter.ok && auditPatternMatches(filter.value, dirs, e.ProtectedFiles, e.Paths, true) {
			return true
		}
	}
	return false
}

func auditPatternMatches(pattern string, dirs, files []string, paths *boundary.PathLookups, recursive bool) bool {
	if len(files) == 0 || pattern == "" {
		return false
	}
	if len(pattern) > maxPathLikeBytes {
		return true
	}
	forms, ok := expandBraces(pattern, maxPatternExpansions)
	if !ok {
		return true
	}
	for _, form := range forms {
		if auditGlobMatches(form, dirs, files, paths, recursive) {
			return true
		}
		if windows := strings.ReplaceAll(form, `\`, "/"); windows != form && auditGlobMatches(windows, dirs, files, paths, recursive) {
			return true
		}
	}
	return false
}

// Match the platform policy used for direct protected-file checks.
func auditPatternCase(s string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(s)
	}
	return s
}

func auditGlobMatches(pattern string, dirs, files []string, paths *boundary.PathLookups, recursive bool) bool {
	pattern = filepath.ToSlash(expandHome(pattern))
	if recursive && !strings.Contains(pattern, "/") {
		pattern = "**/" + pattern
	}
	// Split without cleaning: a symlink before ".." must be followed first.
	parent, leaf := path.Split(pattern)
	prefix := staticRelativeGlobPrefix(strings.TrimSuffix(parent, "/"))
	if filepath.IsAbs(pattern) {
		prefix = staticGlobPrefix(strings.TrimSuffix(parent, "/"))
		dirs = []string{""}
	}
	if len(dirs) == 0 {
		dirs = []string{""}
	}
	rest := auditPatternCase(strings.TrimPrefix(strings.TrimPrefix(pattern, prefix), "/"))
	for _, file := range files {
		if !targetsAuditName(auditPatternCase(leaf), auditPatternCase(filepath.Base(file))) {
			continue
		}
		target := pathComponents(auditPatternCase(filepath.ToSlash(file)))
		if len(target) == 0 {
			continue
		}
		for _, dir := range dirs {
			// Follow the literal prefix before matching the remaining components.
			root := boundary.JoinPath(dir, prefix)
			if root == "" {
				root = "."
			}
			canonical, err := paths.CanonicalizePath(root)
			if err != nil {
				return true
			}
			candidate := escapePattern(auditPatternCase(filepath.ToSlash(canonical))) + "/" + rest
			parts := pathComponents(candidate)
			if paths.ChargeWork(len(parts)*len(target)) != nil || componentsSingleOut(parts, target) {
				return true
			}
		}
	}
	return false
}

// A broad suffix filter such as *.jsonl also matches an unrelated stem
// with the same extensions. Only patterns that distinguish the name count.
func targetsAuditName(pattern, name string) bool {
	matched, exact := globMatch(pattern, name)
	if !matched || !exact || !hasGlobMeta(pattern) {
		return matched
	}
	control := []rune(name)
	for i, r := range control {
		if r == '.' && i > 0 {
			break
		}
		if r == '.' {
			continue
		}
		control[i] = 'q'
		if r == 'q' {
			control[i] = 'z'
		}
	}
	alsoMatches, exact := globMatch(pattern, string(control))
	return !exact || !alsoMatches
}
