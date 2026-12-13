package fastpath

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"jev-guard/internal/shell"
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
			if strings.Contains("/"+rest+"/", "/../") {
				if auditParentMatches(canonical, rest, file, paths) {
					return true
				}
				continue
			}
			candidate := escapePattern(auditPatternCase(filepath.ToSlash(canonical))) + "/" + rest
			parts := pathComponents(candidate)
			// targetsAuditName already checked specificity, including Unicode stems.
			if paths.ChargeWork(len(parts)*len(target)) != nil || componentReach(parts, target)[len(parts)][len(target)] {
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

// A wildcard can select a symlink. Resolve each selected directory before
// applying a subsequent "..". Unbounded or unreadable walks are restrictive.
func auditParentMatches(root, rest, file string, paths *boundary.PathLookups) bool {
	dirs := []string{root}
	budget := maxPatternExpansions
	parts := strings.Split(rest, "/")
	for _, part := range parts[:len(parts)-1] {
		if part == "" || part == "." {
			continue
		}
		if part == "**" {
			return true
		}
		var next []string
		for _, dir := range dirs {
			names := []string{unescapePattern(part)}
			if hasGlobMeta(part) {
				info, err := os.Stat(dir)
				if err != nil {
					return true
				}
				if !info.IsDir() {
					continue
				}
				f, err := os.Open(dir)
				if err != nil {
					return true
				}
				names, err = f.Readdirnames(budget + 1)
				f.Close()
				if err != nil && !errors.Is(err, io.EOF) {
					return true
				}
			}
			budget -= len(names)
			if budget < 0 {
				return true
			}
			for _, name := range names {
				if hasGlobMeta(part) && !componentMatches(part, auditPatternCase(name)) {
					continue
				}
				resolved, err := paths.CanonicalizePath(boundary.JoinPath(dir, name))
				if err != nil {
					return true
				}
				next = append(next, resolved)
			}
		}
		dirs = next
	}
	for _, dir := range dirs {
		if auditPatternCase(filepath.Clean(dir)) == auditPatternCase(filepath.Dir(file)) {
			return true
		}
	}
	return false
}

// Expand signed numeric ranges within the same bound as brace alternatives.
// Unsigned distances avoid overflow across the signed integer endpoints.
func expandAuditNumbers(pattern string) (string, bool) {
	budget := maxPatternExpansions
	ok := true
	out := shell.BraceSequence.ReplaceAllStringFunc(pattern, func(match string) string {
		if !ok {
			return match
		}
		fields := strings.Split(match[1:len(match)-1], "..")
		if strings.ContainsAny(fields[0]+fields[1], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			return match
		}
		start, e1 := strconv.ParseInt(fields[0], 10, 64)
		end, e2 := strconv.ParseInt(fields[1], 10, 64)
		step := uint64(1)
		if len(fields) == 3 {
			n, err := strconv.ParseUint(strings.TrimPrefix(fields[2], "-"), 10, 64)
			if err != nil {
				ok = false
				return match
			}
			if n > 0 {
				step = n
			}
		}
		distance := uint64(end) - uint64(start)
		if start > end {
			distance = uint64(start) - uint64(end)
		}
		if e1 != nil || e2 != nil || distance/step >= uint64(budget) {
			ok = false
			return match
		}
		width := 0
		for _, s := range fields[:2] {
			digits := strings.TrimPrefix(s, "-")
			if len(digits) > 1 && digits[0] == '0' {
				width = max(len(fields[0]), len(fields[1]))
			}
		}
		count := int(distance/step) + 1
		if width > maxPathLikeBytes/count {
			ok = false
			return match
		}
		budget /= count
		values := make([]string, count)
		for i := range values {
			values[i] = fmt.Sprintf("%0*d", width, start)
			if start > end {
				start -= int64(step)
			} else {
				start += int64(step)
			}
		}
		if count == 1 {
			return values[0]
		}
		return "{" + strings.Join(values, ",") + "}"
	})
	return out, ok
}
