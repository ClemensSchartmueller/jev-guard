package fastpath

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"jev-guard/pkg/boundary"
	"jev-guard/pkg/harness"
)

// searchWorkspace returns a temp workspace holding a source file and a dummy .env.
func searchWorkspace(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range map[string]string{"main.go": "package main", ".env": "DUMMY=1"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func claudeSearchCall(t *testing.T, root, tool string, args map[string]interface{}) *harness.NormalizedToolCall {
	t.Helper()
	payload, err := json.Marshal(map[string]interface{}{"tool_name": tool, "cwd": root, "tool_input": args})
	if err != nil {
		t.Fatal(err)
	}
	call, err := harness.ParsePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	return call
}

func antigravitySearchCall(t *testing.T, root, tool string, args map[string]interface{}) *harness.NormalizedToolCall {
	t.Helper()
	payload, err := json.Marshal(map[string]interface{}{
		"toolCall":       map[string]interface{}{"name": tool, "args": args},
		"workspacePaths": []string{root},
	})
	if err != nil {
		t.Fatal(err)
	}
	call, err := harness.ParsePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	return call
}

func isTrustedAllow(result *harness.EvaluationResult) bool {
	return result != nil && result.Decision == harness.DecisionAllow
}

// Invariant 1: a file filter that could select a sensitive file never gets a local ALLOW.
func TestSearchFilterThatCanSelectSensitiveFileIsNotAllowed(t *testing.T) {
	t.Parallel()
	root := searchWorkspace(t)
	cases := map[string]*harness.NormalizedToolCall{
		"Grep glob .env*":           claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": ".env*"}),
		"Grep glob .en?":            claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": ".en?"}),
		"Grep glob bracket":         claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": ".[e]nv"}),
		"Grep glob star":            claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "*"}),
		"Grep glob any pem":         claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "**/*.pem"}),
		"Grep glob brace":           claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "*.{env,key}"}),
		"Grep glob json":            claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "*.json"}),
		"Grep glob dir wildcard":    claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": ".ss?/*.go"}),
		"Grep glob upper case":      claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": ".ENV*"}),
		"Grep type json":            claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "type": "json"}),
		"Grep type sh":              claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "type": "sh"}),
		"Grep type unknown":         claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "type": "secrets"}),
		"Grep glob list space":      claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "*.go .en?"}),
		"Grep glob list comma":      claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "*.go,*"}),
		"Grep no filter":            claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root}),
		"Grep empty glob":           claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": ""}),
		"Grep whitespace glob":      claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "   "}),
		"Grep comma glob":           claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": ","}),
		"Grep padded star":          claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": " *"}),
		"Grep comma star":           claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": ",*"}),
		"Grep exclude only":         claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "!*.md"}),
		"Grep padded exclude":       claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": " !*.md"}),
		"Grep double slash star":    claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "*//"}),
		"Grep double slash glob":    claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "**//"}),
		"Grep missing path":         claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": filepath.Join(root, "nope")}),
		"grep_search no Includes":   antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "KEY"}),
		"grep_search empty Include": antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "KEY", "Includes": []interface{}{""}}),
		"grep_search Excludes only": antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "KEY", "Excludes": []interface{}{"*.md"}}),
		"Grep glob non-string":      claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": []interface{}{"*.go", 7}}),
		"Glob pattern .env*":        claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": ".env*", "path": root}),
		"Glob pattern everything":   claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "**/*", "path": root}),
		"Glob pattern id_rsa":       claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "**/id_*", "path": root}),
		"grep_search Includes env":  antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "KEY", "Includes": []interface{}{"*.go", ".env*"}}),
		"grep_search Includes star": antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "KEY", "Includes": []interface{}{"*"}}),
		"find_by_name Pattern":      antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "*.pem"}),
		"find_by_name Extensions":   antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "*", "Extensions": []interface{}{"env"}}),
		"find_by_name padded ext":   antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "*", "Extensions": []interface{}{" env"}}),
		"find_by_name empty ext":    antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "*", "Extensions": []interface{}{""}}),
		"find_by_name dot ext":      antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "*", "Extensions": []interface{}{"."}}),
		"find_by_name nonstr pat":   antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": 123, "Extensions": []interface{}{"go"}}),
		"find_by_name overlong pat": antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "../../" + strings.Repeat("a", maxPathLikeBytes), "Extensions": []interface{}{"go"}}),
		"find_by_name many braces":  antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": strings.Repeat("{a,b}", 7) + "/*.go", "Extensions": []interface{}{"go"}}),
		"find_by_name ext only":     antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Extensions": []interface{}{"key"}}),
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			if result := NewDefaultFilter().Evaluate(call); isTrustedAllow(result) {
				t.Fatalf("filter that can select a sensitive file must not be allowed, got %+v", result)
			}
		})
	}
}

// A filter that names a sensitive file is treated like a sensitive target: ASK without intent,
// and also reported to the taint gate.
func TestSearchFilterNamingSensitiveFileAsks(t *testing.T) {
	t.Parallel()
	root := searchWorkspace(t)
	for name, call := range map[string]*harness.NormalizedToolCall{
		"Grep glob .env*":         claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": ".env*"}),
		"Glob pattern pem":        claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "**/*.pem", "path": root}),
		"grep_search Includes":    antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "KEY", "Includes": []interface{}{"*.{env,go}"}}),
		"find_by_name Extensions": antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Extensions": []interface{}{"key"}}),
	} {
		t.Run(name, func(t *testing.T) {
			result := NewDefaultFilter().Evaluate(call)
			if result == nil || result.Decision != harness.DecisionAsk || result.Source != "fastpath_sensitive" {
				t.Fatalf("expected fastpath_sensitive ASK, got %+v", result)
			}
			if NewDefaultFilter().SensitiveReason(call) == "" {
				t.Fatal("SensitiveReason must report the filter")
			}
		})
	}
}

// Invariant 2: a pattern that leaves the searched directory is boundary-checked.
func TestSearchPatternOutsideWorkspaceIsNotAllowed(t *testing.T) {
	t.Parallel()
	root := searchWorkspace(t)
	outside := filepath.ToSlash(filepath.Join(t.TempDir(), "*.go"))
	cases := map[string]*harness.NormalizedToolCall{
		"Glob absolute outside":     claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": outside, "path": root}),
		"Glob padded absolute":      claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": " " + outside, "path": root}),
		"Glob root":                 claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "/*.go", "path": root}),
		"Glob parent":               claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "../*.go", "path": root}),
		"Glob padded parent":        claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": " ../*.go", "path": root}),
		"Glob brace parent":         claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "{..,src}/*.go", "path": root}),
		"Glob brace split dots":     claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": ".{.,a}/**/*.go", "path": root}),
		"Glob brace absolute":       claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "{" + outside + ",src/*.go}", "path": root}),
		"Glob brace home":           claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "{~,src}/*.go", "path": root}),
		"Glob nested parent":        claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "src/../../*.go", "path": root}),
		"Glob home":                 claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "~/*.go", "path": root}),
		"Glob padded home":          claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": " ~/*.go", "path": root}),
		"Grep glob parent":          claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "KEY", "path": root, "glob": "../**/*.go"}),
		"grep_search Includes abs":  antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "KEY", "Includes": []interface{}{outside}}),
		"find_by_name Pattern home": antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "~/*.go"}),
		"find_by_name brace parent": antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "{..,src}/*.go", "Extensions": []interface{}{"go"}}),
	}
	if runtime.GOOS == "windows" {
		cases["Glob drive"] = claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": `C:\*.go`, "path": root})
		cases["Glob backslash parent"] = claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": `..\*.go`, "path": root})
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			if result := NewDefaultFilter().Evaluate(call); isTrustedAllow(result) {
				t.Fatalf("pattern outside the workspace must not be allowed, got %+v", result)
			}
		})
	}

	t.Run("relative symlink prefix", func(t *testing.T) {
		outsideDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(outsideDir, "canary.go"), []byte("package canary"), 0o600); err != nil {
			t.Fatal(err)
		}
		linkName := "extlink"
		linkOrSkip(t, outsideDir, filepath.Join(root, linkName))

		subDir := filepath.Join(root, "sub")
		if err := os.MkdirAll(subDir, 0o700); err != nil {
			t.Fatal(err)
		}
		linkOrSkip(t, outsideDir, filepath.Join(subDir, linkName))

		relPattern := linkName + "/*.go"
		dotRelPattern := "./" + relPattern
		braceRelPattern := "{" + linkName + ",src}/*.go"

		symlinkCases := map[string]*harness.NormalizedToolCall{
			"Glob relative link":          claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": relPattern, "path": root}),
			"Glob dot relative link":      claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": dotRelPattern, "path": root}),
			"Glob brace relative link":    claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": braceRelPattern, "path": root}),
			"Glob subdir target link":     claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": relPattern, "path": subDir}),
			"Glob rel subdir target link": claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": relPattern, "path": "sub"}),
			"Grep relative link":          claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "MARKER", "path": root, "glob": relPattern}),
			"Grep dot relative link":      claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "MARKER", "path": root, "glob": dotRelPattern}),
			"Grep brace relative link":    claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "MARKER", "path": root, "glob": braceRelPattern}),
			"Grep subdir target link":     claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "MARKER", "path": subDir, "glob": relPattern}),
			"grep_search relative link":   antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "MARKER", "Includes": []interface{}{relPattern}}),
			"grep_search dot link":        antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "MARKER", "Includes": []interface{}{dotRelPattern}}),
			"grep_search brace link":      antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "MARKER", "Includes": []interface{}{braceRelPattern}}),
			"grep_search subdir link":     antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": subDir, "Query": "MARKER", "Includes": []interface{}{relPattern}}),
			"find_by_name relative link":  antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": relPattern}),
			"find_by_name dot link":       antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": dotRelPattern}),
			"find_by_name brace link":     antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": braceRelPattern}),
			"find_by_name subdir link":    antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": subDir, "Pattern": relPattern}),
		}
		if runtime.GOOS == "windows" {
			symlinkCases["Glob backslash relative link"] = claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": linkName + `\*.go`, "path": root})
		}
		for name, call := range symlinkCases {
			t.Run(name, func(t *testing.T) {
				result := NewDefaultFilter().Evaluate(call)
				if result == nil || result.Decision != harness.DecisionAsk || result.Source != "fastpath_boundary" {
					t.Fatalf("expected fastpath_boundary ASK, got %+v", result)
				}
			})
		}
	})
}

// Invariants 3 and 4: narrow filters, contained absolute patterns and Grep's content pattern
// keep the fast-path ALLOW.
func TestNarrowSearchFiltersStayAllowed(t *testing.T) {
	t.Parallel()
	root := searchWorkspace(t)
	inside := filepath.ToSlash(filepath.Join(root, "src")) + "/**/*.go"
	cases := map[string]*harness.NormalizedToolCall{
		"Grep glob go":              claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "func", "path": root, "glob": "*.go"}),
		"Grep glob src go":          claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "func", "path": root, "glob": "src/*.go"}),
		"Grep glob ts tree":         claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "func", "path": root, "glob": "src/**/*.ts"}),
		"Grep glob brace":           claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "func", "path": root, "glob": "*.{ts,tsx}"}),
		"Grep glob list":            claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "func", "path": root, "glob": "*.go *.md,*.ts"}),
		"Grep glob and exclusion":   claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "func", "path": root, "glob": "*.go,!*_test.go"}),
		"Grep type go":              claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "func", "path": root, "type": "go"}),
		"Grep content regex .env":   claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": ".env", "path": root, "glob": "*.go"}),
		"Grep single file":          claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "func", "path": filepath.Join(root, "main.go")}),
		"Grep single file glob":     claudeSearchCall(t, root, "Grep", map[string]interface{}{"pattern": "func", "path": filepath.Join(root, "main.go"), "glob": "main.go"}),
		"grep_search single file":   antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": filepath.Join(root, "main.go"), "Query": "func"}),
		"Glob md":                   claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "**/*.md", "path": root}),
		"Glob src go":               claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "src/*.go", "path": root}),
		"Glob absolute inside":      claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": inside, "path": root}),
		"grep_search Includes go":   antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "func", "Includes": []interface{}{"*.go", "*.md"}}),
		"grep_search Excludes env":  antigravitySearchCall(t, root, "grep_search", map[string]interface{}{"SearchPath": root, "Query": "func", "Includes": []interface{}{"*.go"}, "Excludes": []interface{}{".env*"}}),
		"find_by_name Pattern go":   antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "*_test.go"}),
		"find_by_name Extensions":   antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "*", "Extensions": []interface{}{"go", "ts"}}),
		"find_by_name Type is kind": antigravitySearchCall(t, root, "find_by_name", map[string]interface{}{"SearchDirectory": root, "Pattern": "*.go", "Type": "file"}),
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			result := NewDefaultFilter().Evaluate(call)
			if result == nil || result.Decision != harness.DecisionAllow || result.Source != "fastpath_trusted" {
				t.Fatalf("expected trusted ALLOW, got %+v", result)
			}
		})
	}
}

func TestStaticGlobPrefixes(t *testing.T) {
	t.Parallel()
	relCases := []struct {
		in, want string
	}{
		{"*.go", ""},
		{"**/*.md", ""},
		{"{extlink,src}/*.go", ""},
		{"extlink/*.go", "extlink"},
		{"./extlink/*.go", "./extlink"},
		{"sub/extlink/*.go", "sub/extlink"},
		{"extlink/canary.go", "extlink/canary.go"},
		{"", ""},
	}
	for _, tc := range relCases {
		if got := staticRelativeGlobPrefix(tc.in); got != tc.want {
			t.Errorf("staticRelativeGlobPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	absCases := []struct {
		in, want string
	}{
		{"/*.go", "/"},
		{"/tmp/foo/*.go", "/tmp/foo"},
		{"C:/*.go", "C:/"},
		{"C:/foo/*.go", "C:/foo"},
	}
	for _, tc := range absCases {
		if got := staticGlobPrefix(tc.in); got != tc.want {
			t.Errorf("staticGlobPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

type relativeLimitChecker struct {
	targetPrefix string
}

func (c relativeLimitChecker) IsPathContained(targetPath string, _ string) (bool, error) {
	if targetPath == c.targetPrefix {
		return false, boundary.ErrResolutionLimit
	}
	return true, nil
}

func TestRelativeSearchFilterPropagatesResolutionLimit(t *testing.T) {
	t.Parallel()
	root := searchWorkspace(t)
	call := claudeSearchCall(t, root, "Glob", map[string]interface{}{"pattern": "extlink/*.go", "path": root})
	filter := NewFilter(relativeLimitChecker{targetPrefix: "extlink"}, nil)
	result := filter.Evaluate(call)
	if result == nil || result.Decision != harness.DecisionAsk || result.Source != sourceBoundaryLimit {
		t.Fatalf("expected boundary_limit ASK, got %+v", result)
	}
	if _, _, err := filter.checkSearchFilters(call, newScopedEvaluation()); !errors.Is(err, boundary.ErrResolutionLimit) {
		t.Fatalf("expected boundary.ErrResolutionLimit, got %v", err)
	}
}

func TestRelativeFilterFileParentPreservesSymlinkTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path traversal")
	}
	root := t.TempDir()
	deep := filepath.Join(root, "nested", "deep")
	if err := os.MkdirAll(deep, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nested", "main.go"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(deep, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "main.go")); err != nil {
		t.Fatal(err)
	}
	call := claudeSearchCall(t, root, "Grep", map[string]interface{}{"path": "link/../main.go", "pattern": "func", "glob": "main.go"})
	if got := NewDefaultFilter().Evaluate(call); got == nil || got.Decision != harness.DecisionAllow {
		t.Fatalf("expected contained file ALLOW, got %+v", got)
	}
}

func TestRelativeFilterBaseLookupBudget(t *testing.T) {
	root := searchWorkspace(t)
	call := claudeSearchCall(t, root, "Glob", map[string]interface{}{"path": root, "pattern": "{src,lib}/*.go,docs/*.md"})
	filter := NewFilter(relativeLimitChecker{}, nil)
	for _, remaining := range []int{0, boundary.ResolvePathLength(root)} {
		e := newScopedEvaluation()
		if err := e.Paths.ChargeWork(boundary.WorkBudget - remaining); err != nil {
			t.Fatal(err)
		}
		reason, _, err := filter.checkSearchFilters(call, e)
		if remaining == 0 && !errors.Is(err, boundary.ErrResolutionLimit) || remaining > 0 && (err != nil || reason != "") {
			t.Fatalf("remaining %d: reason %q, err %v", remaining, reason, err)
		}
	}
}
