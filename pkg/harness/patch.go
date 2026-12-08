package harness

import (
	"path"
	"regexp"
	"strings"

	"jev-guard/internal/shell"
)

// patchFileMarkers are the apply_patch headers that name a file. Each is followed by the path.
var patchFileMarkers = []string{"*** Add File: ", "*** Delete File: ", "*** Update File: ", "*** Move to: "}

var patchDelimiter = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// powerShellQuoteChars are the typographic characters PowerShell treats as
// single (U+2018, U+2019, U+201A, U+201B) or double (U+201C, U+201D, U+201E) quotes.
const powerShellQuoteChars = "\u2018\u2019\u201a\u201b\u201c\u201d\u201e"

var powerShellQuotes = strings.NewReplacer(
	"\u2018", "'", "\u2019", "'", "\u201a", "'", "\u201b", "'",
	"\u201c", `"`, "\u201d", `"`, "\u201e", `"`,
)

func toolPatchTargets(h HarnessType, tool string, args map[string]interface{}, command string) ([]string, bool) {
	if strings.EqualFold(tool, "apply_patch") {
		var targets []string
		for _, text := range []string{command, stringArg(args, "input"), stringArg(args, "patch")} {
			if hasPatchBegin(text) {
				targets = append(targets, PatchFileTargets(text)...)
			}
		}
		return targets, false
	}
	if command == "" {
		return nil, false
	}
	if len(command) > shell.MaxCommandBytes {
		return nil, true
	}
	bash := h.UsesBash(tool)
	body, ok := bareShellPatch(command, bash)
	if !ok || !hasPatchBegin(body) {
		return nil, invokesShellPatch(command, bash)
	}
	targets := PatchFileTargets(body)
	return targets, len(targets) == 0
}

// invokesShellPatch distinguishes executable positions from patch names or
// markers passed as data. It shares the guard's shell wrapper and heredoc rules.
func invokesShellPatch(command string, bash bool) bool {
	reader := shell.NewReader()
	found := false
	visit := func(words []string) {
		if found {
			return
		}
		words = shell.UnwrapInvocation(words, reader)
		if len(words) == 0 {
			return
		}
		// An expanded suffix may leave just the literal command name.
		name, _, _ := strings.Cut(shell.ProgramName(words[0]), "$")
		switch ext := path.Ext(name); ext {
		case ".exe", ".cmd", ".bat", ".ps1":
			name = strings.TrimSuffix(name, ext)
		}
		found = name == "apply_patch" || name == "applypatch"
	}
	reader.VisitInvocations(command, 0, bash, visit)
	if !found && !bash && reader.Incomplete() == "" && strings.ContainsAny(command, powerShellQuoteChars) {
		reader.VisitInvocations(powerShellQuotes.Replace(command), 0, false, visit)
	}
	return found || reader.Incomplete() != ""
}

func stringArg(args map[string]interface{}, key string) string {
	value, _ := args[key].(string)
	return value
}

// bareShellPatch only accepts a patch whose literal body is fed directly to
// apply_patch by the shell, so its relative paths start at the call's workdir.
func bareShellPatch(command string, bash bool) (string, bool) {
	suffix, ok := strings.CutPrefix(strings.TrimLeft(command, " \t\n"), "apply_patch")
	if !ok || suffix == "" {
		return "", false
	}
	// PowerShell recognizes typographic quotes as shell syntax.
	if !bash && strings.ContainsAny(command, powerShellQuoteChars) {
		return "", false
	}
	arg := strings.TrimLeft(suffix, " \t")
	if delimiter, ok := strings.CutPrefix(arg, "<<"); ok {
		return heredocPatch(delimiter)
	}
	if arg == suffix {
		return "", false
	}
	arg = strings.TrimRight(arg, " \t\n")
	if len(arg) < 2 || arg[0] != arg[len(arg)-1] {
		return "", false
	}
	body := arg[1 : len(arg)-1]
	switch arg[0] {
	case '\'':
		if !strings.ContainsRune(body, '\'') {
			return body, true
		}
		if !bash && strings.ContainsRune(body, '`') {
			return "", false
		}
		// joinArgv writes an embedded apostrophe as a double-quoted word
		// fragment between two single-quoted fragments.
		parts := strings.Split(body, `'"'"'`)
		for _, part := range parts {
			if strings.ContainsRune(part, '\'') {
				return "", false
			}
		}
		return strings.Join(parts, "'"), true
	case '"':
		return body, !strings.ContainsAny(body, "\"$`\\")
	default:
		return "", false
	}
}

func heredocPatch(text string) (string, bool) {
	head, rest, ok := strings.Cut(text, "\n")
	if !ok {
		return "", false
	}
	delimiter := strings.Trim(head, " \t")
	quoted := len(delimiter) >= 2 && (delimiter[0] == '\'' || delimiter[0] == '"') && delimiter[0] == delimiter[len(delimiter)-1]
	if quoted {
		delimiter = delimiter[1 : len(delimiter)-1]
	}
	if !patchDelimiter.MatchString(delimiter) {
		return "", false
	}
	body := rest
	for rest != "" {
		line, tail, _ := strings.Cut(rest, "\n")
		if line == delimiter {
			body = body[:len(body)-len(rest)]
			return body, strings.Trim(tail, " \t\n") == "" &&
				(quoted || !strings.ContainsAny(body, "$`\\"))
		}
		rest = tail
	}
	return "", false
}

// PatchFileTargets returns the paths an apply_patch body names, read the way Codex's patch
// parser reads them: lines split on "\n" with a trailing "\r" dropped, surrounding whitespace
// (Unicode included) trimmed before a header is matched, and the path taken as the rest of
// the line. Codex trims less inside an update hunk, so this finds every file Codex can edit
// and possibly more, never fewer. Text that holds no header yields nothing.
func PatchFileTargets(text string) []string {
	if !strings.Contains(text, "*** ") {
		return nil
	}
	var targets []string
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		for _, marker := range patchFileMarkers {
			if path, ok := strings.CutPrefix(trimmed, marker); ok && path != "" {
				targets = append(targets, path)
				break
			}
		}
	}
	return targets
}

// hasPatchBegin reports whether text holds an apply_patch body: a line that is
// "*** Begin Patch" once trimmed, as Codex accepts it.
func hasPatchBegin(text string) bool {
	if !strings.Contains(text, "*** Begin Patch") {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "*** Begin Patch" {
			return true
		}
	}
	return false
}
