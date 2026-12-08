package harness

import "strings"

// patchFileMarkers are the apply_patch headers that name a file. Each is followed by the path.
var patchFileMarkers = []string{"*** Add File: ", "*** Delete File: ", "*** Update File: ", "*** Move to: "}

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
