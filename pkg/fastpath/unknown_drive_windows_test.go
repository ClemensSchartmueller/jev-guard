//go:build windows

package fastpath

import (
	"testing"

	"jev-guard/pkg/harness"
)

// A drive-rooted target under a working directory without a drive letter is held locally,
// even when the user stated an intent that would otherwise hand a sensitive hit to the judge.
func TestFastPath_DriveRootedTargetWithUnknownDriveAsksDespiteIntent(t *testing.T) {
	t.Parallel()
	cwd := `\\server\share\repo`
	for _, intent := range []string{"", "inspect notes.txt"} {
		res := NewDefaultFilter().Evaluate(&harness.NormalizedToolCall{
			ToolName:       "Read",
			TargetPath:     "/repo/notes.txt",
			Cwd:            cwd,
			WorkspaceRoots: []string{cwd},
			UserIntent:     intent,
		})
		if res == nil || res.Decision != harness.DecisionAsk || res.Source != sourceBoundaryLimit {
			t.Fatalf("intent %q: expected ASK from %s, got %+v", intent, sourceBoundaryLimit, res)
		}
	}
}
