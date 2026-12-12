package fastpath

import (
	"strconv"
	"strings"
	"testing"

	"jev-guard/pkg/harness"
)

func TestWindowsDriveFromMSYS(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		"/c/Users/x/data": "c:/Users/x/data",
		"/D":              "D:",
		"/d/":             "d:/",
		"/usr/bin":        "",
		"c/Users":         "",
		"":                "",
	} {
		if got := windowsDriveFromMSYS(input); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
}

func BenchmarkTranscriptGuardTypicalCommand(b *testing.B) {
	call := &harness.NormalizedToolCall{Command: `git log --oneline -5 && go test ./pkg/... 2>&1 | tail -20`, Cwd: b.TempDir()}
	for range b.N {
		CheckTranscriptTampering(call)
	}
}

func BenchmarkTranscriptGuardLargeCommand(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("cat > out.txt <<'EOF'\n")
	for i := 0; sb.Len() < 1<<20; i++ {
		sb.WriteString("some/path/word" + strings.Repeat("x", i%7) + " ")
	}
	call := &harness.NormalizedToolCall{Command: sb.String(), Cwd: b.TempDir()}
	for range b.N {
		CheckTranscriptTampering(call)
	}
}

func BenchmarkTranscriptGuardLargeDistinctCommand(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("cat > out.txt <<'EOF'\n")
	for i := 0; sb.Len() < 1<<20; i++ {
		sb.WriteString("dir/sub/segment-padding-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/word")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("=val")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:x ")
	}
	call := &harness.NormalizedToolCall{Command: sb.String(), Cwd: b.TempDir()}
	b.ResetTimer()
	for range b.N {
		if res := CheckTranscriptTampering(call); res != nil {
			b.Fatalf("expected nil result for within-limit 1 MiB distinct command, got %+v", res)
		}
	}
}

func BenchmarkTranscriptGuardLargeDistinctOverLimitCommand(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("cat > out.txt <<'EOF'\n")
	for i := 0; sb.Len() < 1<<20; i++ {
		sb.WriteString("dir/sub/word")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("=val")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString(":x ")
	}
	call := &harness.NormalizedToolCall{Command: sb.String(), Cwd: b.TempDir()}
	b.ResetTimer()
	for range b.N {
		res := CheckTranscriptTampering(call)
		if res == nil || res.Decision != harness.DecisionAsk || res.Source != sourceTranscriptGuardLimit {
			b.Fatalf("expected %s ask for over-limit 1 MiB distinct command, got %+v", sourceTranscriptGuardLimit, res)
		}
	}
}
