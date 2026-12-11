package transcript

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const convID = "abc-123"

func setup(t *testing.T, body string) (path, home string) {
	t.Helper()
	home = t.TempDir()
	dir := filepath.Join(home, ".gemini", "antigravity", "brain", convID, ".system_generated", "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "transcript.jsonl")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, home
}

const model = `{"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","step_index":2,"content":"thinking"}` + "\n"

func user(text string) string {
	return `{"type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","step_index":1,"content":"` + text + `"}` + "\n"
}

func TestLatestUserInput_FoundAmongModelRecords(t *testing.T) {
	t.Parallel()
	p, h := setup(t, user("fix the bug")+model+model)
	got, err := LatestUserInput(p, convID, h)
	if err != nil || got != "fix the bug" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLatestUserInput_LastWins(t *testing.T) {
	t.Parallel()
	p, h := setup(t, user("first")+model+user("second")+model)
	got, err := LatestUserInput(p, convID, h)
	if err != nil || got != "second" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLatestUserInput_PathOutsideExpected(t *testing.T) {
	t.Parallel()
	_, h := setup(t, user("x"))
	other := filepath.Join(t.TempDir(), "transcript.jsonl")
	if err := os.WriteFile(other, []byte(user("x")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LatestUserInput(other, convID, h); err == nil {
		t.Fatal("expected error")
	}
}

func TestLatestUserInput_MismatchedConversationID(t *testing.T) {
	t.Parallel()
	p, h := setup(t, user("x"))
	if _, err := LatestUserInput(p, "other-id", h); err == nil {
		t.Fatal("expected error")
	}
}

func TestLatestUserInput_TraversalID(t *testing.T) {
	t.Parallel()
	p, h := setup(t, user("x"))
	for _, id := range []string{"../x", "a/b", "", strings.Repeat("a", 129)} {
		if _, err := LatestUserInput(p, id, h); err == nil {
			t.Errorf("expected error for id %q", id)
		}
	}
}

func TestLatestUserInput_TruncatedContent(t *testing.T) {
	t.Parallel()
	rec := `{"type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","content":"half","truncated_fields":["content"]}` + "\n"
	p, h := setup(t, user("older")+rec)
	got, err := LatestUserInput(p, convID, h)
	if err == nil || errors.Is(err, ErrNoUserInput) || !errors.Is(err, ErrUnusableUserInput) {
		t.Fatalf("expected truncation error wrapping ErrUnusableUserInput, got %q, %v", got, err)
	}
}

func TestLatestUserInput_NoUserInput(t *testing.T) {
	t.Parallel()
	p, h := setup(t, model+model)
	if _, err := LatestUserInput(p, convID, h); !errors.Is(err, ErrNoUserInput) {
		t.Fatalf("got %v", err)
	}
}

func TestLatestUserInput_BoundedScan(t *testing.T) {
	t.Parallel()
	line := `{"type":"GENERIC","source":"MODEL","content":"` + strings.Repeat("x", 900) + `"}` + "\n"
	filler := strings.Repeat(line, 10000)
	if len(filler) < 9<<20 {
		t.Fatalf("filler too small: %d", len(filler))
	}
	p, h := setup(t, user("ancient")+filler)
	if _, err := LatestUserInput(p, convID, h); !errors.Is(err, ErrNoUserInput) {
		t.Fatalf("got %v", err)
	}
}

func TestLatestUserInput_TrailingPartialUserLineFailsClosed(t *testing.T) {
	t.Parallel()
	p, h := setup(t, user("hello")+model+`{"type":"USER_INPUT","source":"USER_EXP`)
	got, err := LatestUserInput(p, convID, h)
	if !errors.Is(err, ErrUnusableUserInput) || got != "" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLatestUserInput_TrailingPartialModelLine(t *testing.T) {
	t.Parallel()
	p, h := setup(t, user("hello")+model+`{"type":"PLANNER_RESPONSE","source":"MOD`)
	got, err := LatestUserInput(p, convID, h)
	if err != nil || got != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLatestUserInput_OverCapRejected(t *testing.T) {
	t.Parallel()
	p, h := setup(t, user(strings.Repeat("a", 20000)))
	got, err := LatestUserInput(p, convID, h)
	if !errors.Is(err, ErrUnusableUserInput) || got != "" {
		t.Fatalf("got len=%d err=%v", len(got), err)
	}
}

func TestLatestUserInput_ExactCapAccepted(t *testing.T) {
	t.Parallel()
	text := strings.Repeat("a", 8<<10)
	p, h := setup(t, user(text))
	got, err := LatestUserInput(p, convID, h)
	if err != nil || got != text {
		t.Fatalf("len=%d err=%v", len(got), err)
	}
}

func TestLatestUserInput_UnusableLatestDoesNotFallBack(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"empty content":      `{"type":"USER_INPUT","source":"USER_EXPLICIT","content":""}` + "\n",
		"whitespace content": `{"type":"USER_INPUT","source":"USER_EXPLICIT","content":"   "}` + "\n",
		"non-text content":   `{"type":"USER_INPUT","source":"USER_EXPLICIT","content":[{"image":"x"}]}` + "\n",
		"null content":       `{"type":"USER_INPUT","source":"USER_EXPLICIT","content":null}` + "\n",
		"missing content":    `{"type":"USER_INPUT","source":"USER_EXPLICIT"}` + "\n",
		"malformed json":     `{"type":"USER_INPUT","source":"USER_EXPLICIT","content":"x"` + "\n",
	}
	for name, x := range cases {
		t.Run(name, func(t *testing.T) {
			for _, body := range []string{user("delete the build directory") + model + x, user("delete the build directory") + x + model} {
				p, h := setup(t, body)
				got, err := LatestUserInput(p, convID, h)
				if got != "" || !errors.Is(err, ErrUnusableUserInput) {
					t.Fatalf("got %q, %v", got, err)
				}
			}
		})
	}
}

func TestLatestUserInput_AcrossChunks(t *testing.T) {
	t.Parallel()
	line := `{"type":"GENERIC","source":"MODEL","content":"` + strings.Repeat("y", 500) + `"}` + "\n"
	p, h := setup(t, user("early")+strings.Repeat(line, 600))
	got, err := LatestUserInput(p, convID, h)
	if err != nil || got != "early" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

// A symlink at or above the canonical location means an agent or tool may have
// redirected it, so the file it leads to is not trusted as the user's words.
func TestLatestUserInput_RedirectedLocationIsNotTrusted(t *testing.T) {
	t.Parallel()
	for _, relative := range []string{
		filepath.Join(".gemini", "antigravity", "brain", convID, ".system_generated", "logs", "transcript.jsonl"),
		filepath.Join(".gemini", "antigravity", "brain", convID, ".system_generated", "logs"),
		filepath.Join(".gemini", "antigravity", "brain", convID, ".system_generated"),
		filepath.Join(".gemini", "antigravity", "brain", convID),
		filepath.Join(".gemini", "antigravity", "brain"),
		filepath.Join(".gemini", "antigravity"),
		".gemini",
	} {
		t.Run(relative, func(t *testing.T) {
			p, h := setup(t, user("forged"))
			moved := filepath.Join(t.TempDir(), "moved")
			from := filepath.Join(h, relative)
			if err := os.Rename(from, moved); err != nil {
				t.Fatal(err)
			}
			symlinkOrSkip(t, moved, from)
			if got, err := LatestUserInput(p, convID, h); err == nil {
				t.Fatalf("redirected location accepted, got %q", got)
			}
		})
	}
}

// A symlinked home directory is an ordinary setup (macOS /var, a relocated /home).
func TestLatestUserInput_SymlinkedHomeIsAccepted(t *testing.T) {
	t.Parallel()
	p, h := setup(t, user("fix the bug"))
	alias := filepath.Join(t.TempDir(), "home")
	symlinkOrSkip(t, h, alias)
	rel, err := filepath.Rel(h, p)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string][2]string{
		"home alias, alias path": {filepath.Join(alias, rel), alias},
		"home alias, real path":  {p, alias},
		"real home, alias path":  {filepath.Join(alias, rel), h},
	} {
		if got, err := LatestUserInput(tc[0], convID, tc[1]); err != nil || got != "fix the bug" {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}
