package transcript

import (
	"bytes"
	"errors"
	"fmt"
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
	p, h := setup(t, user("fix the bug")+model+model)
	got, err := LatestUserInput(p, convID, h)
	if err != nil || got != "fix the bug" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLatestUserInput_LastWins(t *testing.T) {
	p, h := setup(t, user("first")+model+user("second")+model)
	got, err := LatestUserInput(p, convID, h)
	if err != nil || got != "second" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLatestUserInput_PathOutsideExpected(t *testing.T) {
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
	p, h := setup(t, user("x"))
	if _, err := LatestUserInput(p, "other-id", h); err == nil {
		t.Fatal("expected error")
	}
}

func TestLatestUserInput_TraversalID(t *testing.T) {
	p, h := setup(t, user("x"))
	for _, id := range []string{"../x", "a/b", "", strings.Repeat("a", 129)} {
		if _, err := LatestUserInput(p, id, h); err == nil {
			t.Errorf("expected error for id %q", id)
		}
	}
}

func TestLatestUserInput_TruncatedContent(t *testing.T) {
	rec := `{"type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","content":"half","truncated_fields":["content"]}` + "\n"
	p, h := setup(t, user("older")+rec)
	got, err := LatestUserInput(p, convID, h)
	if err == nil || errors.Is(err, ErrNoUserInput) || !errors.Is(err, ErrUnusableUserInput) {
		t.Fatalf("expected truncation error wrapping ErrUnusableUserInput, got %q, %v", got, err)
	}
}

func TestLatestUserInput_NoUserInput(t *testing.T) {
	p, h := setup(t, model+model)
	if _, err := LatestUserInput(p, convID, h); !errors.Is(err, ErrNoUserInput) {
		t.Fatalf("got %v", err)
	}
}

func TestLatestUserInput_BoundedScan(t *testing.T) {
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
	p, h := setup(t, user("hello")+model+`{"type":"USER_INPUT","source":"USER_EXP`)
	got, err := LatestUserInput(p, convID, h)
	if !errors.Is(err, ErrUnusableUserInput) || got != "" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLatestUserInput_TrailingPartialModelLine(t *testing.T) {
	p, h := setup(t, user("hello")+model+`{"type":"PLANNER_RESPONSE","source":"MOD`)
	got, err := LatestUserInput(p, convID, h)
	if err != nil || got != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLatestUserInput_OverCapRejected(t *testing.T) {
	p, h := setup(t, user(strings.Repeat("a", 20000)))
	got, err := LatestUserInput(p, convID, h)
	if !errors.Is(err, ErrUnusableUserInput) || got != "" {
		t.Fatalf("got len=%d err=%v", len(got), err)
	}
}

func TestLatestUserInput_ExactCapAccepted(t *testing.T) {
	text := strings.Repeat("a", 8<<10)
	p, h := setup(t, user(text))
	got, err := LatestUserInput(p, convID, h)
	if err != nil || got != text {
		t.Fatalf("len=%d err=%v", len(got), err)
	}
}

func TestLatestUserInput_UnusableLatestDoesNotFallBack(t *testing.T) {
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

func TestScanBackwards_LargeLineOverChunkSize(t *testing.T) {
	t.Run("large model line after user input", func(t *testing.T) {
		largeModel := `{"type":"PLANNER_RESPONSE","source":"MODEL","content":"` + strings.Repeat("m", 3*chunkSize+123) + "\"}\n"
		data := []byte(user("after large") + largeModel)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if err != nil || got != "after large" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("large user input over cap fails closed", func(t *testing.T) {
		largeUser := user(strings.Repeat("u", 2*chunkSize+17))
		data := []byte(user("older") + largeUser)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if !errors.Is(err, ErrUnusableUserInput) || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("single multi-chunk line at start of file without leading newline", func(t *testing.T) {
		largeUser := strings.TrimSuffix(user(strings.Repeat("a", 2*chunkSize+5)), "\n")
		data := []byte(largeUser)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if !errors.Is(err, ErrUnusableUserInput) || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("empty file", func(t *testing.T) {
		got, err := scanBackwards(bytes.NewReader(nil), 0)
		if !errors.Is(err, ErrNoUserInput) || got != "" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}

func TestScanBackwards_SplitUTF8AcrossChunkBoundary(t *testing.T) {
	// Place a 4-byte UTF-8 rune ("🚀") so the 64 KiB boundary from the end splits it 2+2 bytes.
	const marker = "🚀"
	uLine := user("deploy " + marker + " now")
	markerIdx := strings.Index(uLine, marker)
	if markerIdx < 0 {
		t.Fatal("marker not found")
	}
	// Bytes after the split point inside uLine (2nd half of marker + rest of uLine).
	tailInUserLine := len(uLine) - (markerIdx + 2)
	// Pad trailing model line so total bytes after split point equals exactly chunkSize.
	const modelPrefix = `{"type":"PLANNER_RESPONSE","source":"MODEL","content":"`
	const modelSuffix = "\"}\n"
	padLen := chunkSize - tailInUserLine - len(modelPrefix) - len(modelSuffix)
	if padLen < 0 {
		t.Fatalf("unexpected negative padLen: %d", padLen)
	}
	data := []byte(uLine + modelPrefix + strings.Repeat("x", padLen) + modelSuffix)
	if len(data)-(markerIdx+2) != chunkSize {
		t.Fatalf("split offset mismatch: got %d, want %d", len(data)-(markerIdx+2), chunkSize)
	}
	got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
	if err != nil || got != "deploy "+marker+" now" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestScanBackwards_BoundaryNewlines(t *testing.T) {
	const modelPrefix = `{"type":"PLANNER_RESPONSE","source":"MODEL","content":"`
	const modelSuffix = "\"}\n"

	t.Run("newline at start of last chunk", func(t *testing.T) {
		// Last chunk has length chunkSize and starts with '\n'.
		padLen := chunkSize - 1 - len(modelPrefix) - len(modelSuffix)
		tail := "\n" + modelPrefix + strings.Repeat("x", padLen) + modelSuffix
		if len(tail) != chunkSize {
			t.Fatalf("tail len = %d, want %d", len(tail), chunkSize)
		}
		data := []byte(strings.TrimSuffix(user("boundary-start"), "\n") + tail)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if err != nil || got != "boundary-start" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("newline at end of previous chunk", func(t *testing.T) {
		// Last chunk has length chunkSize with no leading '\n'; previous chunk ends with '\n'.
		padLen := chunkSize - len(modelPrefix) - len(modelSuffix)
		tail := modelPrefix + strings.Repeat("x", padLen) + modelSuffix
		if len(tail) != chunkSize {
			t.Fatalf("tail len = %d, want %d", len(tail), chunkSize)
		}
		data := []byte(user("boundary-end") + tail)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if err != nil || got != "boundary-end" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("consecutive newlines across chunk boundary", func(t *testing.T) {
		padLen := chunkSize - 1 - len(modelPrefix) - len(modelSuffix)
		tail := "\n" + modelPrefix + strings.Repeat("x", padLen) + modelSuffix
		data := []byte(user("double-newline") + tail)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if err != nil || got != "double-newline" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}

func TestScanBackwards_CRLF(t *testing.T) {
	const modelPrefix = `{"type":"PLANNER_RESPONSE","source":"MODEL","content":"`
	const modelSuffix = "\"}\r\n"

	t.Run("single chunk CRLF", func(t *testing.T) {
		u := strings.TrimSuffix(user("windows line"), "\n") + "\r\n"
		m := strings.TrimSuffix(model, "\n") + "\r\n"
		data := []byte(u + m)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if err != nil || got != "windows line" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("CRLF split across chunk boundary", func(t *testing.T) {
		// '\r' is the last byte of the first chunk, '\n' is byte 0 of the second chunk.
		padLen := chunkSize - 1 - len(modelPrefix) - len(modelSuffix)
		tail := "\n" + modelPrefix + strings.Repeat("x", padLen) + modelSuffix
		u := strings.TrimSuffix(user("split crlf"), "\n") + "\r"
		data := []byte(u + tail)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if err != nil || got != "split crlf" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("CR at start of chunk after user line", func(t *testing.T) {
		// '\r\n' is at bytes 0..1 of the second chunk; user line ends at the end of the first chunk.
		padLen := chunkSize - 2 - len(modelPrefix) - len(modelSuffix)
		tail := "\r\n" + modelPrefix + strings.Repeat("x", padLen) + modelSuffix
		u := strings.TrimSuffix(user("cr at start"), "\n")
		data := []byte(u + tail)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if err != nil || got != "cr at start" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}

func TestScanBackwards_MaxScanBytesBoundaries(t *testing.T) {
	const modelPrefix = `{"type":"PLANNER_RESPONSE","source":"MODEL","content":"`
	const modelSuffix = "\"}\n"

	makeFiller := func(total int) string {
		padLen := total - len(modelPrefix) - len(modelSuffix)
		if padLen < 0 {
			t.Fatalf("filler size %d too small", total)
		}
		return modelPrefix + strings.Repeat("f", padLen) + modelSuffix
	}

	t.Run("line starting inside window after leading newline is found", func(t *testing.T) {
		u := user("inside window")
		// Window covers the last maxScanBytes bytes: "\n" + u + filler == maxScanBytes.
		filler := makeFiller(maxScanBytes - 1 - len(u))
		prefix := strings.Repeat("p", 100)
		data := []byte(prefix + "\n" + u + filler)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if err != nil || got != "inside window" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("partial line crossing maxScanBytes window is dropped", func(t *testing.T) {
		u := user("straddles window")
		// Put half of u before the 8 MiB window and half inside it, with pos > 0.
		half := len(u) / 2
		filler := makeFiller(maxScanBytes - (len(u) - half))
		data := []byte(strings.Repeat("p", 100) + "\n" + u + filler)
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if !errors.Is(err, ErrNoUserInput) || got != "" {
			t.Fatalf("got %q, %v; want ErrNoUserInput", got, err)
		}
	})

	t.Run("file exactly maxScanBytes inspects first line without leading newline", func(t *testing.T) {
		u := user("exact limit start")
		filler := makeFiller(maxScanBytes - len(u))
		data := []byte(u + filler)
		if len(data) != maxScanBytes {
			t.Fatalf("len = %d, want %d", len(data), maxScanBytes)
		}
		got, err := scanBackwards(bytes.NewReader(data), int64(len(data)))
		if err != nil || got != "exact limit start" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}

func BenchmarkScanBackwardsLargeLine(b *testing.B) {
	const prefix = `{"type":"PLANNER_RESPONSE","source":"MODEL","content":"`
	const suffix = "\"}\n"
	for _, mib := range []int{1, 2, 4} {
		b.Run(fmt.Sprintf("%dMiB", mib), func(b *testing.B) {
			padLen := (mib << 20) - len(prefix) - len(suffix)
			data := []byte(user("fix the bug") + prefix + strings.Repeat("x", padLen) + suffix)
			r := bytes.NewReader(data)
			size := int64(len(data))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				got, err := scanBackwards(r, size)
				if err != nil || got != "fix the bug" {
					b.Fatalf("got %q, %v", got, err)
				}
			}
		})
	}
}

// shrinkingReader serves full until the first read completes, then serves only
// short, as if the file was truncated between chunk reads.
type shrinkingReader struct {
	full, short []byte
	reads       int
}

func (r *shrinkingReader) ReadAt(p []byte, off int64) (int, error) {
	r.reads++
	if r.reads == 1 {
		return bytes.NewReader(r.full).ReadAt(p, off)
	}
	return bytes.NewReader(r.short).ReadAt(p, off)
}

// A short read must fail closed instead of scanning bytes left in the buffer by
// the previous chunk, which could combine into a record the file never held.
func TestScanBackwards_ShortReadFailsClosed(t *testing.T) {
	header := strings.TrimSuffix(user(""), "\"}\n")
	modelHeader := `{"source":"MODEL",`
	modelHeader += strings.Repeat(" ", len(header)-len(modelHeader)-len(`"content":"`)) + `"content":"`
	second := modelHeader + `injected"}` + "\n"
	second += strings.Repeat("\n", chunkSize-len(second))
	first := strings.Repeat(model, chunkSize/len(model)+1)[:chunkSize-1] + "\n"
	full := []byte(first + second)
	r := &shrinkingReader{full: full, short: []byte(header)}
	got, err := scanBackwards(r, int64(len(full)))
	if err == nil || got != "" || errors.Is(err, ErrNoUserInput) {
		t.Fatalf("expected read error, got %q, %v", got, err)
	}
}
