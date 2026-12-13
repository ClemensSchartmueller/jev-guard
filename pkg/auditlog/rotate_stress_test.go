//go:build unix || windows

package auditlog_test

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"jev-guard/pkg/auditlog"
)

// The stress test runs real processes, as hooks do: each child re-runs this
// test binary as TestStressAppender and appends its own numbered lines, so the
// rotation lock is contended across processes, not only goroutines.
const (
	stressPathEnv   = "JEV_AUDITLOG_STRESS_PATH"
	stressWriterEnv = "JEV_AUDITLOG_STRESS_WRITER"
	stressLinesEnv  = "JEV_AUDITLOG_STRESS_LINES"
	stressLimitEnv  = "JEV_AUDITLOG_STRESS_LIMIT"

	stressWriters = 8
	stressLines   = 250
)

// stressPad makes each line about 100 bytes, so a split line would be visible.
var stressPad = strings.Repeat("x", 64)

func stressLine(writer, i int) string {
	return fmt.Sprintf(`{"w":%d,"i":%d,"pad":"%s"}`, writer, i, stressPad)
}

// TestStressAppender is the child process of the stress tests. It does
// nothing unless a stress test started it.
func TestStressAppender(t *testing.T) {
	path := os.Getenv(stressPathEnv)
	if path == "" {
		t.Skip("child process of the audit log stress tests")
	}
	writer, _ := strconv.Atoi(os.Getenv(stressWriterEnv))
	lines, _ := strconv.Atoi(os.Getenv(stressLinesEnv))
	limit, _ := strconv.ParseInt(os.Getenv(stressLimitEnv), 10, 64)
	for i := 0; i < lines; i++ {
		// A RotateError fails too. Nothing in this run is expected to make a
		// rotation fail: finding the lock held is not an error (Append leaves
		// the rotation to the holder), a log another writer already rotated is
		// re-checked and skipped, and every appender opens the log with
		// FILE_SHARE_DELETE on Windows, so a failed rename there is a bug.
		// That assumes a filesystem with POSIX-semantics rename (NTFS, as on
		// CI); elsewhere renameLog falls back to a standard rename, which cannot
		// replace a .1 that an appender still holds, and this test fails.
		err := auditlog.Append(path, []byte(stressLine(writer, i)), limit)
		var rotateErr *auditlog.RotateError
		if errors.As(err, &rotateErr) {
			t.Fatalf("writer %d line %d: line written but rotation failed: %v", writer, i, err)
		} else if err != nil {
			t.Fatalf("writer %d line %d: %v", writer, i, err)
		}
	}
}

// runStressWriters starts stressWriters child processes appending to path with
// limit and waits for all of them.
func runStressWriters(t *testing.T, path string, limit int64) {
	t.Helper()
	if !auditlog.RotationSupported {
		t.Skip("rotation unsupported")
	}
	var wg sync.WaitGroup
	errs := make([]error, stressWriters)
	outs := make([][]byte, stressWriters)
	for w := 0; w < stressWriters; w++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStressAppender$", "-test.count=1")
		cmd.Env = append(os.Environ(),
			stressPathEnv+"="+path,
			stressWriterEnv+"="+strconv.Itoa(w),
			stressLinesEnv+"="+strconv.Itoa(stressLines),
			stressLimitEnv+"="+strconv.FormatInt(limit, 10),
		)
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			outs[w], errs[w] = cmd.CombinedOutput()
		}(w)
	}
	wg.Wait()
	for w, err := range errs {
		if err != nil {
			t.Fatalf("writer %d failed: %v\n%s", w, err, outs[w])
		}
	}
}

// stressSurvivors reads the log and its rotated file and returns, per writer,
// the line numbers present. It fails on a malformed (split or merged) line
// and on a line that appears twice.
func stressSurvivors(t *testing.T, path string) map[int][]int {
	t.Helper()
	seen := map[string]bool{}
	survivors := map[int][]int{}
	for _, p := range []string{auditlog.RotatedPath(path), path} {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		data := bufio.NewScanner(f)
		for data.Scan() {
			line := data.Text()
			var w, i int
			if _, err := fmt.Sscanf(line, `{"w":%d,"i":%d,`, &w, &i); err != nil || line != stressLine(w, i) {
				f.Close()
				t.Fatalf("malformed line in %s: %q", p, line)
			}
			if seen[line] {
				f.Close()
				t.Fatalf("line written twice: %q", line)
			}
			seen[line] = true
			survivors[w] = append(survivors[w], i)
		}
		f.Close()
		if err := data.Err(); err != nil {
			t.Fatal(err)
		}
	}
	return survivors
}

// With a limit that allows exactly one rotation, nothing is dropped by design,
// so every line of every writer must be present exactly once across the log
// and .1. A second rotation by a process that did not re-check the size would
// replace the full generation in .1 and lose lines here.
func TestAppendStressOneRotationKeepsEveryLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	total := int64(stressWriters * stressLines * (len(stressLine(0, 0)) + 1))
	runStressWriters(t, path, total*6/10)

	if _, err := os.Stat(auditlog.RotatedPath(path)); err != nil {
		t.Fatalf("log was never rotated: %v", err)
	}
	survivors := stressSurvivors(t, path)
	for w := 0; w < stressWriters; w++ {
		if got := len(survivors[w]); got != stressLines {
			t.Errorf("writer %d: %d of %d lines present", w, got, stressLines)
		}
	}
}

// With a small limit the log rotates many times and older generations are
// dropped by design. Each writer appends in order and only the oldest
// generations are dropped, so the lines that survive for each writer are a
// complete run up to its last line, with no gaps. The rotated file was only
// ever moved there at or over the limit, so it is never smaller.
func TestAppendStressManyRotationsKeepsWholeRecentLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const limit = 16 << 10
	runStressWriters(t, path, limit)

	info, err := os.Stat(auditlog.RotatedPath(path))
	if err != nil {
		t.Fatalf("log was never rotated: %v", err)
	}
	if info.Size() < limit {
		t.Fatalf(".1 holds %d bytes, less than the %d byte limit: a generation was rotated twice", info.Size(), limit)
	}
	survivors := stressSurvivors(t, path)
	kept := 0
	for w := 0; w < stressWriters; w++ {
		lines := survivors[w]
		kept += len(lines)
		if len(lines) == 0 {
			continue
		}
		first := stressLines - len(lines)
		present := map[int]bool{}
		for _, i := range lines {
			present[i] = true
		}
		for i := first; i < stressLines; i++ {
			if !present[i] {
				t.Errorf("writer %d: line %d missing between surviving lines %d..%d", w, i, first, stressLines-1)
			}
		}
	}
	if kept == stressWriters*stressLines {
		t.Fatalf("all %d lines kept: the log did not rotate more than once", kept)
	}
}
