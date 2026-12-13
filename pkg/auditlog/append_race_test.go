//go:build unix || windows

package auditlog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An appender that opened the log and is paused before writing while another
// appender rotates twice holds a file that rotation has since removed. Its
// entry must still reach the log, not vanish into the removed file.
func TestAppendAfterTwoRotationsBetweenOpenAndWriteKeepsEntry(t *testing.T) {
	if !RotationSupported {
		t.Skip("rotation unsupported")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const limit = 12 // two 6-byte lines
	t.Cleanup(func() { beforeWrite = nil })
	beforeWrite = func() {
		beforeWrite = nil // the other appender's own writes run unpaused
		for _, e := range []string{"line1", "line2", "line3", "line4", "line5"} {
			if err := Append(path, []byte(e), limit); err != nil {
				t.Fatalf("Append(%q): %v", e, err)
			}
		}
	}
	if err := Append(path, []byte("paused"), limit); err != nil {
		t.Fatalf("paused Append: %v", err)
	}

	var all []string
	for _, p := range []string{RotatedPath(path), path} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")...)
	}
	n := 0
	for _, line := range all {
		if line == "paused" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("log and .1 = %q, want the paused entry exactly once", all)
	}
}

// If the log is rotated away under every attempt, Append reports that the
// entry was not written, and not as a RotateError, so the gate warns.
func TestAppendReportsEntryLostWhenEveryWriteIsRotatedAway(t *testing.T) {
	if !RotationSupported {
		t.Skip("rotation unsupported")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const limit = 12
	t.Cleanup(func() { beforeWrite = nil })
	var rotateTwice func()
	rotateTwice = func() {
		beforeWrite = nil
		for _, e := range []string{"aaaaa", "bbbbb", "ccccc", "ddddd", "eeeee", "fffff"} {
			if err := Append(path, []byte(e), limit); err != nil {
				t.Fatalf("Append(%q): %v", e, err)
			}
		}
		beforeWrite = rotateTwice
	}
	beforeWrite = rotateTwice
	err := Append(path, []byte("paused"), limit)
	var rotateErr *RotateError
	if err == nil || errors.As(err, &rotateErr) || !strings.Contains(err.Error(), "not written") {
		t.Fatalf("Append error = %v, want an error saying the entry was not written", err)
	}
}

func TestRetryPreservesRotationWarning(t *testing.T) {
	if !RotationSupported {
		t.Skip("rotation unsupported")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const limit = 12
	if err := os.WriteFile(path, []byte("line1\nline2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Refuse the first rotation, then allow a second writer to rotate twice.
	if err := os.Mkdir(LockPath(path), 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { beforeWrite = nil })
	beforeWrite = func() {
		beforeWrite = nil
		if err := os.Remove(LockPath(path)); err != nil {
			t.Fatal(err)
		}
		for _, entry := range []string{"line3", "line4", "line5"} {
			if err := Append(path, []byte(entry), limit); err != nil {
				t.Fatal(err)
			}
		}
	}
	err := Append(path, []byte("retry"), limit)
	var warning *RotateError
	if !errors.As(err, &warning) || !strings.Contains(err.Error(), "open rotation lock") {
		t.Fatalf("expected original lock warning, got %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "line5\nretry\n" {
		t.Fatalf("live log = %q, %v", got, err)
	}
}

func TestPostWriteCheckFailureLeavesDeliveryUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit")
	f, err := OpenAppend(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("recorded\n"); err != nil {
		t.Fatal(err)
	}
	// Invalidate the handle after the successful write and before verification.
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	removed, err := finishAppend(f)
	if removed || !errors.Is(err, ErrDeliveryUnknown) {
		t.Fatalf("removed=%v, error=%v", removed, err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "recorded\n" {
		t.Fatalf("log = %q, %v", got, err)
	}
}

func TestAppendResultPreservesConcurrentFailures(t *testing.T) {
	history := errors.New("previous audit history replaced")
	for _, delivery := range []error{errors.New("write failed"), ErrDeliveryUnknown} {
		err := appendResult("audit", history, delivery)
		var warning *RotateError
		if !errors.Is(err, history) || !errors.Is(err, delivery) || errors.As(err, &warning) {
			t.Fatalf("expected both failures without confirming delivery, got %v", err)
		}
	}
}
