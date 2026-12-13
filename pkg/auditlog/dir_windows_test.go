package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotationUsesWin32LiveName(t *testing.T) {
	for _, suffix := range []string{".", " ", ". ."} {
		live := filepath.Join(t.TempDir(), "audit.jsonl")
		path := live + suffix
		if RotatedPath(path) != live+".1" || LockPath(path) != live+".lock" {
			t.Fatalf("inconsistent siblings for %q: %q, %q", path, RotatedPath(path), LockPath(path))
		}
		for _, entry := range []string{"first", "second"} {
			if err := Append(path, []byte(entry), 1); err != nil {
				t.Fatal(err)
			}
		}
		for name, want := range map[string]string{live: "second\n", live + ".1": "first\n"} {
			if got, err := os.ReadFile(name); err != nil || string(got) != want {
				t.Fatalf("%q = %q, %v; want %q", name, got, err, want)
			}
		}
	}
}

func TestRotationBasePreservesLiteralNames(t *testing.T) {
	const literal = `\\?\C:\logs\audit.`
	if RotatedPath(literal) != literal+".1" || LockPath(literal) != literal+".lock" {
		t.Fatal("extended path was normalized")
	}
	for path, want := range map[string]string{`C:\logs\.`: ".", `C:\logs\..`: "..", `\\?\C:\logs\audit.`: "audit.", `C:\logs\audit. `: "audit"} {
		if got := rotationBase(path); got != want {
			t.Errorf("%q: got %q, want %q", path, got, want)
		}
	}
}

func TestRotationPreservesTrailingSpaceInParent(t *testing.T) {
	root := t.TempDir()
	plain := filepath.Join(root, "logs")
	if err := os.Mkdir(plain, 0700); err != nil {
		t.Fatal(err)
	}
	spaced := plain + " "
	literal := `\\?\` + spaced
	if err := os.Mkdir(literal, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(literal)
	live := filepath.Join(spaced, "audit.jsonl")
	for _, entry := range []string{"first", "second"} {
		if err := Append(live, []byte(entry), 1); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{"audit.jsonl": "second\n", "audit.jsonl.1": "first\n"} {
		if got, err := os.ReadFile(filepath.Join(literal, name)); err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v", name, got, err)
		}
	}
	if entries, err := os.ReadDir(plain); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected writes in unspaced directory: %v, %v", entries, err)
	}
}

func TestInspectLongRotationLock(t *testing.T) {
	dir := t.TempDir()
	for len(dir) < 100 {
		dir = filepath.Join(dir, "long-directory")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if len(dir) >= 255 {
		t.Skip("temporary root already exceeds fixture length")
	}
	live := filepath.Join(dir, strings.Repeat("a", 256-len(dir)-1))
	lock := LockPath(live)
	if err := os.WriteFile(longPath(lock), nil, 0600); err != nil {
		t.Fatal(err)
	}
	state, err := InspectRotationSibling(lock)
	if err != nil || !state.Exists {
		t.Fatalf("lock inspection: %+v, %v", state, err)
	}
}

func TestRotationDottedParentNearMaxPath(t *testing.T) {
	for _, size := range []int{247, 252} {
		dir := filepath.Join(t.TempDir(), "logs")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if len(dir)+2 >= size {
			t.Skip("temporary root too long")
		}
		base := strings.Repeat("a", size-len(dir)-2)
		path := filepath.Join(dir+".", base)
		for _, entry := range []string{"first", "second"} {
			if err := Append(path, []byte(entry), 1); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := os.ReadFile(filepath.Join(dir, base+".1")); err != nil || string(got) != "first\n" {
			t.Fatalf("length %d: %q, %v", size, got, err)
		}
	}
}
