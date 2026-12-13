package auditlog

import (
	"os"
	"path/filepath"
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
