//go:build unix || windows

package auditlog

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRotationKeepsOpenedParent(t *testing.T) {
	if !RotationSupported {
		t.Skip("no rotation")
	}
	root := t.TempDir()
	parent := filepath.Join(root, "logs")
	moved := filepath.Join(root, "previous")
	path := filepath.Join(parent, "audit")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	original, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := original.Stat()
	original.Close()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := pinRotationDir(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	if err := os.Rename(parent, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, RotatedPath(path)} {
		if err := os.WriteFile(p, []byte("other"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := dir.rotate(path, 1, info); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{path: "other", RotatedPath(path): "other", filepath.Join(moved, "audit.1"): "original"} {
		if got, err := os.ReadFile(p); err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v", p, got, err)
		}
	}
	if _, err := os.Stat(LockPath(path)); !os.IsNotExist(err) {
		t.Fatalf("unexpected lock in new parent: %v", err)
	}
}

func TestRotationSkipsChangedSource(t *testing.T) {
	if !RotationSupported {
		t.Skip("no rotation")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	original, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := original.Stat()
	original.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	for _, missing := range []bool{true, false} {
		if !missing {
			if err := os.WriteFile(path, []byte("other"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if f, err := rotate(path, 1, info); f != nil || err != errRotationSkipped {
			t.Fatalf("missing=%t: got %v, %v; want skipped rotation", missing, f, err)
		}
	}
}
