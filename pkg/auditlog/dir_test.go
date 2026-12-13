//go:build unix || windows

package auditlog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	fresh, err := dir.rotate(context.Background(), path, 1, info, dir.openFresh)
	if err != nil {
		t.Fatal(err)
	}
	fresh.Close()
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
		if f, err := rotate(context.Background(), path, 1, info); f != nil || err != errRotationSkipped {
			t.Fatalf("missing=%t: got %v, %v; want skipped rotation", missing, f, err)
		}
	}
}

func TestFreshOpenFailurePreservesEntries(t *testing.T) {
	if !RotationSupported {
		t.Skip("no rotation")
	}
	for _, concurrent := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "a")
		if err := os.WriteFile(RotatedPath(path), []byte("previous"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("original\n"), 0600); err != nil {
			t.Fatal(err)
		}
		f, info, err := openAppend(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		dir, err := pinRotationDir(path)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.close()
		failed := errors.New("creation quota exhausted")
		_, err = dir.rotate(context.Background(), path, 1, info, func(path string) (*os.File, error) {
			if concurrent {
				if err := os.WriteFile(path, []byte("other\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			return nil, failed
		})
		if !errors.Is(err, failed) || !strings.Contains(err.Error(), "previous audit history") {
			t.Fatalf("rotation error: %v", err)
		}
		if _, err := f.WriteString("current\n"); err != nil {
			t.Fatal(err)
		}
		if err := Append(path, []byte("later"), -1); err != nil {
			t.Fatal(err)
		}
		want := "original\ncurrent\nlater\n"
		switch runtime.GOOS {
		case "dragonfly", "freebsd", "netbsd", "openbsd":
			if !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("expected explicit recovery warning, got %v", err)
			}
		}
		if concurrent || errors.Is(err, errors.ErrUnsupported) {
			want = "later\n"
			if concurrent {
				want = "other\nlater\n"
			}
			if got, err := os.ReadFile(RotatedPath(path)); err != nil || string(got) != "original\ncurrent\n" {
				t.Fatalf("rotated log %q, %v", got, err)
			}
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Fatalf("live log %q, %v, want %q", got, err, want)
		}
	}
}

func TestCanceledRotationPreservesHistory(t *testing.T) {
	if !RotationSupported {
		t.Skip("no rotation")
	}
	path := filepath.Join(t.TempDir(), "audit")
	for name, data := range map[string]string{path: "live\n", RotatedPath(path): "previous\n"} {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := AppendContext(ctx, path, []byte("current"), 1); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{path: "live\ncurrent\n", RotatedPath(path): "previous\n"} {
		if got, err := os.ReadFile(name); err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v, want %q", name, got, err, want)
		}
	}
}
