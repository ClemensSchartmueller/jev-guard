package boundary

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A path rooted without a drive resolves on the working directory's drive, whichever drive
// the checking process runs on.
func TestIsPathContained_DriveRootedPathUsesWorkingDirectoryDrive(t *testing.T) {
	t.Parallel()
	ws := realTempDir(t)
	if err := os.WriteFile(filepath.Join(ws, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolver, err := NewResolver([]string{ws}, ws)
	if err != nil {
		t.Fatal(err)
	}
	rooted := strings.TrimPrefix(filepath.Join(ws, "notes.txt"), filepath.VolumeName(ws))
	for _, target := range []string{rooted, filepath.ToSlash(rooted)} {
		if contained, err := resolver.IsPathContained(target, ws); !contained || err != nil {
			t.Errorf("IsPathContained(%q, %q) = %v, %v; want true", target, ws, contained, err)
		}
		other := "Q:"
		if strings.EqualFold(filepath.VolumeName(ws), other) {
			other = "R:"
		}
		if contained, _ := resolver.IsPathContained(target, other+`\repo`); contained {
			t.Errorf("IsPathContained(%q, %s\\repo) = true; want false", target, other)
		}
		if contained, _ := resolver.IsPathContained(target, `\\server\share\repo`); contained {
			t.Errorf("IsPathContained(%q) under a UNC working directory = true; want false", target)
		}
	}
}

func TestIsPathContained_NamespaceWithDotComponentIsUnverifiable(t *testing.T) {
	t.Parallel()
	ws := realTempDir(t)
	resolver, err := NewResolver([]string{ws}, ws)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{`\??\`, "/??/", `/??\`, `\??/`, `\\?\`, `\\.\`} {
		target := prefix + ws + `\.\notes.txt`
		if contained, err := resolver.IsPathContained(target, ws); contained || !errors.Is(err, ErrUnverifiablePath) {
			t.Errorf("namespace prefix %q: contained=%t, err=%v; want ErrUnverifiablePath", prefix, contained, err)
		}
	}
}
