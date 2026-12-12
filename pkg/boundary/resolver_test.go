package boundary

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsPathContained_InsideWorkspace(t *testing.T) {
	t.Parallel()
	tempDir, err := os.MkdirTemp("", "jev-boundary-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	resolver, err := NewResolver([]string{tempDir}, tempDir)
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}

	subFile := filepath.Join(tempDir, "src", "index.ts")
	contained, err := resolver.IsPathContained(subFile, tempDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !contained {
		t.Errorf("expected %s to be contained in %s", subFile, tempDir)
	}
}

func TestIsPathContained_OutsideWorkspace(t *testing.T) {
	t.Parallel()
	tempDir, err := os.MkdirTemp("", "jev-boundary-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	resolver, err := NewResolver([]string{tempDir}, tempDir)
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}

	outsidePath := filepath.Join(tempDir, "..", "outside-file.txt")
	contained, err := resolver.IsPathContained(outsidePath, tempDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if contained {
		t.Errorf("expected %s to be recognized as outside workspace", outsidePath)
	}
}

func TestIsPathContained_RelativeEscapes(t *testing.T) {
	t.Parallel()
	tempDir, err := os.MkdirTemp("", "jev-boundary-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	resolver, err := NewResolver([]string{tempDir}, tempDir)
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}

	escapeRelative := filepath.Join("..", "..", "system.ini")
	contained, err := resolver.IsPathContained(escapeRelative, tempDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if contained {
		t.Errorf("expected relative escape %s to be outside workspace", escapeRelative)
	}
}

func TestIsPathContained_SymlinkOutsideWorkspace(t *testing.T) {
	t.Parallel()
	tempWorkspace, err := os.MkdirTemp("", "jev-ws-*")
	if err != nil {
		t.Fatalf("failed to create temp ws: %v", err)
	}
	defer os.RemoveAll(tempWorkspace)

	tempOutside, err := os.MkdirTemp("", "jev-outside-*")
	if err != nil {
		t.Fatalf("failed to create temp outside: %v", err)
	}
	defer os.RemoveAll(tempOutside)

	symlinkPath := filepath.Join(tempWorkspace, "symlink_dir")
	if err := os.Symlink(tempOutside, symlinkPath); err != nil {
		t.Skipf("skipping symlink test on current environment: %v", err)
	}

	resolver, err := NewResolver([]string{tempWorkspace}, tempWorkspace)
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}

	targetViaSymlink := filepath.Join(symlinkPath, "secret.txt")
	contained, err := resolver.IsPathContained(targetViaSymlink, tempWorkspace)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if contained {
		t.Errorf("expected symlink target %s pointing to %s to be recognized as outside workspace", targetViaSymlink, tempOutside)
	}
}

func TestIsSubPathForOS(t *testing.T) {
	t.Parallel()
	// Linux: case sensitivity preserved
	if isSubPathForOS("/workspace/Project", "/workspace/project/main.go", "linux") {
		t.Errorf("expected Linux path comparison to be case-sensitive")
	}
	if !isSubPathForOS("/workspace/Project", "/workspace/Project/main.go", "linux") {
		t.Errorf("expected matching case path to be subpath on Linux")
	}

	// Windows: case-insensitive
	if !isSubPathForOS("C:\\Workspace\\Project", "c:\\workspace\\project\\main.go", "windows") {
		t.Errorf("expected Windows path comparison to be case-insensitive")
	}

	// Sibling prefix evasion check
	if isSubPathForOS("/workspace/app", "/workspace/app-secrets/key.pem", "linux") {
		t.Errorf("sibling directory app-secrets should not be considered inside app")
	}
}

// A backslash is a separator only on Windows. Elsewhere "/ws\x" is an entry beside /ws, not
// inside it.
func TestIsSubPathBackslashIsNameCharacterOffWindows(t *testing.T) {
	t.Parallel()
	if isSubPathForOS("/home/u/ws", `/home/u/ws\secret`, "linux") {
		t.Fatal(`"/home/u/ws\secret" counted as inside "/home/u/ws" on linux`)
	}
	if !isSubPathForOS(`C:\ws`, `c:\ws\x`, "windows") {
		t.Fatal(`"c:\ws\x" not inside "C:\ws" on windows`)
	}
}

// A drive-relative Windows path resolves against the current directory of its drive, not
// against cwd, so it is never contained. The rule holds on every OS so it stays tested.
func TestIsPathContained_DriveRelativePathIsNotContained(t *testing.T) {
	t.Parallel()
	ws := realTempDir(t)
	resolver, err := NewResolver([]string{ws}, ws)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"D:secret.txt", "D:outside/notes.txt", "c:notes.txt", "C:", `C:..\x`} {
		if contained, err := resolver.IsPathContained(target, ws); contained {
			t.Errorf("IsPathContained(%q) = true, %v; want false", target, err)
		}
	}
	for _, target := range []string{filepath.Join(ws, "notes.txt"), "notes.txt", "src/a:b"} {
		if contained, err := resolver.IsPathContained(target, ws); !contained || err != nil {
			t.Errorf("IsPathContained(%q) = %v, %v; want true", target, contained, err)
		}
	}
}

// On Windows a path with one leading separator and no drive (\x or /x) names the root of the
// working directory's drive, not of the drive the checking process runs on.
func TestDriveRootedTargetUsesTheWorkingDirectoryDrive(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		target, base, goos string
		want               string
		rooted, ok         bool
	}{
		{"/workspace/notes.txt", `D:\repo`, "windows", "D:/workspace/notes.txt", true, true},
		{`\workspace\notes.txt`, `d:/repo`, "windows", `d:\workspace\notes.txt`, true, true},
		{`\`, `E:\`, "windows", `E:\`, true, true},
		{"/x", `\\server\share\repo`, "windows", "", true, false},
		{"/x", `\\?\C:\repo`, "windows", "", true, false},
		{"/x", "", "windows", "", true, false},
		{"/x", "repo", "windows", "", true, false},
		{`\\server\share\x`, `D:\repo`, "windows", "", false, true},
		{"//server/share/x", `D:\repo`, "windows", "", false, true},
		{`\\?\C:\x`, `D:\repo`, "windows", "", false, true},
		{`\??\C:\x`, `D:\repo`, "windows", "", false, true},
		{"/??/C:/x", `D:\repo`, "windows", "", false, true},
		{`/??\C:/x`, `D:\repo`, "windows", "", false, true},
		{`\??/C:\x`, `D:\repo`, "windows", "", false, true},
		{`/\./C:/x`, `D:\repo`, "windows", "", false, true},
		{`\/?/C:/x`, `D:\repo`, "windows", "", false, true},
		{`/\server/share/x`, `D:\repo`, "windows", "", false, true},
		{`/\x`, `D:\repo`, "windows", "", false, true},
		{`C:\x`, `D:\repo`, "windows", "", false, true},
		{"x", `D:\repo`, "windows", "", false, true},
		{"/workspace/notes.txt", "/repo", "linux", "", false, true},
		{`\x`, "/repo", "linux", "", false, true},
	} {
		got, rooted, ok := driveRootedTargetForOS(tt.target, tt.base, tt.goos)
		if got != tt.want || rooted != tt.rooted || ok != tt.ok {
			t.Errorf("driveRootedTargetForOS(%q, %q, %s) = %q, %v, %v; want %q, %v, %v",
				tt.target, tt.base, tt.goos, got, rooted, ok, tt.want, tt.rooted, tt.ok)
		}
	}
}
