package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"jev-guard/pkg/config"
)

// treeEntry is what treeSnapshot records for one path: its type and
// permissions, size, modification time, and its contents (a regular file) or
// target (a symbolic link).
type treeEntry struct {
	mode    fs.FileMode
	size    int64
	modTime time.Time
	data    string
}

// treeSnapshot walks root without following links and records every entry,
// root included. A missing root is an empty snapshot.
func treeSnapshot(t *testing.T, root string) map[string]treeEntry {
	t.Helper()
	snap := map[string]treeEntry{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && path == root {
			return filepath.SkipAll
		}
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		entry := treeEntry{mode: info.Mode(), size: info.Size(), modTime: info.ModTime()}
		switch {
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entry.data = string(data)
		case info.Mode()&fs.ModeSymlink != 0:
			if entry.data, err = os.Readlink(path); err != nil {
				return err
			}
		}
		if info.IsDir() {
			entry.size = 0 // a directory's size is not meaningful on every filesystem
		}
		snap[path] = entry
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return snap
}

// ageTree sets the modification time of every entry under root, links
// excepted, to a fixed time in the past, so any later write, create or
// remove shows up as a changed time even on coarse-grained filesystems.
func ageTree(t *testing.T, root string) {
	t.Helper()
	past := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
		case d.IsDir():
			dirs = append(dirs, path) // after their contents, below
		default:
			return os.Chtimes(path, past, past)
		}
		return nil
	})
	for i := len(dirs) - 1; err == nil && i >= 0; i-- {
		err = os.Chtimes(dirs[i], past, past)
	}
	if err != nil {
		t.Fatalf("age %s: %v", root, err)
	}
}

// diffTrees describes every difference between two snapshots.
func diffTrees(before, after map[string]treeEntry) []string {
	var diffs []string
	for path, b := range before {
		a, ok := after[path]
		switch {
		case !ok:
			diffs = append(diffs, "removed "+path)
		case a.mode != b.mode:
			diffs = append(diffs, fmt.Sprintf("mode of %s: %v -> %v", path, b.mode, a.mode))
		case a.size != b.size, a.data != b.data:
			diffs = append(diffs, "contents of "+path+" changed")
		case !a.modTime.Equal(b.modTime):
			diffs = append(diffs, fmt.Sprintf("mtime of %s: %v -> %v", path, b.modTime, a.modTime))
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			diffs = append(diffs, "created "+path)
		}
	}
	sort.Strings(diffs)
	return diffs
}

// doctorWatchedRoots are the trees one doctor run may read: the test's
// temp root (which holds every t.TempDir), plus cwd, home and the config's
// files wherever they are.
func doctorWatchedRoots(t *testing.T, cfg *config.Config, cwd, home string) []string {
	t.Helper()
	roots := []string{filepath.Dir(t.TempDir())}
	for _, p := range []string{cwd, home, filepath.Dir(cfg.UserConfigPath), filepath.Dir(cfg.AuditLogPath)} {
		if p == "" || p == "." {
			continue
		}
		covered := false
		for _, r := range roots {
			if rel, err := filepath.Rel(r, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				covered = true
				break
			}
		}
		if !covered {
			roots = append(roots, p)
		}
	}
	return roots
}

// doctorRunReadOnly runs doctor and fails the test if the run created,
// removed or changed anything in the trees it may read. doctorRun uses it,
// so every doctor test also checks that doctor is read-only.
func doctorRunReadOnly(t *testing.T, r *Runner, cfg *config.Config, cwd, home string, offline bool) (string, int) {
	t.Helper()
	roots := doctorWatchedRoots(t, cfg, cwd, home)
	before := map[string]treeEntry{}
	for _, root := range roots {
		ageTree(t, root)
		for p, e := range treeSnapshot(t, root) {
			before[p] = e
		}
	}
	var out bytes.Buffer
	r.Stdout = &out
	code := r.runDoctor(cfg, cwd, home, offline)
	after := map[string]treeEntry{}
	for _, root := range roots {
		for p, e := range treeSnapshot(t, root) {
			after[p] = e
		}
	}
	if diffs := diffTrees(before, after); len(diffs) > 0 {
		t.Fatalf("doctor changed the filesystem:\n  %s\noutput:\n%s", strings.Join(diffs, "\n  "), out.String())
	}
	return out.String(), code
}

// TestDoctorIsReadOnly runs doctor over states where checking the audit log
// used to mean opening, creating or changing files, and checks that it
// changes nothing: no file or directory is created, removed, re-moded,
// written or touched.
func TestDoctorIsReadOnly(t *testing.T) {
	type state struct {
		name  string
		setup func(t *testing.T, root string, cfg *config.Config)
	}
	writeFile := func(t *testing.T, path, data string, mode fs.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil { // past the umask
			t.Fatal(err)
		}
	}
	states := []state{
		{"log on with a limit and existing rotated file and lock", func(t *testing.T, root string, cfg *config.Config) {
			cfg.AuditLogPath = filepath.Join(root, "logs", "audit.jsonl")
			cfg.AuditLogMaxBytes = 4096
			cfg.Sources["audit_log_max_bytes"] = "user config"
			writeFile(t, cfg.AuditLogPath, "{\"entry\":1}\n", 0o644)
			writeFile(t, cfg.AuditLogPath+".1", "{\"entry\":0}\n", 0o644)
			writeFile(t, cfg.AuditLogPath+".lock", "", 0o644)
		}},
		{"log on with no limit", func(t *testing.T, root string, cfg *config.Config) {
			cfg.AuditLogPath = filepath.Join(root, "logs", "audit.jsonl")
			cfg.AuditLogMaxBytes = -1
			writeFile(t, cfg.AuditLogPath, "{\"entry\":1}\n", 0o664)
		}},
		{"log on in an existing directory with no log yet", func(t *testing.T, root string, cfg *config.Config) {
			cfg.AuditLogPath = filepath.Join(root, "logs", "audit.jsonl")
			if err := os.MkdirAll(filepath.Dir(cfg.AuditLogPath), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"logging off", func(t *testing.T, root string, cfg *config.Config) {
			cfg.AuditLogPath = ""
			cfg.AuditLogMaxBytes = 0
			cfg.AuditLogOffReason = config.AuditLogOffByMaxBytes
			writeFile(t, filepath.Join(root, "logs", "audit.jsonl"), "{\"entry\":1}\n", 0o644)
			writeFile(t, filepath.Join(root, "logs", "audit.jsonl.lock"), "", 0o644)
		}},
		{"missing directories", func(t *testing.T, root string, cfg *config.Config) {
			cfg.AuditLogPath = filepath.Join(root, "missing", "deeper", "audit.jsonl")
			cfg.UserConfigPath = filepath.Join(root, "missing-home", ".jevguard", ".jevguard.json")
		}},
		{"symlinked log, rotated file and lock", func(t *testing.T, root string, cfg *config.Config) {
			cfg.AuditLogPath = filepath.Join(root, "logs", "audit.jsonl")
			victim := filepath.Join(root, "victim.txt")
			writeFile(t, victim, "original\n", 0o644)
			for _, p := range []string{cfg.AuditLogPath, cfg.AuditLogPath + ".1", cfg.AuditLogPath + ".lock"} {
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(victim, p); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
		}},
	}
	for _, s := range states {
		t.Run(s.name, func(t *testing.T) {
			root := t.TempDir()
			cwd := filepath.Join(root, "repo")
			home := filepath.Join(root, "home")
			for _, d := range []string{filepath.Join(cwd, ".git"), filepath.Join(home, ".jevguard")} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			exe := filepath.Join(root, "bin", "jev-guard")
			if runtime.GOOS == "windows" {
				exe += ".exe"
			}
			writeFile(t, exe, "x", 0o755)
			writeClaudeHooks(t, home, execHook(exe))
			cfg := config.DefaultConfig()
			cfg.UserConfigPath = filepath.Join(home, ".jevguard", ".jevguard.json")
			writeFile(t, cfg.UserConfigPath, "{}\n", 0o600)
			s.setup(t, root, cfg)
			doctorRunReadOnly(t, &Runner{}, cfg, cwd, home, true)
		})
	}
}

// The CLI creates the user config on first launch for other commands, but
// not for doctor, which only reports that it is missing.
func TestDoctorCommandSkipsUserConfigCreation(t *testing.T) {
	var stdout, stderr bytes.Buffer
	runner := NewRunner(&stdout, &stderr, func() bool { return false })
	runner.EnsureUserConfig = func() error {
		t.Error("doctor ran the first-launch user config creation")
		return nil
	}
	for _, args := range [][]string{{"doctor", "--offline"}, {"DOCTOR", "--help"}} {
		if action, _ := runner.EvaluateArgs(args); action != ActionHandled {
			t.Fatalf("%v: action = %v", args, action)
		}
	}
}
