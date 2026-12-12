package boundary

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// PathLookups holds filesystem observations for one invocation. Its zero value
// is ready to use. A nil receiver performs the lookup without caching.
type PathLookups struct {
	Scope         *Scope
	missingLeaves map[string]bool
	gitEntries    map[string]gitEntry
}

func (l *PathLookups) scope() *Scope {
	if l == nil {
		return nil
	}
	return l.Scope
}

// EvalSymlinks resolves path using this invocation's scope when set, or the
// process-wide evaluation scope otherwise.
func (l *PathLookups) EvalSymlinks(path string) (string, error) {
	return l.scope().evalSymlinks(path)
}

// ChargeWork charges bounded analysis to this invocation's scope when set, or
// to the process-wide evaluation scope otherwise.
func (l *PathLookups) ChargeWork(n int) error {
	return l.scope().chargeWork(n)
}

func isMissingLeaf(err error) bool {
	// Win32 distinguishes a missing last component (ERROR_FILE_NOT_FOUND)
	// from a missing or invalid prefix (ERROR_PATH_NOT_FOUND).
	if runtime.GOOS == "windows" {
		return errors.Is(err, syscall.Errno(2))
	}
	return errors.Is(err, syscall.ENOENT)
}

type gitEntry struct {
	info fs.FileInfo
	err  error
}

// gitEntryAt inspects the repository marker itself, without following a link.
func (l *PathLookups) gitEntryAt(root string) (fs.FileInfo, error) {
	if l != nil {
		if entry, ok := l.gitEntries[root]; ok {
			return entry.info, entry.err
		}
	}
	info, err := os.Lstat(filepath.Join(root, ".git"))
	if l != nil && (err == nil || isMissingLeaf(err)) {
		if l.gitEntries == nil {
			l.gitEntries = make(map[string]gitEntry)
		}
		l.gitEntries[root] = gitEntry{info, err}
	}
	return info, err
}

// FindGitRoot returns the nearest ancestor with a .git entry. Config discovery
// treats any directory entry as its search bound. Worktree discovery follows a
// link to test existence, and limits the starting path as the resolver does.
func (l *PathLookups) FindGitRoot(startDir string, follow bool) string {
	curr := filepath.Clean(startDir)
	if follow && checkPathLength(curr) != nil {
		return ""
	}
	for {
		if follow && l == nil {
			if _, err := os.Stat(filepath.Join(curr, ".git")); err == nil {
				return curr
			}
		} else {
			info, err := l.gitEntryAt(curr)
			if err == nil && (!follow || info.IsDir() || info.Mode().IsRegular()) {
				return curr
			}
			if follow && !isMissingLeaf(err) {
				if _, err := os.Stat(filepath.Join(curr, ".git")); err == nil {
					return curr
				}
			}
		}
		parent := filepath.Dir(curr)
		if parent == curr {
			return ""
		}
		curr = parent
	}
}
