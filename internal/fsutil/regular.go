package fsutil

import "os"

// OpenNoFollowRegularFile opens or creates path without following a final
// symlink where the platform supports it, and returns ok only when the opened
// file is the regular file named by path.
func OpenNoFollowRegularFile(path string) (*os.File, bool) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|OpenNoFollow, 0600)
	if err != nil {
		return nil, false
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		f.Close()
		return nil, false
	}
	named, err := os.Lstat(path)
	if err != nil || !named.Mode().IsRegular() || !os.SameFile(opened, named) {
		f.Close()
		return nil, false
	}
	return f, true
}
