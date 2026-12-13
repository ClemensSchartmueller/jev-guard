//go:build !windows

package fsutil

import "os"

// OpenSharedFile opens path for reading. On POSIX systems rename(2) replaces a
// file atomically even while readers hold it open, so plain os.Open suffices.
func OpenSharedFile(path string) (*os.File, error) {
	return os.Open(path)
}

// ReadSharedFile reads path. On POSIX systems plain os.ReadFile suffices.
func ReadSharedFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// ReplaceFile atomically replaces dst with src. On POSIX systems os.Rename suffices.
func ReplaceFile(src, dst string) error {
	return os.Rename(src, dst)
}
