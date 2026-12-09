//go:build !windows

package session

import "os"

// On POSIX systems rename(2) replaces a file atomically even while readers
// hold it open, so plain os.ReadFile and os.Rename suffice.
var (
	openSharedFile = os.Open
	readSharedFile = os.ReadFile
	replaceFile    = os.Rename
)
