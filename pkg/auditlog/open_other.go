//go:build !unix && !windows

package auditlog

import (
	"io/fs"
	"os"
)

// openNoFollow has no no-follow flag to use here; open re-checks the opened
// file and refuses anything but a regular file.
func openNoFollow(path string, create bool) (*os.File, error) {
	flag := os.O_WRONLY | os.O_APPEND
	if create {
		flag |= os.O_CREATE
	}
	return os.OpenFile(path, flag, 0600)
}

func clampMode(*os.File, fs.FileMode) error { return nil }
