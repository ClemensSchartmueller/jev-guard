//go:build !unix && !windows

package auditlog

import (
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

func prepareFile(*os.File, os.FileInfo) error { return nil }

// isRemoved cannot tell here; rotation never runs on these platforms (see
// lock_other.go), so a held file is never removed by it.
func isRemoved(*os.File) (bool, error) { return false, nil }
