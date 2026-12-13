//go:build dragonfly || freebsd || netbsd || openbsd

package auditlog

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Linkat fails if another writer already created dst.
func (dir rotationDir) restoreLog(_ *os.File, src, dst string) error {
	from, to := filepath.Base(src), filepath.Base(dst)
	if err := unix.Linkat(dir.fd, from, dir.fd, to, 0); err != nil {
		return err
	}
	return unix.Unlinkat(dir.fd, from, 0)
}
