package auditlog

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func (dir rotationDir) restoreLog(_ *os.File, src, dst string) error {
	return unix.Renameat2(dir.fd, filepath.Base(src), dir.fd, filepath.Base(dst), unix.RENAME_NOREPLACE)
}
