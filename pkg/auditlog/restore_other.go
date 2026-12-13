//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package auditlog

import "os"

func (rotationDir) restoreLog(*os.File, string, string) error { return os.ErrInvalid }
