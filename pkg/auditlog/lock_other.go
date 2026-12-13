//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package auditlog

import (
	"errors"
	"os"
)

const rotationSupported = false

func (dir rotationDir) openLockFile(path string, create bool) (*os.File, error) {
	f, _, err := dir.open(path, create)
	return f, err
}

// tryLock has no cross-process lock to use here, so rotation never runs and
// every append that finds the log over its limit reports a RotateError.
func tryLock(*os.File) (bool, error) {
	return false, errors.New("audit log rotation is not supported on this platform")
}

func unlockFile(*os.File) error { return nil }
