//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package judgmentcache

import (
	"errors"
	"os"
)

func tryLockFile(*os.File) (bool, error) {
	return false, errors.New("cache sweep locking is not supported on this platform")
}

func unlockFile(*os.File) error { return nil }

func touchLockFile(*os.File) error { return nil }

// openNoFollow is zero where no portable flag exists; openSweepStamp checks the opened file instead.
const openNoFollow = 0
