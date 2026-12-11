package fsutil

import (
	"errors"
	"io"
	"os"
	"time"
)

// ErrFileTooLarge is returned by ReadFileLimited when a file exceeds maxBytes.
var ErrFileTooLarge = errors.New("file exceeds size limit")

// Default retry parameters for transient filesystem errors (Windows file-sharing).
// Worst case: 9 sleeps of 5+10+20+40+50*5 = 325ms.
const (
	defaultRetryAttempts = 10
	defaultRetryBackoff  = 5 * time.Millisecond
	defaultRetryMaxSleep = 50 * time.Millisecond
)

// RetryTransient runs fn until it succeeds, returns a non-transient error, or
// exhausts its retry budget, sleeping with capped exponential backoff between
// attempts.
func RetryTransient(fn func() error) error {
	delay := defaultRetryBackoff
	for attempt := 1; ; attempt++ {
		err := fn()
		if err == nil || attempt >= defaultRetryAttempts || !IsTransientFSError(err) {
			return err
		}
		time.Sleep(delay)
		delay *= 2
		if delay > defaultRetryMaxSleep {
			delay = defaultRetryMaxSleep
		}
	}
}

// RenameWithRetry replaces dst with src, retrying transient Windows sharing
// errors with short bounded backoff. The target is never removed first.
func RenameWithRetry(src, dst string) error {
	return RetryTransient(func() error { return ReplaceFile(src, dst) })
}

// ReadFileLimited opens path with openFn and reads up to maxBytes.
// It returns ErrFileTooLarge if the file is larger than maxBytes.
func ReadFileLimited(openFn func(string) (*os.File, error), path string, maxBytes int64) ([]byte, error) {
	f, err := openFn(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrFileTooLarge
	}
	return data, nil
}
