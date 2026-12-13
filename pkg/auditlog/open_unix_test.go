//go:build unix

package auditlog

import (
	"errors"
	"syscall"
	"testing"
)

// The macOS create race cannot be provoked on demand, so retryCreate is
// checked with a fake open; the stress tests exercise it on macOS CI.
func TestRetryCreate(t *testing.T) {
	failing := func(n int, err error) (func() (int, error), *int) {
		calls := 0
		return func() (int, error) {
			calls++
			if calls <= n {
				return 0, err
			}
			return 7, nil
		}, &calls
	}

	open, calls := failing(3, syscall.ENOENT)
	if v, err := retryCreate(true, open); err != nil || v != 7 || *calls != 4 {
		t.Errorf("create: got %d, %v after %d calls; want a retry past transient ENOENT", v, err, *calls)
	}

	open, calls = failing(createRetries, syscall.ENOENT)
	if _, err := retryCreate(true, open); !errors.Is(err, syscall.ENOENT) || *calls != createRetries {
		t.Errorf("create: got %v after %d calls; want ENOENT after %d", err, *calls, createRetries)
	}

	open, calls = failing(1, syscall.ENOENT)
	if _, err := retryCreate(false, open); !errors.Is(err, syscall.ENOENT) || *calls != 1 {
		t.Errorf("no create: got %v after %d calls; want ENOENT at once", err, *calls)
	}

	open, calls = failing(1, syscall.EACCES)
	if _, err := retryCreate(true, open); !errors.Is(err, syscall.EACCES) || *calls != 1 {
		t.Errorf("create: got %v after %d calls; want other errors at once", err, *calls)
	}
}
