//go:build dragonfly || freebsd || netbsd || openbsd

package auditlog

import (
	"errors"
	"fmt"
	"os"
)

// These targets lack a portable atomic no-replace rename. A link/unlink
// sequence could strand two names and make every subsequent append fail.
func (rotationDir) restoreLog(_ *os.File, src, _ string) error {
	return fmt.Errorf("atomic restoration unavailable, retained log at %s: %w", src, errors.ErrUnsupported)
}
