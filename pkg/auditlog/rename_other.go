//go:build !unix && !windows

package auditlog

import "os"

// renameLog moves the log to the rotated path. rename(2) replaces a link at
// the destination rather than following it, and appenders holding the log
// open keep writing to the same file under its new name.
func (dir rotationDir) renameLog(src, dst string) error { return os.Rename(src, dst) }
