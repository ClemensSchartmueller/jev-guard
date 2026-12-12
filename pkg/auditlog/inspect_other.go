//go:build !unix && !windows

package auditlog

import "os"

const looseModeApplies = false

// inspectFile has no link count or access check to use here; Inspect has
// already refused anything but a regular file.
func inspectFile(string, os.FileInfo) error { return nil }

func dirWritable(string) error { return ErrCreateUnverified }
