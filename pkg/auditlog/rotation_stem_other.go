//go:build !windows

package auditlog

func rotationStem(path string) string { return path }
