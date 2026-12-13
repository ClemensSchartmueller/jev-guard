//go:build !windows

package auditlog

// DefaultMaxBytes caps the log at 25 MiB unless configured otherwise.
const DefaultMaxBytes int64 = 25 << 20

func rotationStem(path string) string { return path }
