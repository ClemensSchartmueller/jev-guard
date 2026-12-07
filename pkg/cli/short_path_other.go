//go:build !windows

package cli

// shortPath returns "": 8.3 short names exist only on Windows.
func shortPath(string) string { return "" }
