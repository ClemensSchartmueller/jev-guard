//go:build !windows

package judgmentcache

import "os"

var (
	openSharedFile = os.Open
	replaceFile    = os.Rename
)
